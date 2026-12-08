package controller

import (
	"context"
	"errors"
	"fmt"

	k8smetadata "github.com/giantswarm/k8smetadata/pkg/label"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/giantswarm/rbac-operator/api/v1alpha1"
	"github.com/giantswarm/rbac-operator/pkg/project"
)

// DefaultRBACStaticReconciler manages the static default RBAC the operator
// always provides, independent of any organization or cluster: the global
// ClusterRoles, the automation ServiceAccount, the access group bindings and
// the flux RoleBindingTemplates. Some of these live in the default namespace,
// but the controller does not reconcile that namespace. It watches the objects
// it manages and recreates all of them on any change.
//
// The objects are defined in default_rbac_static_resources.go. read-all and the
// other parts a Helm chart cannot provide are handled by
// DefaultRBACReconciler.
type DefaultRBACStaticReconciler struct {
	client.Client
	Scheme *runtime.Scheme

	// Subjects are []rbacv1.Subject instead of []accessgroup.AccessGroup because
	// service/internal/accessgroup cannot be imported from internal/controller.
	// Callers in service/service.go must convert via accessgroup.GroupsToSubjects().
	CustomerAdminSubjects  []rbacv1.Subject
	CustomerReaderSubjects []rbacv1.Subject
	GSAdminSubjects        []rbacv1.Subject
	Provider               string
}

// +kubebuilder:rbac:groups="",resources=serviceaccounts,verbs=get;list;watch;create;update;patch
// +kubebuilder:rbac:groups="rbac.authorization.k8s.io",resources=clusterroles,verbs=get;list;watch;create;update;patch;bind;escalate
// +kubebuilder:rbac:groups="rbac.authorization.k8s.io",resources=clusterrolebindings,verbs=get;list;watch;create;update;patch
// +kubebuilder:rbac:groups="rbac.authorization.k8s.io",resources=roles,verbs=get;list;watch;create;update;patch;bind;escalate
// +kubebuilder:rbac:groups="rbac.authorization.k8s.io",resources=rolebindings,verbs=get;list;watch;create;update;patch
// +kubebuilder:rbac:groups="auth.giantswarm.io",resources=rolebindingtemplates,verbs=get;list;watch;create;update;patch

// defaultRBACRequest is the only request the default RBAC controllers handle:
// every watch maps to it, so each work queue holds at most one item.
var defaultRBACRequest = ctrl.Request{NamespacedName: types.NamespacedName{Name: "default-rbac"}}

func enqueueDefaultRBAC() handler.EventHandler {
	return handler.EnqueueRequestsFromMapFunc(func(context.Context, client.Object) []reconcile.Request {
		return []reconcile.Request{defaultRBACRequest}
	})
}

// Reconcile ignores the request and always reconciles all of the static
// default RBAC.
func (r *DefaultRBACStaticReconciler) Reconcile(ctx context.Context, _ ctrl.Request) (ctrl.Result, error) {
	logf.FromContext(ctx).Info("reconciling default RBAC")

	return ctrl.Result{}, r.ensureObjects(ctx, r.desiredDefaultRBAC())
}

// ensureObjects tries every object, so one failing write does not keep the
// others from being reconciled, and returns all failures together.
func (r *DefaultRBACStaticReconciler) ensureObjects(ctx context.Context, objs defaultRBACObjects) error {
	var errs []error
	for _, cr := range objs.ClusterRoles {
		errs = append(errs, ensureClusterRole(ctx, r.Client, cr))
	}
	for _, sa := range objs.ServiceAccounts {
		errs = append(errs, ensureObject(ctx, r.Client, &corev1.ServiceAccount{}, sa, func(*corev1.ServiceAccount) {}))
	}
	for _, role := range objs.Roles {
		errs = append(errs, ensureObject(ctx, r.Client, &rbacv1.Role{}, role, func(existing *rbacv1.Role) {
			existing.Rules = role.Rules
		}))
	}
	for _, crb := range objs.ClusterRoleBindings {
		errs = append(errs, ensureObject(ctx, r.Client, &rbacv1.ClusterRoleBinding{}, crb, func(existing *rbacv1.ClusterRoleBinding) {
			existing.Subjects = crb.Subjects
			existing.RoleRef = crb.RoleRef
		}))
	}
	for _, rb := range objs.RoleBindings {
		errs = append(errs, ensureObject(ctx, r.Client, &rbacv1.RoleBinding{}, rb, func(existing *rbacv1.RoleBinding) {
			existing.Subjects = rb.Subjects
			existing.RoleRef = rb.RoleRef
		}))
	}
	for _, rbt := range objs.RoleBindingTemplates {
		errs = append(errs, ensureObject(ctx, r.Client, &v1alpha1.RoleBindingTemplate{}, rbt, func(existing *v1alpha1.RoleBindingTemplate) {
			existing.Spec = rbt.Spec
		}))
	}
	return errors.Join(errs...)
}

func ensureClusterRole(ctx context.Context, c client.Client, cr *rbacv1.ClusterRole) error {
	return ensureObject(ctx, c, &rbacv1.ClusterRole{}, cr, func(existing *rbacv1.ClusterRole) {
		existing.Rules = cr.Rules
	})
}

// ensureObject creates or updates obj to match desired. It sets the labels
// and annotations of desired, leaving others alone, and calls setSpec for the
// rest.
func ensureObject[T client.Object](ctx context.Context, c client.Client, obj, desired T, setSpec func(T)) error {
	obj.SetName(desired.GetName())
	obj.SetNamespace(desired.GetNamespace())
	_, err := ctrl.CreateOrUpdate(ctx, c, obj, func() error {
		obj.SetLabels(mergeMaps(obj.GetLabels(), desired.GetLabels()))
		obj.SetAnnotations(mergeMaps(obj.GetAnnotations(), desired.GetAnnotations()))
		setSpec(obj)
		return nil
	})
	if err != nil {
		return fmt.Errorf("%T %s: %w", desired, client.ObjectKeyFromObject(desired), err)
	}
	return nil
}

func mergeMaps(existing, desired map[string]string) map[string]string {
	if len(desired) == 0 {
		return existing
	}
	if existing == nil {
		existing = map[string]string{}
	}
	for k, v := range desired {
		existing[k] = v
	}
	return existing
}

func (r *DefaultRBACStaticReconciler) SetupWithManager(mgr ctrl.Manager) error {
	enqueue := enqueueDefaultRBAC()
	managed := builder.WithPredicates(defaultRBACManagedPredicate())

	// The initial list of each watch triggers the first reconcile at startup.
	return ctrl.NewControllerManagedBy(mgr).
		Named("default_rbac_static").
		Watches(&rbacv1.ClusterRole{}, enqueue, managed).
		Watches(&rbacv1.ClusterRoleBinding{}, enqueue, managed).
		Watches(&rbacv1.Role{}, enqueue, managed).
		Watches(&rbacv1.RoleBinding{}, enqueue, managed).
		Watches(&corev1.ServiceAccount{}, enqueue, managed).
		Watches(&v1alpha1.RoleBindingTemplate{}, enqueue, managed).
		Complete(r)
}

// defaultRBACManagedPredicate matches objects managed by this operator. An
// update matches when either the old or the new object does, so removing the
// managed-by label still triggers a reconcile that puts it back.
func defaultRBACManagedPredicate() predicate.Predicate {
	matches := func(obj client.Object) bool {
		return obj.GetLabels()[k8smetadata.ManagedBy] == project.Name()
	}
	return predicate.Funcs{
		CreateFunc:  func(e event.CreateEvent) bool { return matches(e.Object) },
		DeleteFunc:  func(e event.DeleteEvent) bool { return matches(e.Object) },
		UpdateFunc:  func(e event.UpdateEvent) bool { return matches(e.ObjectOld) || matches(e.ObjectNew) },
		GenericFunc: func(e event.GenericEvent) bool { return matches(e.Object) },
	}
}
