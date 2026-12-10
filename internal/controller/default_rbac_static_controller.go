package controller

import (
	"context"
	"errors"
	"fmt"

	k8smetadata "github.com/giantswarm/k8smetadata/pkg/label"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/workqueue"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/controller-runtime/pkg/source"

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
// default RBAC. Every object is tried, so one failing write does not keep the
// others from being reconciled, and all failures are returned together.
//
// Each loop creates the object, or updates the fields the operator sets.
// applyMetadata sets the labels and annotations.
func (r *DefaultRBACStaticReconciler) Reconcile(ctx context.Context, _ ctrl.Request) (ctrl.Result, error) {
	logf.FromContext(ctx).Info("reconciling default RBAC")

	objs := r.staticRBACObjects()
	var errs []error

	for _, desired := range objs.clusterRoles {
		cr := &rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: desired.Name}}
		_, err := ctrl.CreateOrUpdate(ctx, r.Client, cr, func() error {
			applyMetadata(&cr.ObjectMeta, desired.ObjectMeta)
			cr.Rules = desired.Rules
			return nil
		})
		if err != nil {
			errs = append(errs, fmt.Errorf("ClusterRole %s: %w", desired.Name, err))
		}
	}

	for _, desired := range objs.roles {
		role := &rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Name: desired.Name, Namespace: desired.Namespace}}
		_, err := ctrl.CreateOrUpdate(ctx, r.Client, role, func() error {
			applyMetadata(&role.ObjectMeta, desired.ObjectMeta)
			role.Rules = desired.Rules
			return nil
		})
		if err != nil {
			errs = append(errs, fmt.Errorf("Role %s/%s: %w", desired.Namespace, desired.Name, err))
		}
	}

	for _, desired := range objs.serviceAccounts {
		sa := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: desired.Name, Namespace: desired.Namespace}}
		_, err := ctrl.CreateOrUpdate(ctx, r.Client, sa, func() error {
			applyMetadata(&sa.ObjectMeta, desired.ObjectMeta)
			return nil
		})
		if err != nil {
			errs = append(errs, fmt.Errorf("ServiceAccount %s/%s: %w", desired.Namespace, desired.Name, err))
		}
	}

	for _, desired := range objs.clusterRoleBindings {
		crb := &rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: desired.Name}}
		_, err := ctrl.CreateOrUpdate(ctx, r.Client, crb, func() error {
			applyMetadata(&crb.ObjectMeta, desired.ObjectMeta)
			crb.Subjects = desired.Subjects
			crb.RoleRef = desired.RoleRef
			return nil
		})
		if err != nil {
			errs = append(errs, fmt.Errorf("ClusterRoleBinding %s: %w", desired.Name, err))
		}
	}

	for _, desired := range objs.roleBindings {
		rb := &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Name: desired.Name, Namespace: desired.Namespace}}
		_, err := ctrl.CreateOrUpdate(ctx, r.Client, rb, func() error {
			applyMetadata(&rb.ObjectMeta, desired.ObjectMeta)
			rb.Subjects = desired.Subjects
			rb.RoleRef = desired.RoleRef
			return nil
		})
		if err != nil {
			errs = append(errs, fmt.Errorf("RoleBinding %s/%s: %w", desired.Namespace, desired.Name, err))
		}
	}

	for _, desired := range objs.roleBindingTemplates {
		rbt := &v1alpha1.RoleBindingTemplate{ObjectMeta: metav1.ObjectMeta{Name: desired.Name}}
		_, err := ctrl.CreateOrUpdate(ctx, r.Client, rbt, func() error {
			applyMetadata(&rbt.ObjectMeta, desired.ObjectMeta)
			rbt.Spec = desired.Spec
			return nil
		})
		if err != nil {
			errs = append(errs, fmt.Errorf("RoleBindingTemplate %s: %w", desired.Name, err))
		}
	}

	return ctrl.Result{}, errors.Join(errs...)
}

func (r *DefaultRBACStaticReconciler) SetupWithManager(mgr ctrl.Manager) error {
	enqueue := enqueueDefaultRBAC()
	objs := r.staticRBACObjects()

	return ctrl.NewControllerManagedBy(mgr).
		Named("default_rbac_static").
		// Reconcile once at startup, so a fresh cluster without any of the
		// objects still gets them: the watches below only see existing ones.
		WatchesRawSource(source.Func(func(_ context.Context, q workqueue.TypedRateLimitingInterface[reconcile.Request]) error {
			q.Add(defaultRBACRequest)
			return nil
		})).
		Watches(&rbacv1.ClusterRole{}, enqueue, builder.WithPredicates(objectKeyPredicate(objs.clusterRoles))).
		Watches(&rbacv1.Role{}, enqueue, builder.WithPredicates(objectKeyPredicate(objs.roles))).
		Watches(&corev1.ServiceAccount{}, enqueue, builder.WithPredicates(objectKeyPredicate(objs.serviceAccounts))).
		Watches(&rbacv1.ClusterRoleBinding{}, enqueue, builder.WithPredicates(objectKeyPredicate(objs.clusterRoleBindings))).
		Watches(&rbacv1.RoleBinding{}, enqueue, builder.WithPredicates(objectKeyPredicate(objs.roleBindings))).
		Watches(&v1alpha1.RoleBindingTemplate{}, enqueue, builder.WithPredicates(objectKeyPredicate(objs.roleBindingTemplates))).
		Complete(r)
}

// objectKeyPredicate matches the given objects by namespace and name. It
// ignores labels, so removing one still triggers a reconcile.
func objectKeyPredicate[T client.Object](objs []T) predicate.Predicate {
	keys := map[client.ObjectKey]bool{}
	for _, obj := range objs {
		keys[client.ObjectKeyFromObject(obj)] = true
	}
	return predicate.NewPredicateFuncs(func(obj client.Object) bool {
		return keys[client.ObjectKeyFromObject(obj)]
	})
}

// applyMetadata adds the managed-by label and the labels and annotations of
// desired to obj. Labels and annotations set by others are left alone.
func applyMetadata(obj *metav1.ObjectMeta, desired metav1.ObjectMeta) {
	metav1.SetMetaDataLabel(obj, k8smetadata.ManagedBy, project.Name())
	for k, v := range desired.Labels {
		metav1.SetMetaDataLabel(obj, k, v)
	}
	for k, v := range desired.Annotations {
		metav1.SetMetaDataAnnotation(obj, k, v)
	}
}
