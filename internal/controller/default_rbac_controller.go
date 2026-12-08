package controller

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	k8smetadata "github.com/giantswarm/k8smetadata/pkg/label"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/discovery"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/giantswarm/rbac-operator/api/v1alpha1"
	pkgkey "github.com/giantswarm/rbac-operator/pkg/key"
	"github.com/giantswarm/rbac-operator/pkg/project"
)

// readAllResyncPeriod is how often read-all is rebuilt. Discovery can't be
// watched, and some new resource types change no CRD or APIService:
//   - a new built-in resource in an existing group version, e.g. after a
//     cluster upgrade
//   - a new resource in an existing aggregated API
const readAllResyncPeriod = 5 * time.Minute

// DefaultRBACReconciler manages the default RBAC the operator always provides,
// independent of any organization or cluster: the global ClusterRoles, the
// automation ServiceAccount, the user group bindings and the flux
// RoleBindingTemplates. Some of these live in the default namespace, but the
// controller does not reconcile that namespace. It watches the objects it
// manages, and the CRDs and APIServices that make up the read-all ClusterRole,
// and recreates all of it on any change and every readAllResyncPeriod.
//
// The static objects are defined in default_rbac_resources.go.
type DefaultRBACReconciler struct {
	client.Client
	Scheme          *runtime.Scheme
	DiscoveryClient discovery.DiscoveryInterface // needed for read-all ClusterRole

	// Subjects are []rbacv1.Subject instead of []accessgroup.AccessGroup because
	// service/internal/accessgroup cannot be imported from internal/controller.
	// Callers in service/service.go must convert via accessgroup.GroupsToSubjects().
	CustomerAdminSubjects  []rbacv1.Subject
	CustomerReaderSubjects []rbacv1.Subject
	GSAdminSubjects        []rbacv1.Subject
	Provider               string
}

// +kubebuilder:rbac:groups="apiextensions.k8s.io",resources=customresourcedefinitions,verbs=get;list;watch
// +kubebuilder:rbac:groups="apiregistration.k8s.io",resources=apiservices,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=serviceaccounts,verbs=get;list;watch;create;update;patch
// +kubebuilder:rbac:groups="rbac.authorization.k8s.io",resources=clusterroles,verbs=get;list;watch;create;update;patch;bind;escalate
// +kubebuilder:rbac:groups="rbac.authorization.k8s.io",resources=clusterrolebindings,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="rbac.authorization.k8s.io",resources=roles,verbs=get;list;watch;create;update;patch;bind;escalate
// +kubebuilder:rbac:groups="rbac.authorization.k8s.io",resources=rolebindings,verbs=get;list;watch;create;update;patch
// +kubebuilder:rbac:groups="auth.giantswarm.io",resources=rolebindingtemplates,verbs=get;list;watch;create;update;patch

// defaultRBACRequest is the only request this controller handles: every watch
// maps to it, so the work queue holds at most one item.
var defaultRBACRequest = ctrl.Request{NamespacedName: types.NamespacedName{Name: "default-rbac"}}

// Reconcile ignores the request and always reconciles all of the default RBAC.
//
// Besides the static objects, it does what a Helm chart cannot:
//   - build read-all from API discovery,
//   - label built-in ClusterRoles, which the chart does not own,
//   - delete the write-all-customer-group ClusterRoleBinding of earlier releases.
func (r *DefaultRBACReconciler) Reconcile(ctx context.Context, _ ctrl.Request) (ctrl.Result, error) {
	log := logf.FromContext(ctx)

	log.Info("reconciling default RBAC")

	if err := r.ensureReadAllClusterRole(ctx); err != nil {
		return ctrl.Result{}, fmt.Errorf("read-all ClusterRole: %w", err)
	}
	if err := r.labelBuiltinClusterRoles(ctx); err != nil {
		return ctrl.Result{}, fmt.Errorf("label built-in ClusterRoles: %w", err)
	}
	if err := r.deleteCustomerClusterAdminBinding(ctx); err != nil {
		return ctrl.Result{}, err
	}
	if err := r.ensureObjects(ctx, r.desiredDefaultRBAC()); err != nil {
		return ctrl.Result{}, err
	}

	return ctrl.Result{RequeueAfter: readAllResyncPeriod}, nil
}

// ensureReadAllClusterRole builds the read-all ClusterRole from server-discovered
// resources, leaving out ConfigMaps and Secrets.
func (r *DefaultRBACReconciler) ensureReadAllClusterRole(ctx context.Context) error {
	// No fallback: a wildcard rule would grant read access to Secrets.
	if r.DiscoveryClient == nil {
		return fmt.Errorf("discovery client is required to build the %s ClusterRole", pkgkey.DefaultReadAllPermissionsName)
	}

	lists, err := r.DiscoveryClient.ServerPreferredResources()
	if err != nil {
		return err
	}
	var rules []rbacv1.PolicyRule
	for _, list := range lists {
		if len(list.APIResources) == 0 {
			continue
		}
		gv, err := schema.ParseGroupVersion(list.GroupVersion)
		if err != nil {
			continue
		}
		for _, res := range list.APIResources {
			if len(res.Verbs) == 0 {
				continue
			}
			if res.Name == "configmaps" || res.Name == "secrets" {
				continue
			}
			rules = append(rules, rbacv1.PolicyRule{
				APIGroups: []string{gv.Group},
				Resources: []string{res.Name},
				Verbs:     []string{"get", "list", "watch"},
			})
		}
	}
	// Every write to read-all triggers another reconcile, so the rules must not
	// change when only the discovery order does.
	slices.SortFunc(rules, func(a, b rbacv1.PolicyRule) int {
		return cmp.Or(cmp.Compare(a.APIGroups[0], b.APIGroups[0]), cmp.Compare(a.Resources[0], b.Resources[0]))
	})
	// ServerPreferredResources leaves out subresources, but customers need
	// pods/log for pod logging.
	rules = append(rules, rbacv1.PolicyRule{
		APIGroups: []string{""}, Resources: []string{"pods/log"}, Verbs: []string{"get", "list"},
	})

	return r.ensureClusterRole(ctx, newClusterRole(pkgkey.DefaultReadAllPermissionsName,
		"Grants read-only (get, list, watch) permissions to almost all resource types known on the management cluster, with exception of ConfigMap and Secret.",
		true, rules...))
}

// labelBuiltinClusterRoles adds display and managed-by labels to Kubernetes built-in ClusterRoles.
// The list comes from service/controller/defaultnamespace/key/key.go DefaultClusterRolesToDisplayInUI().
func (r *DefaultRBACReconciler) labelBuiltinClusterRoles(ctx context.Context) error {
	for _, name := range defaultBuiltinClusterRoles() {
		cr := &rbacv1.ClusterRole{}
		if err := r.Get(ctx, client.ObjectKey{Name: name}, cr); apierrors.IsNotFound(err) {
			continue
		} else if err != nil {
			return err
		}
		if cr.Labels[k8smetadata.DisplayInUserInterface] == "true" && cr.Labels[k8smetadata.ManagedBy] == "Kubernetes" {
			continue
		}
		if cr.Labels == nil {
			cr.Labels = map[string]string{}
		}
		cr.Labels[k8smetadata.DisplayInUserInterface] = "true"
		cr.Labels[k8smetadata.ManagedBy] = "Kubernetes"
		if err := r.Update(ctx, cr); err != nil {
			return err
		}
	}
	return nil
}

// defaultBuiltinClusterRoles returns the list from service/controller/defaultnamespace/key/key.go
// DefaultClusterRolesToDisplayInUI(). That function returns ["cluster-admin"].
func defaultBuiltinClusterRoles() []string {
	return []string{"cluster-admin"}
}

// deleteCustomerClusterAdminBinding deletes the ClusterRoleBinding that gave
// customer admin groups cluster-admin on the whole management cluster. Earlier
// releases created it.
//
// TODO: remove once all installations run a release that deleted it.
func (r *DefaultRBACReconciler) deleteCustomerClusterAdminBinding(ctx context.Context) error {
	crb := &rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: pkgkey.WriteAllCustomerGroupClusterRoleBindingName()}}
	if err := r.Delete(ctx, crb); client.IgnoreNotFound(err) != nil {
		return fmt.Errorf("deleting ClusterRoleBinding %s: %w", crb.Name, err)
	}
	return nil
}

// ensureObjects tries every object, so one failing write does not keep the
// others from being reconciled, and returns all failures together.
func (r *DefaultRBACReconciler) ensureObjects(ctx context.Context, objs defaultRBACObjects) error {
	var errs []error
	for _, cr := range objs.ClusterRoles {
		errs = append(errs, r.ensureClusterRole(ctx, cr))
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

func (r *DefaultRBACReconciler) ensureClusterRole(ctx context.Context, cr *rbacv1.ClusterRole) error {
	return ensureObject(ctx, r.Client, &rbacv1.ClusterRole{}, cr, func(existing *rbacv1.ClusterRole) {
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

func (r *DefaultRBACReconciler) SetupWithManager(mgr ctrl.Manager) error {
	enqueue := handler.EnqueueRequestsFromMapFunc(func(context.Context, client.Object) []reconcile.Request {
		return []reconcile.Request{defaultRBACRequest}
	})
	managed := builder.WithPredicates(defaultRBACManagedPredicate())
	// The initial list of each watch triggers the first reconcile at startup.
	return ctrl.NewControllerManagedBy(mgr).
		Named("defaultrbac").
		Watches(&rbacv1.ClusterRole{}, enqueue, managed).
		Watches(&rbacv1.ClusterRoleBinding{}, enqueue, managed).
		Watches(&rbacv1.Role{}, enqueue, managed).
		Watches(&rbacv1.RoleBinding{}, enqueue, managed).
		Watches(&corev1.ServiceAccount{}, enqueue, managed).
		Watches(&v1alpha1.RoleBindingTemplate{}, enqueue, managed).
		// CRDs and APIServices are watched as metadata only, since their types
		// aren't in the scheme. Updates are watched too, a new CRD is only in
		// discovery once it is Established, and a new aggregated API once its
		// APIService is Available. Both are status updates.
		WatchesMetadata(partialObjectMetadata("apiextensions.k8s.io/v1", "CustomResourceDefinition"), enqueue).
		WatchesMetadata(partialObjectMetadata("apiregistration.k8s.io/v1", "APIService"), enqueue).
		Complete(r)
}

// defaultRBACManagedPredicate matches objects managed by this operator, and
// the built-in ClusterRoles it labels. An update matches when either the old
// or the new object does, so removing the managed-by label still triggers a
// reconcile that puts it back.
func defaultRBACManagedPredicate() predicate.Predicate {
	matches := func(obj client.Object) bool {
		if obj.GetLabels()[k8smetadata.ManagedBy] == project.Name() {
			return true
		}
		_, isClusterRole := obj.(*rbacv1.ClusterRole)
		return isClusterRole && slices.Contains(defaultBuiltinClusterRoles(), obj.GetName())
	}
	return predicate.Funcs{
		CreateFunc:  func(e event.CreateEvent) bool { return matches(e.Object) },
		DeleteFunc:  func(e event.DeleteEvent) bool { return matches(e.Object) },
		UpdateFunc:  func(e event.UpdateEvent) bool { return matches(e.ObjectOld) || matches(e.ObjectNew) },
		GenericFunc: func(e event.GenericEvent) bool { return matches(e.Object) },
	}
}

func partialObjectMetadata(apiVersion, kind string) *metav1.PartialObjectMetadata {
	return &metav1.PartialObjectMetadata{TypeMeta: metav1.TypeMeta{APIVersion: apiVersion, Kind: kind}}
}
