package controller

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	k8smetadata "github.com/giantswarm/k8smetadata/pkg/label"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/discovery"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"

	pkgkey "github.com/giantswarm/rbac-operator/pkg/key"
)

// readAllResyncPeriod is how often read-all is rebuilt. Discovery can't be
// watched, and some new resource types change no CRD or APIService:
//   - a new built-in resource in an existing group version, e.g. after a
//     cluster upgrade
//   - a new resource in an existing aggregated API
const readAllResyncPeriod = 5 * time.Minute

// DefaultRBACDiscoveryReconciler manages the part of the default RBAC that a
// Helm chart cannot provide:
//   - the read-all ClusterRole, built from API discovery,
//   - the labels on built-in ClusterRoles, which the chart does not own,
//   - deleting the write-all-customer-group ClusterRoleBinding of earlier
//     releases.
//
// It watches CRDs and APIServices, and the few objects it touches by name, and
// reconciles every readAllResyncPeriod. The static default RBAC is handled by
// DefaultRBACReconciler.
type DefaultRBACDiscoveryReconciler struct {
	client.Client
	DiscoveryClient discovery.DiscoveryInterface
}

// +kubebuilder:rbac:groups="apiextensions.k8s.io",resources=customresourcedefinitions,verbs=get;list;watch
// +kubebuilder:rbac:groups="apiregistration.k8s.io",resources=apiservices,verbs=get;list;watch
// +kubebuilder:rbac:groups="rbac.authorization.k8s.io",resources=clusterroles,verbs=get;list;watch;create;update;patch;escalate
// +kubebuilder:rbac:groups="rbac.authorization.k8s.io",resources=clusterrolebindings,verbs=get;list;watch;delete

// Reconcile ignores the request and always reconciles all of it. A failure in
// one part does not keep the others from running.
func (r *DefaultRBACDiscoveryReconciler) Reconcile(ctx context.Context, _ ctrl.Request) (ctrl.Result, error) {
	logf.FromContext(ctx).Info("reconciling read-all and built-in ClusterRoles")

	err := errors.Join(
		r.ensureReadAllClusterRole(ctx),
		r.labelBuiltinClusterRoles(ctx),
		r.deleteCustomerClusterAdminBinding(ctx),
	)
	if err != nil {
		return ctrl.Result{}, err
	}

	return ctrl.Result{RequeueAfter: readAllResyncPeriod}, nil
}

// ensureReadAllClusterRole builds the read-all ClusterRole from server-discovered
// resources, leaving out ConfigMaps and Secrets.
func (r *DefaultRBACDiscoveryReconciler) ensureReadAllClusterRole(ctx context.Context) error {
	// No fallback: a wildcard rule would grant read access to Secrets.
	if r.DiscoveryClient == nil {
		return fmt.Errorf("discovery client is required to build the %s ClusterRole", pkgkey.DefaultReadAllPermissionsName)
	}

	lists, err := r.DiscoveryClient.ServerPreferredResources()
	if err != nil {
		return fmt.Errorf("discovering resources for %s: %w", pkgkey.DefaultReadAllPermissionsName, err)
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

	return ensureClusterRole(ctx, r.Client, newClusterRole(pkgkey.DefaultReadAllPermissionsName,
		"Grants read-only (get, list, watch) permissions to almost all resource types known on the management cluster, with exception of ConfigMap and Secret.",
		true, rules...))
}

// labelBuiltinClusterRoles adds display and managed-by labels to Kubernetes built-in ClusterRoles.
// The list comes from service/controller/defaultnamespace/key/key.go DefaultClusterRolesToDisplayInUI().
func (r *DefaultRBACDiscoveryReconciler) labelBuiltinClusterRoles(ctx context.Context) error {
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
			return fmt.Errorf("labelling ClusterRole %s: %w", name, err)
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
func (r *DefaultRBACDiscoveryReconciler) deleteCustomerClusterAdminBinding(ctx context.Context) error {
	crb := &rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: pkgkey.WriteAllCustomerGroupClusterRoleBindingName()}}
	if err := r.Delete(ctx, crb); client.IgnoreNotFound(err) != nil {
		return fmt.Errorf("deleting ClusterRoleBinding %s: %w", crb.Name, err)
	}
	return nil
}

func (r *DefaultRBACDiscoveryReconciler) SetupWithManager(mgr ctrl.Manager) error {
	clusterRoles := builder.WithPredicates(namePredicate(append(defaultBuiltinClusterRoles(), pkgkey.DefaultReadAllPermissionsName)...))
	clusterRoleBindings := builder.WithPredicates(namePredicate(pkgkey.WriteAllCustomerGroupClusterRoleBindingName()))

	// The initial list of each watch triggers the first reconcile at startup.
	return ctrl.NewControllerManagedBy(mgr).
		Named("defaultrbac_discovery").
		// CRDs and APIServices are watched as metadata only, since their types
		// aren't in the scheme. Updates are watched too, a new CRD is only in
		// discovery once it is Established, and a new aggregated API once its
		// APIService is Available. Both are status updates.
		WatchesMetadata(partialObjectMetadata("apiextensions.k8s.io/v1", "CustomResourceDefinition"), enqueueDefaultRBAC()).
		WatchesMetadata(partialObjectMetadata("apiregistration.k8s.io/v1", "APIService"), enqueueDefaultRBAC()).
		Watches(&rbacv1.ClusterRole{}, enqueueDefaultRBAC(), clusterRoles).
		Watches(&rbacv1.ClusterRoleBinding{}, enqueueDefaultRBAC(), clusterRoleBindings).
		Complete(r)
}

// namePredicate matches objects with one of the given names.
func namePredicate(names ...string) predicate.Predicate {
	return predicate.NewPredicateFuncs(func(obj client.Object) bool {
		return slices.Contains(names, obj.GetName())
	})
}

func partialObjectMetadata(apiVersion, kind string) *metav1.PartialObjectMetadata {
	return &metav1.PartialObjectMetadata{TypeMeta: metav1.TypeMeta{APIVersion: apiVersion, Kind: kind}}
}
