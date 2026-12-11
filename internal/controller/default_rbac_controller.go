package controller

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/giantswarm/k8smetadata/pkg/annotation"
	k8smetadata "github.com/giantswarm/k8smetadata/pkg/label"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/discovery"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	pkgkey "github.com/giantswarm/rbac-operator/pkg/key"
)

// readAllResyncPeriod is how often read-all is rebuilt. Discovery can't be
// watched, and some new resource types change no CRD or APIService:
//   - a new built-in resource in an existing group version, e.g. after a
//     cluster upgrade
//   - a new resource in an existing aggregated API
const readAllResyncPeriod = 5 * time.Minute

// DefaultRBACReconciler manages the part of the default RBAC that a
// Helm chart cannot provide:
//   - the read-all ClusterRole, built from API discovery,
//   - the labels on cluster-admin, which the chart does not own,
//   - deleting the write-all-customer-group ClusterRoleBinding of earlier
//     releases.
//
// It watches CRDs and APIServices, and the few objects it touches by name, and
// reconciles every readAllResyncPeriod. The static default RBAC is handled by
// DefaultRBACStaticReconciler.
type DefaultRBACReconciler struct {
	client.Client
	DiscoveryClient discovery.DiscoveryInterface
}

// +kubebuilder:rbac:groups="apiextensions.k8s.io",resources=customresourcedefinitions,verbs=get;list;watch
// +kubebuilder:rbac:groups="apiregistration.k8s.io",resources=apiservices,verbs=get;list;watch
// +kubebuilder:rbac:groups="rbac.authorization.k8s.io",resources=clusterroles,verbs=get;list;watch;create;update;patch;escalate
// +kubebuilder:rbac:groups="rbac.authorization.k8s.io",resources=clusterrolebindings,verbs=get;list;watch;delete

// Reconcile ignores the request and always reconciles read-all, the labels of
// cluster-admin and the stale binding. Every step is tried, so one failing write
// does not keep the others from being reconciled, and all failures are
// returned together.
func (r *DefaultRBACReconciler) Reconcile(ctx context.Context, _ ctrl.Request) (ctrl.Result, error) {
	logf.FromContext(ctx).Info("reconciling default RBAC read-all and cluster-admin labels")
	var errs []error

	if err := r.ensureReadAll(ctx); err != nil {
		errs = append(errs, err)
	}
	if err := r.ensureClusterAdminLabels(ctx); err != nil {
		errs = append(errs, err)
	}

	// Delete the ClusterRoleBinding of earlier releases that gave customer
	// admin groups cluster-admin on the whole management cluster.
	//
	// TODO: remove once all installations run a release that deleted it.
	staleBinding := &rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: pkgkey.WriteAllCustomerGroupClusterRoleBindingName()}}
	if err := r.Delete(ctx, staleBinding); client.IgnoreNotFound(err) != nil {
		errs = append(errs, fmt.Errorf("deleting ClusterRoleBinding %s: %w", staleBinding.Name, err))
	}

	if err := errors.Join(errs...); err != nil {
		return ctrl.Result{}, err
	}

	return ctrl.Result{RequeueAfter: readAllResyncPeriod}, nil
}

// ensureReadAll creates or updates read-all: read access to every resource
// type the API server serves.
func (r *DefaultRBACReconciler) ensureReadAll(ctx context.Context) error {
	if r.DiscoveryClient == nil {
		return fmt.Errorf("discovery client is required to build the %s ClusterRole", pkgkey.DefaultReadAllPermissionsName)
	}

	lists, err := r.DiscoveryClient.ServerPreferredResources()
	if err != nil {
		return fmt.Errorf("discovering resources for %s: %w", pkgkey.DefaultReadAllPermissionsName, err)
	}

	desired := &rbacv1.ClusterRole{
		ObjectMeta: metav1.ObjectMeta{
			Name:        pkgkey.DefaultReadAllPermissionsName,
			Labels:      map[string]string{k8smetadata.DisplayInUserInterface: "true"},
			Annotations: map[string]string{annotation.Notes: "Grants read-only (get, list, watch) permissions to almost all resource types known on the management cluster, with exception of ConfigMap and Secret."},
		},
		Rules: readAllRules(lists),
	}
	readAll := &rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: desired.Name}}
	_, err = ctrl.CreateOrUpdate(ctx, r.Client, readAll, func() error {
		applyMetadata(&readAll.ObjectMeta, desired.ObjectMeta)
		readAll.Rules = desired.Rules
		return nil
	})
	if err != nil {
		return fmt.Errorf("ClusterRole %s: %w", desired.Name, err)
	}

	return nil
}

// ensureClusterAdminLabels labels cluster-admin so it shows up in the UI. Helm
// can't, since it doesn't own it. It is only labelled, never created.
func (r *DefaultRBACReconciler) ensureClusterAdminLabels(ctx context.Context) error {
	clusterAdmin := &rbacv1.ClusterRole{}
	err := r.Get(ctx, client.ObjectKey{Name: pkgkey.ClusterAdminClusterRoleName}, clusterAdmin)
	if apierrors.IsNotFound(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("getting ClusterRole %s: %w", pkgkey.ClusterAdminClusterRoleName, err)
	}

	labels := maps.Clone(clusterAdmin.Labels)
	metav1.SetMetaDataLabel(&clusterAdmin.ObjectMeta, k8smetadata.DisplayInUserInterface, "true")
	metav1.SetMetaDataLabel(&clusterAdmin.ObjectMeta, k8smetadata.ManagedBy, "Kubernetes")
	if maps.Equal(labels, clusterAdmin.Labels) {
		return nil
	}
	if err := r.Update(ctx, clusterAdmin); err != nil {
		return fmt.Errorf("labelling ClusterRole %s: %w", pkgkey.ClusterAdminClusterRoleName, err)
	}
	return nil
}

// readAllRules turns the discovered resources into read-only rules, leaving
// out ConfigMaps and Secrets. The rules are sorted: every write to read-all
// triggers another reconcile, so they must not change when only the
// discovery order does.
func readAllRules(lists []*metav1.APIResourceList) []rbacv1.PolicyRule {
	var rules []rbacv1.PolicyRule
	for _, list := range lists {
		gv, err := schema.ParseGroupVersion(list.GroupVersion)
		if err != nil {
			continue
		}
		for _, res := range list.APIResources {
			if len(res.Verbs) == 0 || res.Name == "configmaps" || res.Name == "secrets" {
				continue
			}
			rules = append(rules, rbacv1.PolicyRule{
				APIGroups: []string{gv.Group},
				Resources: []string{res.Name},
				Verbs:     []string{"get", "list", "watch"},
			})
		}
	}
	slices.SortFunc(rules, func(a, b rbacv1.PolicyRule) int {
		return cmp.Or(cmp.Compare(a.APIGroups[0], b.APIGroups[0]), cmp.Compare(a.Resources[0], b.Resources[0]))
	})
	// ServerPreferredResources leaves out subresources, but customers need
	// pods/log for pod logging.
	return append(rules, rbacv1.PolicyRule{
		APIGroups: []string{""}, Resources: []string{"pods/log"}, Verbs: []string{"get", "list"},
	})
}

func (r *DefaultRBACReconciler) SetupWithManager(mgr ctrl.Manager) error {
	// CRDs and APIServices are watched as metadata only, since their types
	// aren't in the scheme. Updates are watched too, a new CRD is only in
	// discovery once it is Established, and a new aggregated API once its
	// APIService is Available. Both are status updates.
	crds := &metav1.PartialObjectMetadata{TypeMeta: metav1.TypeMeta{APIVersion: "apiextensions.k8s.io/v1", Kind: "CustomResourceDefinition"}}
	apiServices := &metav1.PartialObjectMetadata{TypeMeta: metav1.TypeMeta{APIVersion: "apiregistration.k8s.io/v1", Kind: "APIService"}}
	clusterRoles := []*rbacv1.ClusterRole{
		{ObjectMeta: metav1.ObjectMeta{Name: pkgkey.DefaultReadAllPermissionsName}},
		{ObjectMeta: metav1.ObjectMeta{Name: pkgkey.ClusterAdminClusterRoleName}},
	}
	clusterRoleBindings := []*rbacv1.ClusterRoleBinding{{ObjectMeta: metav1.ObjectMeta{Name: pkgkey.WriteAllCustomerGroupClusterRoleBindingName()}}}

	// Every watch maps to the same request, so the work queue holds at most
	// one item.
	enqueue := handler.EnqueueRequestsFromMapFunc(func(context.Context, client.Object) []reconcile.Request {
		return []reconcile.Request{{NamespacedName: types.NamespacedName{Name: "default-rbac"}}}
	})

	return ctrl.NewControllerManagedBy(mgr).
		Named("default_rbac").
		WatchesMetadata(crds, enqueue).
		WatchesMetadata(apiServices, enqueue).
		Watches(&rbacv1.ClusterRole{}, enqueue, builder.WithPredicates(objectKeyPredicate(clusterRoles))).
		Watches(&rbacv1.ClusterRoleBinding{}, enqueue, builder.WithPredicates(objectKeyPredicate(clusterRoleBindings))).
		Complete(r)
}
