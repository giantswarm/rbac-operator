package controller

import (
	"cmp"
	"context"
	"errors"
	"fmt"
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
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	pkgkey "github.com/giantswarm/rbac-operator/pkg/key"
	"github.com/giantswarm/rbac-operator/pkg/project"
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
//   - the labels on built-in ClusterRoles, which the chart does not own,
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

// builtinClusterRoles are Kubernetes built-in ClusterRoles that get labelled
// so they show up in the UI.
var builtinClusterRoles = []string{pkgkey.ClusterAdminClusterRoleName}

// Reconcile ignores the request and always reconciles all of it. Every step
// runs even if an earlier one failed, and all failures are returned together.
func (r *DefaultRBACReconciler) Reconcile(ctx context.Context, _ ctrl.Request) (ctrl.Result, error) {
	logf.FromContext(ctx).Info("reconciling read-all and built-in ClusterRoles")
	var errs []error

	// read-all: read access to every resource type the API server serves.
	// There is no fallback without discovery: a wildcard rule would include
	// Secrets.
	if r.DiscoveryClient == nil {
		errs = append(errs, fmt.Errorf("discovery client is required to build the %s ClusterRole", pkgkey.DefaultReadAllPermissionsName))
	} else if lists, err := r.DiscoveryClient.ServerPreferredResources(); err != nil {
		errs = append(errs, fmt.Errorf("discovering resources for %s: %w", pkgkey.DefaultReadAllPermissionsName, err))
	} else {
		readAll := &rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: pkgkey.DefaultReadAllPermissionsName}}
		_, err := ctrl.CreateOrUpdate(ctx, r.Client, readAll, func() error {
			metav1.SetMetaDataLabel(&readAll.ObjectMeta, k8smetadata.ManagedBy, project.Name())
			metav1.SetMetaDataLabel(&readAll.ObjectMeta, k8smetadata.DisplayInUserInterface, "true")
			metav1.SetMetaDataAnnotation(&readAll.ObjectMeta, annotation.Notes,
				"Grants read-only (get, list, watch) permissions to almost all resource types known on the management cluster, with exception of ConfigMap and Secret.")
			readAll.Rules = readAllRules(lists)
			return nil
		})
		if err != nil {
			errs = append(errs, fmt.Errorf("ClusterRole %s: %w", readAll.Name, err))
		}
	}

	// Label the built-in ClusterRoles. Helm can't, since it doesn't own them.
	for _, name := range builtinClusterRoles {
		cr := &rbacv1.ClusterRole{}
		err := r.Get(ctx, client.ObjectKey{Name: name}, cr)
		if apierrors.IsNotFound(err) {
			continue
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("getting ClusterRole %s: %w", name, err))
			continue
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
			errs = append(errs, fmt.Errorf("labelling ClusterRole %s: %w", name, err))
		}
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
	clusterRoles := builder.WithPredicates(namePredicate(append([]string{pkgkey.DefaultReadAllPermissionsName}, builtinClusterRoles...)...))
	clusterRoleBindings := builder.WithPredicates(namePredicate(pkgkey.WriteAllCustomerGroupClusterRoleBindingName()))

	// Every watch maps to the same request, so the work queue holds at most
	// one item.
	enqueue := handler.EnqueueRequestsFromMapFunc(func(context.Context, client.Object) []reconcile.Request {
		return []reconcile.Request{{NamespacedName: types.NamespacedName{Name: "default-rbac"}}}
	})

	// The initial list of each watch triggers the first reconcile at startup.
	return ctrl.NewControllerManagedBy(mgr).
		Named("default_rbac").
		// CRDs and APIServices are watched as metadata only, since their types
		// aren't in the scheme. Updates are watched too, a new CRD is only in
		// discovery once it is Established, and a new aggregated API once its
		// APIService is Available. Both are status updates.
		WatchesMetadata(partialObjectMetadata("apiextensions.k8s.io/v1", "CustomResourceDefinition"), enqueue).
		WatchesMetadata(partialObjectMetadata("apiregistration.k8s.io/v1", "APIService"), enqueue).
		Watches(&rbacv1.ClusterRole{}, enqueue, clusterRoles).
		Watches(&rbacv1.ClusterRoleBinding{}, enqueue, clusterRoleBindings).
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
