package controller

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	k8smetadata "github.com/giantswarm/k8smetadata/pkg/label"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/discovery"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	pkgkey "github.com/giantswarm/rbac-operator/pkg/key"
)

// Ported from service/controller/defaultnamespace/resource/clusterroles/create_test.go
// (case 2): read-all follows the discovered resources.
func TestDefaultRBACReconciler_ReadAllFromDiscovery(t *testing.T) {
	discoveryClient := newFakeDiscovery(
		apiResource("", "v1", "pods"),
		apiResource("", "v1", "configmaps"),
		apiResource("", "v1", "secrets"),
	)
	r, c := newDefaultRBACReconciler(t)
	r.DiscoveryClient = discoveryClient

	reconcileDefaultRBAC(t, r)
	checkReadAllResources(t, c, []string{"pods", "pods/log"})

	// A newly installed resource type shows up on the next reconcile.
	discoveryClient.setResources(
		apiResource("", "v1", "pods"),
		apiResource("", "v1", "secrets"),
		apiResource("apps", "v1", "deployments"),
	)
	reconcileDefaultRBAC(t, r)
	checkReadAllResources(t, c, []string{"pods", "pods/log", "deployments"})
}

// When discovery fails, read-all is left alone.
func TestDefaultRBACReconciler_ReadAllDiscoveryFailure(t *testing.T) {
	discoveryClient := newFakeDiscovery(apiResource("", "v1", "pods"))
	r, c := newDefaultRBACReconciler(t)
	r.DiscoveryClient = discoveryClient
	reconcileDefaultRBAC(t, r)

	discoveryClient.setResources()
	discoveryClient.err = errors.New("unavailable")
	if _, err := r.Reconcile(context.Background(), reconcile.Request{}); err == nil {
		t.Fatal("expected the discovery error to be returned")
	}
	checkReadAllResources(t, c, []string{"pods", "pods/log"})
}

// Every write to read-all triggers another reconcile, so a different
// discovery order must not rewrite it.
func TestDefaultRBACReconciler_ReadAllIgnoresDiscoveryOrder(t *testing.T) {
	ctx := context.Background()
	pods := apiResource("", "v1", "pods")
	deployments := apiResource("apps", "v1", "deployments")
	discoveryClient := newFakeDiscovery(deployments, pods)
	r, c := newDefaultRBACReconciler(t)
	r.DiscoveryClient = discoveryClient

	reconcileDefaultRBAC(t, r)
	cr := &rbacv1.ClusterRole{}
	if err := c.Get(ctx, client.ObjectKey{Name: pkgkey.DefaultReadAllPermissionsName}, cr); err != nil {
		t.Fatalf("getting read-all: %v", err)
	}
	before := cr.ResourceVersion

	discoveryClient.setResources(pods, deployments)
	reconcileDefaultRBAC(t, r)
	if err := c.Get(ctx, client.ObjectKey{Name: pkgkey.DefaultReadAllPermissionsName}, cr); err != nil {
		t.Fatalf("getting read-all: %v", err)
	}
	if cr.ResourceVersion != before {
		t.Fatalf("expected read-all to be left alone, resourceVersion changed from %s to %s", before, cr.ResourceVersion)
	}
}

// Without discovery, read-all fails, but the rest still runs.
func TestDefaultRBACReconciler_RequiresDiscovery(t *testing.T) {
	ctx := context.Background()
	r, c := newDefaultRBACReconciler(t)
	r.DiscoveryClient = nil

	if _, err := r.Reconcile(ctx, reconcile.Request{}); err == nil {
		t.Fatal("expected an error without a discovery client")
	}
	cr := &rbacv1.ClusterRole{}
	if err := c.Get(ctx, client.ObjectKey{Name: pkgkey.ClusterAdminClusterRoleName}, cr); err != nil {
		t.Fatalf("getting cluster-admin: %v", err)
	}
	if cr.Labels[k8smetadata.DisplayInUserInterface] != "true" {
		t.Fatalf("expected cluster-admin to be labelled despite the read-all error, got %v", cr.Labels)
	}
}

// Ported from service/controller/defaultnamespace/resource/clusterroles/create_test.go
// (Test_ClusterRoleLabeling).
func TestDefaultRBACReconciler_LabelsClusterAdmin(t *testing.T) {
	ctx := context.Background()
	r, c := newDefaultRBACReconciler(t)

	reconcileDefaultRBAC(t, r)
	cr := &rbacv1.ClusterRole{}
	if err := c.Get(ctx, client.ObjectKey{Name: pkgkey.ClusterAdminClusterRoleName}, cr); err != nil {
		t.Fatalf("getting cluster-admin: %v", err)
	}
	if cr.Labels[k8smetadata.DisplayInUserInterface] != "true" || cr.Labels[k8smetadata.ManagedBy] != "Kubernetes" {
		t.Fatalf("unexpected labels on cluster-admin: %v", cr.Labels)
	}

	// Already labelled: no further writes.
	before := cr.ResourceVersion
	reconcileDefaultRBAC(t, r)
	if err := c.Get(ctx, client.ObjectKey{Name: pkgkey.ClusterAdminClusterRoleName}, cr); err != nil {
		t.Fatalf("getting cluster-admin: %v", err)
	}
	if cr.ResourceVersion != before {
		t.Fatalf("expected cluster-admin to be left alone, resourceVersion changed from %s to %s", before, cr.ResourceVersion)
	}
}

// Ported from service/controller/defaultnamespace/resource/usergroups/create_test.go
// (case 1, from #818): customer admins must not keep cluster-admin on the
// whole cluster.
func TestDefaultRBACReconciler_RemovesCustomerClusterAdminBinding(t *testing.T) {
	stale := &rbacv1.ClusterRoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: pkgkey.WriteAllCustomerGroupClusterRoleBindingName()},
		Subjects:   dnsCustomerAdmins,
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: pkgkey.ClusterAdminClusterRoleName},
	}
	r, c := newDefaultRBACReconciler(t, stale)

	reconcileDefaultRBAC(t, r)

	err := c.Get(context.Background(), client.ObjectKey{Name: stale.Name}, &rbacv1.ClusterRoleBinding{})
	if !apierrors.IsNotFound(err) {
		t.Fatalf("expected ClusterRoleBinding %s to be deleted, got %v", stale.Name, err)
	}
}

// Without the stale binding, no Delete is sent to the API server.
func TestDefaultRBACReconciler_SkipsDeleteWithoutStaleBinding(t *testing.T) {
	r, c := newDefaultRBACReconciler(t)
	r.Client = interceptor.NewClient(c.(client.WithWatch), interceptor.Funcs{
		Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
			t.Errorf("unexpected Delete of %T %s", obj, obj.GetName())
			return c.Delete(ctx, obj, opts...)
		},
	})

	reconcileDefaultRBAC(t, r)
}

// A failing part must not keep the others from running.
func TestDefaultRBACReconciler_ContinuesAfterFailedPart(t *testing.T) {
	ctx := context.Background()
	stale := &rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: pkgkey.WriteAllCustomerGroupClusterRoleBindingName()}}
	r, c := newDefaultRBACReconciler(t, stale)
	r.Client = interceptor.NewClient(c.(client.WithWatch), interceptor.Funcs{
		Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
			if obj.GetName() == pkgkey.ClusterAdminClusterRoleName {
				return errors.New("rejected")
			}
			return c.Update(ctx, obj, opts...)
		},
	})

	_, err := r.Reconcile(ctx, reconcile.Request{})
	if err == nil || !strings.Contains(err.Error(), "rejected") {
		t.Fatalf("expected the failed write to be reported, got %v", err)
	}
	err = c.Get(ctx, client.ObjectKey{Name: stale.Name}, &rbacv1.ClusterRoleBinding{})
	if !apierrors.IsNotFound(err) {
		t.Fatalf("expected ClusterRoleBinding %s to be deleted despite the failed write, got %v", stale.Name, err)
	}
}

// newDefaultRBACReconciler returns a reconciler for a cluster with
// the built-in cluster-admin ClusterRole and no discovered resources.
func newDefaultRBACReconciler(t *testing.T, objects ...client.Object) (*DefaultRBACReconciler, client.Client) {
	t.Helper()
	c := newDefaultRBACClient(t, objects...)
	return &DefaultRBACReconciler{Client: c, DiscoveryClient: newFakeDiscovery()}, c
}

func reconcileDefaultRBAC(t *testing.T, r *DefaultRBACReconciler) {
	t.Helper()
	result, err := r.Reconcile(context.Background(), reconcile.Request{})
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	if result.RequeueAfter != readAllResyncPeriod {
		t.Fatalf("expected a requeue after %s to pick up changes discovery has no event for, got %v", readAllResyncPeriod, result)
	}
}

func checkReadAllResources(t *testing.T, c client.Client, expected []string) {
	t.Helper()
	cr := &rbacv1.ClusterRole{}
	if err := c.Get(context.Background(), client.ObjectKey{Name: pkgkey.DefaultReadAllPermissionsName}, cr); err != nil {
		t.Fatalf("getting read-all: %v", err)
	}
	var got []string
	for _, rule := range cr.Rules {
		got = append(got, rule.Resources...)
	}
	if !slices.Equal(expected, got) {
		t.Fatalf("unexpected read-all resources - expected %v, received %v", expected, got)
	}
}

// fakeDiscovery returns a fixed list of resources from
// ServerPreferredResources, which client-go's fake discovery client does not
// implement. Calling any other method panics.
type fakeDiscovery struct {
	discovery.DiscoveryInterface
	lists []*metav1.APIResourceList
	err   error
}

func newFakeDiscovery(resources ...metav1.APIResource) *fakeDiscovery {
	d := &fakeDiscovery{}
	d.setResources(resources...)
	return d
}

// setResources replaces the discovered resources, grouped by group version in
// the order given.
func (d *fakeDiscovery) setResources(resources ...metav1.APIResource) {
	d.lists = nil
	for _, res := range resources {
		gv := schema.GroupVersion{Group: res.Group, Version: res.Version}.String()
		i := slices.IndexFunc(d.lists, func(l *metav1.APIResourceList) bool { return l.GroupVersion == gv })
		if i < 0 {
			d.lists = append(d.lists, &metav1.APIResourceList{GroupVersion: gv})
			i = len(d.lists) - 1
		}
		d.lists[i].APIResources = append(d.lists[i].APIResources, res)
	}
}

func (d *fakeDiscovery) ServerPreferredResources() ([]*metav1.APIResourceList, error) {
	return d.lists, d.err
}

func apiResource(group, version, name string) metav1.APIResource {
	return metav1.APIResource{Name: name, Group: group, Version: version, Verbs: []string{"get", "list", "watch"}}
}
