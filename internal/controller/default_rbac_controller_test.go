package controller

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	k8smetadata "github.com/giantswarm/k8smetadata/pkg/label"
	security "github.com/giantswarm/organization-operator/api/v1alpha1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/discovery"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	clientfake "sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/giantswarm/rbac-operator/api/v1alpha1"
	pkgkey "github.com/giantswarm/rbac-operator/pkg/key"
	"github.com/giantswarm/rbac-operator/pkg/project"
)

var (
	dnsCustomerAdmins = []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: "Group", Name: "customer"}}
	dnsGSAdmins       = []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: "Group", Name: "giantswarm"}}
)

// Ported from service/controller/defaultnamespace/defaultnamespace_test.go.
func TestDefaultRBACReconciler_CreatesResources(t *testing.T) {
	testCases := []struct {
		name                         string
		provider                     string
		expectedClusterRoles         int
		expectedClusterRoleBindings  int
		expectedRoles                int
		expectedRoleBindings         int
		expectedRoleBindingTemplates int
	}{
		{
			name:                         "all resources on CAPA",
			provider:                     "capa",
			expectedClusterRoles:         13,
			expectedClusterRoleBindings:  10,
			expectedRoles:                1,
			expectedRoleBindings:         2,
			expectedRoleBindingTemplates: 3,
		},
		{
			name:                         "no AWS resources on other providers",
			provider:                     "capz",
			expectedClusterRoles:         12,
			expectedClusterRoleBindings:  8,
			expectedRoles:                1,
			expectedRoleBindings:         2,
			expectedRoleBindingTemplates: 3,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			r, c := newDefaultRBACReconciler(t, tc.provider)

			result := reconcileDefaultRBAC(t, r)
			if result.RequeueAfter == 0 {
				t.Fatalf("expected a periodic requeue to pick up changes discovery has no event for, got %v", result)
			}

			count := func(list client.ObjectList, opts ...client.ListOption) int {
				t.Helper()
				if err := c.List(ctx, list, opts...); err != nil {
					t.Fatalf("listing %T: %v", list, err)
				}
				return apimeta.LenList(list)
			}
			checkCount(t, "ClusterRoles", tc.expectedClusterRoles, count(&rbacv1.ClusterRoleList{}))
			checkCount(t, "ClusterRoleBindings", tc.expectedClusterRoleBindings, count(&rbacv1.ClusterRoleBindingList{}))
			checkCount(t, "Roles", tc.expectedRoles, count(&rbacv1.RoleList{}, client.InNamespace(pkgkey.DefaultNamespaceName)))
			checkCount(t, "RoleBindings", tc.expectedRoleBindings, count(&rbacv1.RoleBindingList{}, client.InNamespace(pkgkey.DefaultNamespaceName)))
			checkCount(t, "RoleBindingTemplates", tc.expectedRoleBindingTemplates, count(&v1alpha1.RoleBindingTemplateList{}))
		})
	}
}

// Ported from service/controller/defaultnamespace/resource/usergroups/create_test.go
// (case 1, from #818): customer admins must not keep cluster-admin on the
// whole cluster, but keep it in the default namespace.
func TestDefaultRBACReconciler_RemovesCustomerClusterAdminBinding(t *testing.T) {
	ctx := context.Background()
	stale := &rbacv1.ClusterRoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: pkgkey.WriteAllCustomerGroupClusterRoleBindingName()},
		Subjects:   dnsCustomerAdmins,
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: pkgkey.ClusterAdminClusterRoleName},
	}
	r, c := newDefaultRBACReconciler(t, "capa", stale)

	reconcileDefaultRBAC(t, r)

	err := c.Get(ctx, client.ObjectKey{Name: stale.Name}, &rbacv1.ClusterRoleBinding{})
	if !apierrors.IsNotFound(err) {
		t.Fatalf("expected ClusterRoleBinding %s to be deleted, got %v", stale.Name, err)
	}
	rb := &rbacv1.RoleBinding{}
	if err := c.Get(ctx, client.ObjectKey{Name: pkgkey.WriteAllCustomerGroupRoleBindingName(), Namespace: pkgkey.DefaultNamespaceName}, rb); err != nil {
		t.Fatalf("expected RoleBinding %s in default: %v", pkgkey.WriteAllCustomerGroupRoleBindingName(), err)
	}
	if !slices.Equal(dnsCustomerAdmins, rb.Subjects) || rb.RoleRef.Name != pkgkey.ClusterAdminClusterRoleName {
		t.Fatalf("unexpected RoleBinding %s: subjects %v, roleRef %v", rb.Name, rb.Subjects, rb.RoleRef)
	}
}

// Ported from service/controller/defaultnamespace/resource/usergroups/create_test.go:
// with only reader groups configured, they get read-all and nothing else.
func TestDefaultRBACReconciler_CustomerReadersOnly(t *testing.T) {
	ctx := context.Background()
	readers := []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: "Group", Name: "readers"}}
	r, c := newDefaultRBACReconciler(t, "capa")
	r.CustomerAdminSubjects = nil
	r.CustomerReaderSubjects = readers

	reconcileDefaultRBAC(t, r)

	crb := &rbacv1.ClusterRoleBinding{}
	if err := c.Get(ctx, client.ObjectKey{Name: pkgkey.ReadAllCustomerGroupClusterRoleBindingName()}, crb); err != nil {
		t.Fatalf("expected read-all customer binding: %v", err)
	}
	if !slices.Equal(readers, crb.Subjects) {
		t.Fatalf("unexpected subjects - expected %v, received %v", readers, crb.Subjects)
	}
	err := c.Get(ctx, client.ObjectKey{Name: pkgkey.WriteOrganizationsCustomerGroupClusterRoleBindingName()}, &rbacv1.ClusterRoleBinding{})
	if !apierrors.IsNotFound(err) {
		t.Fatalf("expected no write-organizations customer binding, got %v", err)
	}
}

// Ported from service/controller/defaultnamespace/resource/clusterroles/create_test.go
// (case 2): read-all follows the discovered resources.
func TestDefaultRBACReconciler_ReadAllFromDiscovery(t *testing.T) {
	discoveryClient := newFakeDiscovery(
		apiResource("", "v1", "pods"),
		apiResource("", "v1", "configmaps"),
		apiResource("", "v1", "secrets"),
	)
	r, c := newDefaultRBACReconciler(t, "capa")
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
	checkReadAllResources(t, c, []string{"pods", "deployments", "pods/log"})
}

// Every write to read-all triggers another reconcile, so a different
// discovery order must not rewrite it.
func TestDefaultRBACReconciler_ReadAllIgnoresDiscoveryOrder(t *testing.T) {
	ctx := context.Background()
	pods := apiResource("", "v1", "pods")
	deployments := apiResource("apps", "v1", "deployments")
	discoveryClient := newFakeDiscovery(deployments, pods)
	r, c := newDefaultRBACReconciler(t, "capa")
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

func TestDefaultRBACReconciler_RequiresDiscovery(t *testing.T) {
	r, _ := newDefaultRBACReconciler(t, "capa")
	r.DiscoveryClient = nil

	if _, err := r.Reconcile(context.Background(), reconcile.Request{}); err == nil {
		t.Fatal("expected an error without a discovery client")
	}
}

func TestDefaultRBACReconciler_WriteFluxResources(t *testing.T) {
	r, c := newDefaultRBACReconciler(t, "capa")
	reconcileDefaultRBAC(t, r)

	cr := &rbacv1.ClusterRole{}
	if err := c.Get(context.Background(), client.ObjectKey{Name: pkgkey.WriteFluxResourcesPermissionsName}, cr); err != nil {
		t.Fatalf("getting ClusterRole: %v", err)
	}
	if len(cr.Rules) != 1 {
		t.Fatalf("expected one rule, got %v", cr.Rules)
	}
	if !slices.Contains(cr.Rules[0].APIGroups, "kustomize.toolkit.fluxcd.io") {
		t.Errorf("expected API group kustomize.toolkit.fluxcd.io, got %v", cr.Rules[0].APIGroups)
	}
	if !slices.Contains(cr.Rules[0].Resources, "ocirepositories") {
		t.Errorf("expected resource ocirepositories, got %v", cr.Rules[0].Resources)
	}
}

func TestDefaultRBACReconciler_WriteKyvernoGeneratedExternalSecrets(t *testing.T) {
	r, c := newDefaultRBACReconciler(t, "capa")
	reconcileDefaultRBAC(t, r)

	cr := &rbacv1.ClusterRole{}
	if err := c.Get(context.Background(), client.ObjectKey{Name: pkgkey.WriteKyvernoGeneratedESOResourcesPermissionsName}, cr); err != nil {
		t.Fatalf("getting ClusterRole: %v", err)
	}
	if _, ok := cr.Labels[k8smetadata.DisplayInUserInterface]; ok {
		t.Errorf("expected no %s label, got %v", k8smetadata.DisplayInUserInterface, cr.Labels)
	}
	want := []rbacv1.PolicyRule{
		{APIGroups: []string{"external-secrets.io"}, Resources: []string{"externalsecrets", "secretstores"}, Verbs: []string{"get", "list", "watch", "create", "update", "patch", "delete"}},
		{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get", "list", "watch"}},
	}
	if !reflect.DeepEqual(cr.Rules, want) {
		t.Errorf("unexpected rules - expected %v, received %v", want, cr.Rules)
	}
}

// Ported from service/controller/defaultnamespace/resource/clusterroles/create_test.go
// (Test_ClusterRoleLabeling).
func TestDefaultRBACReconciler_LabelsClusterAdmin(t *testing.T) {
	ctx := context.Background()
	r, c := newDefaultRBACReconciler(t, "capa")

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

func TestDefaultRBACReconciler_UpdatesRoleBindingTemplates(t *testing.T) {
	ctx := context.Background()
	stale := &v1alpha1.RoleBindingTemplate{
		ObjectMeta: metav1.ObjectMeta{Name: pkgkey.FluxReconcilerRoleBindingName},
		Spec: v1alpha1.RoleBindingTemplateSpec{Template: v1alpha1.RoleBindingTemplateResource{
			Metadata: v1alpha1.RoleBindingTemplateMetadata{Name: pkgkey.FluxReconcilerRoleBindingName},
			Subjects: []rbacv1.Subject{{Kind: "ServiceAccount", Name: "old", Namespace: pkgkey.FluxNamespaceName}},
			RoleRef:  rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: pkgkey.ClusterAdminClusterRoleName},
		}},
	}
	r, c := newDefaultRBACReconciler(t, "capa", stale)

	reconcileDefaultRBAC(t, r)

	got := &v1alpha1.RoleBindingTemplate{}
	if err := c.Get(ctx, client.ObjectKey{Name: stale.Name}, got); err != nil {
		t.Fatalf("getting RoleBindingTemplate: %v", err)
	}
	var names []string
	for _, s := range got.Spec.Template.Subjects {
		names = append(names, s.Name)
	}
	if !slices.Equal(pkgkey.FluxReconcilerServiceAccounts, names) {
		t.Fatalf("unexpected subjects - expected %v, received %v", pkgkey.FluxReconcilerServiceAccounts, names)
	}
}

// One failing write must not keep the other objects from being reconciled.
func TestDefaultRBACReconciler_ContinuesAfterFailedWrite(t *testing.T) {
	ctx := context.Background()
	r, c := newDefaultRBACReconciler(t, "capa")
	r.Client = interceptor.NewClient(c.(client.WithWatch), interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if obj.GetName() == pkgkey.WriteOrganizationsPermissionsName {
				return errors.New("rejected")
			}
			return c.Create(ctx, obj, opts...)
		},
	})

	_, err := r.Reconcile(ctx, reconcile.Request{})
	if err == nil || !strings.Contains(err.Error(), "rejected") {
		t.Fatalf("expected the failed write to be reported, got %v", err)
	}
	for _, rbt := range []string{pkgkey.FluxCRDRoleBindingName, pkgkey.FluxReconcilerRoleBindingName} {
		if err := c.Get(ctx, client.ObjectKey{Name: rbt}, &v1alpha1.RoleBindingTemplate{}); err != nil {
			t.Errorf("expected RoleBindingTemplate %s despite the failed write: %v", rbt, err)
		}
	}
}

// newDefaultRBACReconciler returns a reconciler for a cluster with the
// built-in cluster-admin ClusterRole.
func newDefaultRBACReconciler(t *testing.T, provider string, objects ...client.Object) (*DefaultRBACReconciler, client.Client) {
	t.Helper()
	s := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{clientgoscheme.AddToScheme, security.AddToScheme, v1alpha1.AddToScheme} {
		if err := add(s); err != nil {
			t.Fatal(err)
		}
	}
	objects = append(objects,
		&rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: pkgkey.ClusterAdminClusterRoleName, Labels: map[string]string{}}},
	)
	c := clientfake.NewClientBuilder().WithScheme(s).WithObjects(objects...).Build()
	return &DefaultRBACReconciler{
		Client:                 c,
		Scheme:                 s,
		DiscoveryClient:        newFakeDiscovery(),
		CustomerAdminSubjects:  dnsCustomerAdmins,
		CustomerReaderSubjects: dnsCustomerAdmins,
		GSAdminSubjects:        dnsGSAdmins,
		Provider:               provider,
	}, c
}

func reconcileDefaultRBAC(t *testing.T, r *DefaultRBACReconciler) reconcile.Result {
	t.Helper()
	result, err := r.Reconcile(context.Background(), reconcile.Request{})
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	return result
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

func checkCount(t *testing.T, what string, expected, received int) {
	t.Helper()
	if expected != received {
		t.Errorf("unexpected number of %s - expected %d, received %d", what, expected, received)
	}
}

func TestDefaultRBACManagedPredicate(t *testing.T) {
	managed := map[string]string{k8smetadata.ManagedBy: project.Name()}
	p := defaultRBACManagedPredicate()

	testCases := []struct {
		name     string
		obj      client.Object
		expected bool
	}{
		{
			name:     "managed object",
			obj:      &rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "x", Labels: managed}},
			expected: true,
		},
		{
			name:     "unmanaged object",
			obj:      &rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "x"}},
			expected: false,
		},
		{
			name:     "built-in ClusterRole",
			obj:      &rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: pkgkey.ClusterAdminClusterRoleName}},
			expected: true,
		},
		{
			name:     "other kind named like a built-in ClusterRole",
			obj:      &rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: pkgkey.ClusterAdminClusterRoleName}},
			expected: false,
		},
		{
			name:     "managed ServiceAccount",
			obj:      &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "x", Namespace: "default", Labels: managed}},
			expected: true,
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			if got := p.Create(event.CreateEvent{Object: tc.obj}); got != tc.expected {
				t.Errorf("create: expected %v, got %v", tc.expected, got)
			}
			if got := p.Delete(event.DeleteEvent{Object: tc.obj}); got != tc.expected {
				t.Errorf("delete: expected %v, got %v", tc.expected, got)
			}
		})
	}

	t.Run("managed-by label removed", func(t *testing.T) {
		old := &rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: pkgkey.DefaultReadAllPermissionsName, Labels: managed}}
		updated := old.DeepCopy()
		updated.Labels = nil
		if !p.Update(event.UpdateEvent{ObjectOld: old, ObjectNew: updated}) {
			t.Error("expected removing the managed-by label to trigger a reconcile")
		}
	})
}

// fakeDiscovery returns a fixed list of resources from
// ServerPreferredResources, which client-go's fake discovery client does not
// implement. Calling any other method panics.
type fakeDiscovery struct {
	discovery.DiscoveryInterface
	lists []*metav1.APIResourceList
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
	return d.lists, nil
}

func apiResource(group, version, name string) metav1.APIResource {
	return metav1.APIResource{Name: name, Group: group, Version: version, Verbs: []string{"get", "list", "watch"}}
}
