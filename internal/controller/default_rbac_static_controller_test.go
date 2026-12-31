package controller

import (
	"context"
	"errors"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"

	k8smetadata "github.com/giantswarm/k8smetadata/pkg/label"
	security "github.com/giantswarm/organization-operator/api/v1alpha1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	apimeta "k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"sigs.k8s.io/controller-runtime/pkg/client"
	clientfake "sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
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
func TestDefaultRBACStaticReconciler_CreatesResources(t *testing.T) {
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
			expectedClusterRoles:         10, // including the built-in cluster-admin, without read-all
			expectedClusterRoleBindings:  10,
			expectedRoles:                1,
			expectedRoleBindings:         2,
			expectedRoleBindingTemplates: 3,
		},
		{
			name:                         "no AWS resources on other providers",
			provider:                     "capz",
			expectedClusterRoles:         9,
			expectedClusterRoleBindings:  8,
			expectedRoles:                1,
			expectedRoleBindings:         2,
			expectedRoleBindingTemplates: 3,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			r, c := newDefaultRBACStaticReconciler(t, tc.provider)

			result := reconcileDefaultRBACStatic(t, r)
			if !result.IsZero() {
				t.Fatalf("expected no requeue, changes are picked up by watches, got %v", result)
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
// (case 1, from #818): customer admins keep cluster-admin in the default
// namespace, but not on the whole cluster.
func TestDefaultRBACStaticReconciler_CustomerAdminsInDefaultNamespace(t *testing.T) {
	ctx := context.Background()
	r, c := newDefaultRBACStaticReconciler(t, "capa")

	reconcileDefaultRBACStatic(t, r)

	err := c.Get(ctx, client.ObjectKey{Name: pkgkey.WriteAllCustomerGroupClusterRoleBindingName()}, &rbacv1.ClusterRoleBinding{})
	if !apierrors.IsNotFound(err) {
		t.Fatalf("expected no ClusterRoleBinding %s, got %v", pkgkey.WriteAllCustomerGroupClusterRoleBindingName(), err)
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
func TestDefaultRBACStaticReconciler_CustomerReadersOnly(t *testing.T) {
	ctx := context.Background()
	readers := []rbacv1.Subject{{APIGroup: rbacv1.GroupName, Kind: "Group", Name: "readers"}}
	r, c := newDefaultRBACStaticReconciler(t, "capa")
	r.CustomerAdminSubjects = nil
	r.CustomerReaderSubjects = readers

	reconcileDefaultRBACStatic(t, r)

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

func TestDefaultRBACStaticReconciler_WriteFluxResources(t *testing.T) {
	r, c := newDefaultRBACStaticReconciler(t, "capa")
	reconcileDefaultRBACStatic(t, r)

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

func TestDefaultRBACStaticReconciler_WriteKyvernoGeneratedExternalSecrets(t *testing.T) {
	r, c := newDefaultRBACStaticReconciler(t, "capa")
	reconcileDefaultRBACStatic(t, r)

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

func TestDefaultRBACStaticReconciler_UpdatesRoleBindingTemplates(t *testing.T) {
	ctx := context.Background()
	stale := &v1alpha1.RoleBindingTemplate{
		ObjectMeta: metav1.ObjectMeta{Name: pkgkey.FluxReconcilerRoleBindingName},
		Spec: v1alpha1.RoleBindingTemplateSpec{Template: v1alpha1.RoleBindingTemplateResource{
			Metadata: v1alpha1.RoleBindingTemplateMetadata{Name: pkgkey.FluxReconcilerRoleBindingName},
			Subjects: []rbacv1.Subject{{Kind: "ServiceAccount", Name: "old", Namespace: pkgkey.FluxNamespaceName}},
			RoleRef:  rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: pkgkey.ClusterAdminClusterRoleName},
		}},
	}
	r, c := newDefaultRBACStaticReconciler(t, "capa", stale)

	reconcileDefaultRBACStatic(t, r)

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
func TestDefaultRBACStaticReconciler_ContinuesAfterFailedWrite(t *testing.T) {
	ctx := context.Background()
	r, c := newDefaultRBACStaticReconciler(t, "capa")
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

func TestDefaultRBACStaticReconciler_DeletesObsoleteClusterRoles(t *testing.T) {
	var objs []client.Object
	for _, name := range obsoleteClusterRoles {
		objs = append(objs, &rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: name}})
	}
	r, c := newDefaultRBACStaticReconciler(t, "capa", objs...)

	reconcileDefaultRBACStatic(t, r)

	for _, name := range obsoleteClusterRoles {
		err := c.Get(context.Background(), client.ObjectKey{Name: name}, &rbacv1.ClusterRole{})
		if !apierrors.IsNotFound(err) {
			t.Errorf("expected ClusterRole %s to be deleted, got: %v", name, err)
		}
	}
}

// newDefaultRBACClient returns a fake client for a cluster with the built-in
// cluster-admin ClusterRole.
func newDefaultRBACClient(t *testing.T, objects ...client.Object) client.Client {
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
	return clientfake.NewClientBuilder().WithScheme(s).WithObjects(objects...).Build()
}

func newDefaultRBACStaticReconciler(t *testing.T, provider string, objects ...client.Object) (*DefaultRBACStaticReconciler, client.Client) {
	t.Helper()
	c := newDefaultRBACClient(t, objects...)
	return &DefaultRBACStaticReconciler{
		Client:                 c,
		CustomerAdminSubjects:  dnsCustomerAdmins,
		CustomerReaderSubjects: dnsCustomerAdmins,
		GSAdminSubjects:        dnsGSAdmins,
		Provider:               provider,
	}, c
}

func reconcileDefaultRBACStatic(t *testing.T, r *DefaultRBACStaticReconciler) reconcile.Result {
	t.Helper()
	result, err := r.Reconcile(context.Background(), reconcile.Request{})
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	return result
}

func checkCount(t *testing.T, what string, expected, received int) {
	t.Helper()
	if expected != received {
		t.Errorf("unexpected number of %s - expected %d, received %d", what, expected, received)
	}
}

func TestObjectKeyPredicate(t *testing.T) {
	r, _ := newDefaultRBACStaticReconciler(t, "capa")
	objs := r.staticRBACObjects()
	roleBindings := objectKeyPredicate(objs.roleBindings)
	templates := objectKeyPredicate(objs.roleBindingTemplates)

	// The automation RoleBinding in default and the flux RoleBindingTemplate
	// share a name.
	name := pkgkey.WriteAllAutomationSARoleBindingName()

	testCases := []struct {
		name      string
		predicate predicate.Predicate
		obj       client.Object
		expected  bool
	}{
		{
			name:      "own RoleBinding",
			predicate: roleBindings,
			obj:       &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: pkgkey.DefaultNamespaceName}},
			expected:  true,
		},
		{
			name:      "RoleBinding with the same name in another namespace",
			predicate: roleBindings,
			obj:       &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "org-acme"}},
			expected:  false,
		},
		{
			name:      "own RoleBindingTemplate",
			predicate: templates,
			obj:       &v1alpha1.RoleBindingTemplate{ObjectMeta: metav1.ObjectMeta{Name: name}},
			expected:  true,
		},
		{
			name:      "RoleBindingTemplate with the key of the RoleBinding",
			predicate: templates,
			obj:       &v1alpha1.RoleBindingTemplate{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: pkgkey.DefaultNamespaceName}},
			expected:  false,
		},
		{
			name:      "own ClusterRole without labels",
			predicate: objectKeyPredicate(objs.clusterRoles),
			obj:       &rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: pkgkey.WriteSilencesPermissionsName}},
			expected:  true,
		},
		{
			name:      "built-in ClusterRole, handled by default_rbac",
			predicate: objectKeyPredicate(objs.clusterRoles),
			obj:       &rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: pkgkey.ClusterAdminClusterRoleName}},
			expected:  false,
		},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.predicate.Create(event.CreateEvent{Object: tc.obj}); got != tc.expected {
				t.Errorf("create: expected %v, got %v", tc.expected, got)
			}
			if got := tc.predicate.Delete(event.DeleteEvent{Object: tc.obj}); got != tc.expected {
				t.Errorf("delete: expected %v, got %v", tc.expected, got)
			}
		})
	}
}

// Reconcile reverts what the operator sets, and keeps labels and annotations
// added by others.
func TestDefaultRBACStaticReconciler_KeepsForeignMetadataAndRevertsDrift(t *testing.T) {
	name := pkgkey.WriteSilencesAutomationSARoleBindingName()
	automationSA := []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Name: pkgkey.AutomationServiceAccountName, Namespace: pkgkey.DefaultNamespaceName}}
	existing := &rbacv1.ClusterRoleBinding{
		ObjectMeta: metav1.ObjectMeta{
			Name:        name,
			Labels:      map[string]string{"other": "label", k8smetadata.ManagedBy: "someone-else"},
			Annotations: map[string]string{"other": "annotation"},
		},
		RoleRef:  rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: pkgkey.WriteSilencesPermissionsName},
		Subjects: append(slices.Clone(automationSA), dnsCustomerAdmins...),
	}
	r, c := newDefaultRBACStaticReconciler(t, "capa", existing)
	reconcileDefaultRBACStatic(t, r)

	got := &rbacv1.ClusterRoleBinding{}
	if err := c.Get(context.Background(), client.ObjectKey{Name: name}, got); err != nil {
		t.Fatal(err)
	}
	if want := map[string]string{"other": "label", k8smetadata.ManagedBy: project.Name()}; !maps.Equal(got.Labels, want) {
		t.Errorf("labels: expected %v, got %v", want, got.Labels)
	}
	if want := map[string]string{"other": "annotation"}; !maps.Equal(got.Annotations, want) {
		t.Errorf("annotations: expected %v, got %v", want, got.Annotations)
	}
	if !slices.Equal(got.Subjects, automationSA) {
		t.Errorf("subjects: expected %v, got %v", automationSA, got.Subjects)
	}

	// A second reconcile finds nothing to change.
	rv := got.ResourceVersion
	reconcileDefaultRBACStatic(t, r)
	if err := c.Get(context.Background(), client.ObjectKey{Name: name}, got); err != nil {
		t.Fatal(err)
	}
	if got.ResourceVersion != rv {
		t.Error("expected no write when nothing changed")
	}
}
