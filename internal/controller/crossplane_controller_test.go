package controller

import (
	"context"
	"fmt"
	"reflect"
	"testing"

	"github.com/giantswarm/k8sclient/v8/pkg/k8sclienttest"
	"github.com/giantswarm/k8smetadata/pkg/label"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgofake "k8s.io/client-go/kubernetes/fake"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	clientfake "sigs.k8s.io/controller-runtime/pkg/client/fake"

	pkgkey "github.com/giantswarm/rbac-operator/pkg/key"
)

const testCrossplaneClusterRoleName = "crossplane-edit"

var crossplaneEditCR = rbacv1.ClusterRole{
	ObjectMeta: metav1.ObjectMeta{
		Name: testCrossplaneClusterRoleName,
		UID:  "crossplane-edit-uid",
	},
}

var crossplaneClusterRoleBinding = rbacv1.ClusterRoleBinding{
	ObjectMeta: metav1.ObjectMeta{
		Name: pkgkey.CrossplaneBindClusterRoleBindingName(testCrossplaneClusterRoleName),
	},
}

func Test_Reconcile(t *testing.T) {
	tests := []struct {
		name                string
		clusterRole         *rbacv1.ClusterRole
		clusterRoleBindings []*rbacv1.ClusterRoleBinding
	}{
		{
			name:                "creates when CRB not present",
			clusterRole:         &crossplaneEditCR,
			clusterRoleBindings: make([]*rbacv1.ClusterRoleBinding, 0),
		},
		{
			name:                "updates when CRB present",
			clusterRole:         &crossplaneEditCR,
			clusterRoleBindings: []*rbacv1.ClusterRoleBinding{&crossplaneClusterRoleBinding},
		},
	}

	for i, tc := range tests {
		t.Run(fmt.Sprintf("case %d: %s", i, tc.name), func(t *testing.T) {
			var err error

			k8sObj := []runtime.Object{tc.clusterRole}

			var k8sClientFake *k8sclienttest.Clients
			{
				testScheme := runtime.NewScheme()
				err = corev1.AddToScheme(testScheme)
				if err != nil {
					t.Fatalf("error == %#v, want nil", err)
				}
				err = rbacv1.AddToScheme(testScheme)
				if err != nil {
					t.Fatalf("error == %#v, want nil", err)
				}

				ctrlClientObjs := []runtime.Object{tc.clusterRole}
				for _, crb := range tc.clusterRoleBindings {
					ctrlClientObjs = append(ctrlClientObjs, crb)
				}

				k8sClientFake = k8sclienttest.NewClients(k8sclienttest.ClientsConfig{
					CtrlClient: clientfake.NewClientBuilder().WithScheme(testScheme).WithRuntimeObjects(ctrlClientObjs...).Build(),
					K8sClient:  clientgofake.NewSimpleClientset(k8sObj...),
				})
			}

			r := &CrossplaneReconciler{
				Client:                              k8sClientFake.CtrlClient(),
				Scheme:                              k8sClientFake.CtrlClient().Scheme(),
				CrossplaneBindTriggeringClusterRole: testCrossplaneClusterRoleName,
			}
			if err != nil {
				t.Fatalf("error == %#v, want nil", err)
			}

			_, err = r.Reconcile(context.TODO(), ctrl.Request{
				NamespacedName: types.NamespacedName{Name: tc.clusterRole.Name},
			})
			if err != nil {
				t.Fatalf("error == %#v, want nil", err)
			}

			var gotCRB rbacv1.ClusterRoleBinding
			err = k8sClientFake.CtrlClient().Get(context.TODO(), client.ObjectKey{
				Name: pkgkey.CrossplaneBindClusterRoleBindingName(testCrossplaneClusterRoleName),
			}, &gotCRB)

			if errors.IsNotFound(err) {
				t.Fatalf("error == %#v, was not NotFound", err)
			} else if err != nil {
				t.Fatalf("error == %#v, was expecting no error", err)
			}

			wantRoleRef := rbacv1.RoleRef{
				APIGroup: rbacv1.GroupName,
				Kind:     "ClusterRole",
				Name:     testCrossplaneClusterRoleName,
			}
			if !reflect.DeepEqual(gotCRB.RoleRef, wantRoleRef) {
				t.Fatalf("roleRef == %#v, want %#v", gotCRB.RoleRef, wantRoleRef)
			}

			isTrue := true
			wantOwnerRefs := []metav1.OwnerReference{{
				APIVersion:         rbacv1.SchemeGroupVersion.String(),
				Kind:               "ClusterRole",
				Name:               tc.clusterRole.Name,
				UID:                tc.clusterRole.UID,
				Controller:         &isTrue,
				BlockOwnerDeletion: &isTrue,
			}}
			if !reflect.DeepEqual(gotCRB.OwnerReferences, wantOwnerRefs) {
				t.Fatalf("ownerReferences == %#v, want %#v", gotCRB.OwnerReferences, wantOwnerRefs)
			}
		})
	}
}

// The subjects must be in a stable order, otherwise CreateOrUpdate rewrites the
// ClusterRoleBinding on every reconcile.
func Test_BuildSubjectsIsSorted(t *testing.T) {
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	orgNS := func(name string) *corev1.Namespace {
		return &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
			Name:   name,
			Labels: map[string]string{label.Organization: name},
		}}
	}
	r := &CrossplaneReconciler{
		Client: clientfake.NewClientBuilder().WithScheme(scheme).
			WithObjects(orgNS("org-b"), orgNS("org-a")).Build(),
		CustomerAdminGroups: []rbacv1.Subject{
			{APIGroup: rbacv1.GroupName, Kind: "Group", Name: "z-admins"},
			{APIGroup: rbacv1.GroupName, Kind: "Group", Name: "a-admins"},
		},
	}

	got, err := r.buildSubjects(context.TODO())
	if err != nil {
		t.Fatalf("error == %#v, want nil", err)
	}

	sa := func(namespace string) rbacv1.Subject {
		return rbacv1.Subject{Kind: "ServiceAccount", Name: pkgkey.AutomationServiceAccountName, Namespace: namespace}
	}
	expected := []rbacv1.Subject{
		{APIGroup: rbacv1.GroupName, Kind: "Group", Name: "a-admins"},
		{APIGroup: rbacv1.GroupName, Kind: "Group", Name: "z-admins"},
		sa(pkgkey.DefaultNamespaceName),
		sa("org-a"),
		sa("org-b"),
	}
	if !reflect.DeepEqual(expected, got) {
		t.Fatalf("unexpected subjects\nexpected %v\nreceived %v", expected, got)
	}
}
