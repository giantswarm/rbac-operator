package controller

import (
	"context"
	"errors"
	"fmt"
	"testing"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	pkgkey "github.com/giantswarm/rbac-operator/pkg/key"
)

// binding is a RoleBinding or a ClusterRoleBinding and its roleRef.
type binding struct {
	client.Object
	roleRef *rbacv1.RoleRef
}

func newRoleBinding() binding {
	rb := &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "binding", Namespace: pkgkey.DefaultNamespaceName}}
	return binding{rb, &rb.RoleRef}
}

func newClusterRoleBinding() binding {
	crb := &rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "binding"}}
	return binding{crb, &crb.RoleRef}
}

func clusterRoleRef(name string) rbacv1.RoleRef {
	return rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: name}
}

// A binding with another roleRef is replaced, unless mutate sets an owner and
// another object controls it.
func TestCreateOrUpdateBinding_RoleRefChange(t *testing.T) {
	wantedOwner := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "org-example", UID: "owner-uid"}}
	otherOwner := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "org-other", UID: "other-uid"}}

	for _, tc := range []struct {
		name         string
		owner        *corev1.Namespace
		currentOwner *corev1.Namespace
		conflict     bool
	}{
		{name: "no owner wanted, none present"},
		{name: "owner wanted, none present", owner: wantedOwner},
		{name: "owner wanted and present", owner: wantedOwner, currentOwner: wantedOwner},
		{name: "owner wanted, another present", owner: wantedOwner, currentOwner: otherOwner, conflict: true},
	} {
		for _, newBinding := range []func() binding{newRoleBinding, newClusterRoleBinding} {
			current, obj, got := newBinding(), newBinding(), newBinding()
			t.Run(fmt.Sprintf("%T, %s", obj.Object, tc.name), func(t *testing.T) {
				current.SetUID("current-uid")
				current.SetLabels(map[string]string{"set-by": "others"})
				*current.roleRef = clusterRoleRef("previous")
				if tc.currentOwner != nil {
					current.SetOwnerReferences([]metav1.OwnerReference{*metav1.NewControllerRef(tc.currentOwner, corev1.SchemeGroupVersion.WithKind("Namespace"))})
				}
				c := interceptor.NewClient(newDefaultRBACClient(t, current.Object).(client.WithWatch), interceptor.Funcs{Update: rejectRoleRefChanges})

				_, err := createOrUpdateBinding(t.Context(), c, obj.Object, obj.roleRef, func() error {
					*obj.roleRef = clusterRoleRef("wanted")
					if tc.owner == nil {
						return nil
					}
					return controllerutil.SetControllerReference(tc.owner, obj.Object, c.Scheme())
				})

				if err := c.Get(t.Context(), client.ObjectKeyFromObject(current), got.Object); err != nil {
					t.Fatal(err)
				}
				if tc.conflict {
					var conflict *controllerutil.AlreadyOwnedError
					if !errors.As(err, &conflict) || conflict.Owner.Name != tc.currentOwner.Name {
						t.Errorf("expected the error to name the other owner, got %v", err)
					}
					if got.roleRef.Name != "previous" || got.GetUID() != "current-uid" {
						t.Errorf("expected the binding to be left alone, got %v", got.Object)
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				if got.roleRef.Name != "wanted" {
					t.Errorf("expected the binding to be replaced, got %v", got.Object)
				}
				if got.GetLabels()["set-by"] != "others" {
					t.Errorf("expected labels set by others to be kept, got %v", got.GetLabels())
				}
				if tc.owner != nil && !metav1.IsControlledBy(got.Object, tc.owner) {
					t.Errorf("expected the replacement to be controlled by the owner, got %v", got.GetOwnerReferences())
				}
			})
		}
	}
}

// A new binding is only created, not taken for one with another roleRef.
func TestCreateOrUpdateBinding_New(t *testing.T) {
	for _, newBinding := range []func() binding{newRoleBinding, newClusterRoleBinding} {
		obj := newBinding()
		t.Run(fmt.Sprintf("%T", obj.Object), func(t *testing.T) {
			c := interceptor.NewClient(newDefaultRBACClient(t).(client.WithWatch), interceptor.Funcs{
				Delete: func(context.Context, client.WithWatch, client.Object, ...client.DeleteOption) error {
					t.Error("expected no delete")
					return nil
				},
			})
			result, err := createOrUpdateBinding(t.Context(), c, obj.Object, obj.roleRef, func() error {
				*obj.roleRef = clusterRoleRef("wanted")
				return nil
			})
			if err != nil || result != controllerutil.OperationResultCreated {
				t.Errorf("expected the binding to be created, got %q, %v", result, err)
			}
		})
	}
}

// When the replacement cannot be created, the next reconcile creates it.
func TestCreateOrUpdateBinding_RoleRefChange_FailedCreate(t *testing.T) {
	for _, newBinding := range []func() binding{newRoleBinding, newClusterRoleBinding} {
		current, obj, got := newBinding(), newBinding(), newBinding()
		t.Run(fmt.Sprintf("%T", obj.Object), func(t *testing.T) {
			*current.roleRef = clusterRoleRef("previous")
			c := newDefaultRBACClient(t, current.Object)
			rejected := errors.New("rejected")
			failing := interceptor.NewClient(c.(client.WithWatch), interceptor.Funcs{
				Create: func(context.Context, client.WithWatch, client.Object, ...client.CreateOption) error { return rejected },
			})

			mutate := func() error {
				*obj.roleRef = clusterRoleRef("wanted")
				return nil
			}
			if _, err := createOrUpdateBinding(t.Context(), failing, obj.Object, obj.roleRef, mutate); !errors.Is(err, rejected) {
				t.Fatalf("expected the failed create to be reported, got %v", err)
			}
			if _, err := createOrUpdateBinding(t.Context(), c, obj.Object, obj.roleRef, mutate); err != nil {
				t.Fatal(err)
			}
			if err := c.Get(t.Context(), client.ObjectKeyFromObject(current), got.Object); err != nil {
				t.Fatal(err)
			}
			if got.roleRef.Name != "wanted" {
				t.Errorf("expected the binding to be created again, got %v", got.Object)
			}
		})
	}
}
