package controller

import (
	"testing"

	k8smetadata "github.com/giantswarm/k8smetadata/pkg/label"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"

	pkgkey "github.com/giantswarm/rbac-operator/pkg/key"
	"github.com/giantswarm/rbac-operator/pkg/project"
)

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
