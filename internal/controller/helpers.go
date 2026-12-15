package controller

import (
	"cmp"
	"fmt"
	"slices"

	k8smetadata "github.com/giantswarm/k8smetadata/pkg/label"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/predicate"

	"github.com/giantswarm/rbac-operator/pkg/project"
)

// applyMetadata adds the managed-by label and the labels and annotations of
// desired to obj. Labels and annotations set by others are left alone.
func applyMetadata(obj *metav1.ObjectMeta, desired metav1.ObjectMeta) {
	metav1.SetMetaDataLabel(obj, k8smetadata.ManagedBy, project.Name())
	for k, v := range desired.Labels {
		metav1.SetMetaDataLabel(obj, k, v)
	}
	for k, v := range desired.Annotations {
		metav1.SetMetaDataAnnotation(obj, k, v)
	}
}

// objectKeyPredicate matches the given objects by namespace and name.
func objectKeyPredicate[T client.Object](objs []T) predicate.Predicate {
	keys := map[client.ObjectKey]bool{}
	for _, obj := range objs {
		keys[client.ObjectKeyFromObject(obj)] = true
	}
	return predicate.NewPredicateFuncs(func(obj client.Object) bool {
		return keys[client.ObjectKeyFromObject(obj)]
	})
}

// subjectsFromRBsWithClusterRoleRef returns the unique subjects of the
// RoleBindings that reference the given ClusterRole.
func subjectsFromRBsWithClusterRoleRef(rbs []rbacv1.RoleBinding, clusterRoleName string) []rbacv1.Subject {
	return uniqueSubjectsFromRBs(rbs, func(rb rbacv1.RoleBinding) bool {
		return rb.RoleRef.Kind == "ClusterRole" && rb.RoleRef.Name == clusterRoleName
	})
}

func uniqueSubjectsFromRBs(rbs []rbacv1.RoleBinding, rbFilter func(rbacv1.RoleBinding) bool) []rbacv1.Subject {
	seen := map[string]struct{}{}
	var out []rbacv1.Subject
	for _, rb := range rbs {
		if rbFilter != nil && !rbFilter(rb) {
			continue
		}
		for _, s := range rb.Subjects {
			k := fmt.Sprintf("%s/%s/%s", s.Kind, s.Namespace, s.Name)
			if _, ok := seen[k]; !ok {
				seen[k] = struct{}{}
				out = append(out, s)
			}
		}
	}
	sortSubjects(out)
	return out
}

// sortSubjects orders subjects deterministically. Cache lists come back in
// random order, so unsorted subjects would make CreateOrUpdate see a change
// on every reconcile and rewrite the binding.
func sortSubjects(subjects []rbacv1.Subject) {
	slices.SortFunc(subjects, func(a, b rbacv1.Subject) int {
		return cmp.Or(
			cmp.Compare(a.Kind, b.Kind),
			cmp.Compare(a.Namespace, b.Namespace),
			cmp.Compare(a.Name, b.Name),
		)
	})
}
