package controller

import (
	"cmp"
	"context"
	"fmt"
	"slices"

	k8smetadata "github.com/giantswarm/k8smetadata/pkg/label"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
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

func uniqueSubjectsFromRBs(rbs []rbacv1.RoleBinding) []rbacv1.Subject {
	seen := map[string]struct{}{}
	var out []rbacv1.Subject
	for _, rb := range rbs {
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

// deleteIfExists deletes obj, identified by its name and namespace. It reads
// obj first, which the manager's client serves from its cache, so it sends a
// delete request only when obj exists.
func deleteIfExists(ctx context.Context, c client.Client, obj client.Object) error {
	if err := c.Get(ctx, client.ObjectKeyFromObject(obj), obj); err != nil {
		if apierrors.IsNotFound(err) {
			return nil
		}
		return err
	}
	if err := c.Delete(ctx, obj); err != nil {
		return client.IgnoreNotFound(err)
	}
	logf.FromContext(ctx).Info("deleted object", "type", fmt.Sprintf("%T", obj), "object", client.ObjectKeyFromObject(obj))
	return nil
}
