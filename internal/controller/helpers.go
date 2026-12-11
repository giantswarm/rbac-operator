package controller

import (
	k8smetadata "github.com/giantswarm/k8smetadata/pkg/label"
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
