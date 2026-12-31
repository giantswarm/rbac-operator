package controller

import (
	"context"
	"fmt"

	"github.com/giantswarm/k8smetadata/pkg/annotation"
	"github.com/giantswarm/k8smetadata/pkg/label"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	pkgkey "github.com/giantswarm/rbac-operator/pkg/key"
	"github.com/giantswarm/rbac-operator/pkg/project"
)

// CrossplaneReconciler manages the ClusterRoleBinding that grants customer admin groups and
// the automation ServiceAccount from every org namespace access to the crossplane-edit ClusterRole.
type CrossplaneReconciler struct {
	client.Client
	Scheme *runtime.Scheme

	CustomerAdminSubjects               []rbacv1.Subject
	CrossplaneBindTriggeringClusterRole string
}

// +kubebuilder:rbac:groups="rbac.authorization.k8s.io",resources=clusterroles,verbs=get;list;watch
// +kubebuilder:rbac:groups="rbac.authorization.k8s.io",resources=clusterroles/finalizers,verbs=update
// +kubebuilder:rbac:groups="rbac.authorization.k8s.io",resources=clusterrolebindings,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="",resources=namespaces,verbs=get;list;watch

func (r *CrossplaneReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	cr := &rbacv1.ClusterRole{}
	if err := r.Get(ctx, req.NamespacedName, cr); err != nil {
		if apierrors.IsNotFound(err) {
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, fmt.Errorf("getting ClusterRole %s: %w", req.Name, err)
	}

	if !cr.DeletionTimestamp.IsZero() {
		return ctrl.Result{}, nil
	}

	subjects, err := r.buildSubjects(ctx)
	if err != nil {
		return ctrl.Result{}, err
	}

	crb := &rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{
		Name: pkgkey.CrossplaneBindClusterRoleBindingName(r.CrossplaneBindTriggeringClusterRole),
	}}
	result, err := createOrUpdateBinding(ctx, r.Client, crb, &crb.RoleRef, func() error {
		metav1.SetMetaDataLabel(&crb.ObjectMeta, label.ManagedBy, project.Name())
		metav1.SetMetaDataAnnotation(&crb.ObjectMeta, annotation.Notes, "Grants customer's cluster-admin permissions to use crossplane rbac-manager managed crossplane:edit ClusterRole")
		crb.Subjects = subjects
		crb.RoleRef = rbacv1.RoleRef{
			APIGroup: rbacv1.GroupName,
			Kind:     "ClusterRole",
			Name:     r.CrossplaneBindTriggeringClusterRole,
		}
		return controllerutil.SetControllerReference(cr, crb, r.Scheme)
	})
	if err != nil {
		return ctrl.Result{}, fmt.Errorf("creating or updating ClusterRoleBinding %s: %w", crb.Name, err)
	}
	if result != controllerutil.OperationResultNone {
		logf.FromContext(ctx).Info("ClusterRoleBinding "+string(result), "object", client.ObjectKeyFromObject(crb))
	}

	return ctrl.Result{}, nil
}

// buildSubjects collects: automation SA from default namespace, automation SAs from all org
// namespaces that aren't being deleted, and all customer admin groups.
func (r *CrossplaneReconciler) buildSubjects(ctx context.Context) ([]rbacv1.Subject, error) {
	subjects := []rbacv1.Subject{{
		Kind:      rbacv1.ServiceAccountKind,
		Name:      pkgkey.AutomationServiceAccountName,
		Namespace: pkgkey.DefaultNamespaceName,
	}}

	nsList := &corev1.NamespaceList{}
	if err := r.List(ctx, nsList, client.HasLabels{label.Organization}); err != nil {
		return nil, fmt.Errorf("listing organization namespaces: %w", err)
	}
	for _, ns := range nsList.Items {
		if !ns.DeletionTimestamp.IsZero() {
			continue
		}
		subjects = append(subjects, rbacv1.Subject{
			Kind:      rbacv1.ServiceAccountKind,
			Name:      pkgkey.AutomationServiceAccountName,
			Namespace: ns.Name,
		})
	}

	subjects = append(subjects, r.CustomerAdminSubjects...)

	sortSubjects(subjects)

	return subjects, nil
}

// SetupWithManager registers the reconciler. Watches the triggering ClusterRole as primary.
// When an org namespace is created or deleted, the ClusterRole is enqueued so the
// ClusterRoleBinding is rebuilt with the current set of org automation SAs.
func (r *CrossplaneReconciler) SetupWithManager(mgr ctrl.Manager) error {
	clusterRoles := []*rbacv1.ClusterRole{
		{ObjectMeta: metav1.ObjectMeta{Name: r.CrossplaneBindTriggeringClusterRole}},
	}

	// Owns enqueues the owner of any ClusterRoleBinding controlled by a ClusterRole,
	// so limit it to the one binding this controller manages. The name is immutable,
	// unlike a label, so a change to the object cannot make the predicate miss it.
	clusterRoleBindings := []*rbacv1.ClusterRoleBinding{
		{ObjectMeta: metav1.ObjectMeta{Name: pkgkey.CrossplaneBindClusterRoleBindingName(r.CrossplaneBindTriggeringClusterRole)}},
	}

	nsMapper := handler.MapFunc(func(ctx context.Context, obj client.Object) []reconcile.Request {
		return []reconcile.Request{{NamespacedName: types.NamespacedName{Name: r.CrossplaneBindTriggeringClusterRole}}}
	})

	orgNamespace := predicate.NewPredicateFuncs(func(obj client.Object) bool {
		_, ok := obj.GetLabels()[label.Organization]
		return ok
	})

	return ctrl.NewControllerManagedBy(mgr).
		Named("crossplane").
		For(&rbacv1.ClusterRole{}, builder.WithPredicates(objectKeyPredicate(clusterRoles))).
		Owns(&rbacv1.ClusterRoleBinding{}, builder.WithPredicates(objectKeyPredicate(clusterRoleBindings))).
		Watches(&corev1.Namespace{}, handler.EnqueueRequestsFromMapFunc(nsMapper), builder.WithPredicates(orgNamespace)).
		Complete(r)
}
