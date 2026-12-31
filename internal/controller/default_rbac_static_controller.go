package controller

import (
	"context"
	"errors"
	"fmt"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/util/workqueue"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	"sigs.k8s.io/controller-runtime/pkg/source"

	"github.com/giantswarm/rbac-operator/api/v1alpha1"
)

// DefaultRBACStaticReconciler manages the static default RBAC the operator
// always provides, independent of any organization or cluster: the global
// ClusterRoles, the automation ServiceAccount, the access group bindings and
// the flux RoleBindingTemplates. Some of these live in the default namespace,
// but the controller does not reconcile that namespace. It watches the objects
// it manages and recreates all of them on any change.
type DefaultRBACStaticReconciler struct {
	client.Client
	CustomerAdminSubjects  []rbacv1.Subject
	CustomerReaderSubjects []rbacv1.Subject
	GSAdminSubjects        []rbacv1.Subject
	Provider               string
}

// +kubebuilder:rbac:groups="",resources=serviceaccounts,verbs=get;list;watch;create;update;patch
// +kubebuilder:rbac:groups="rbac.authorization.k8s.io",resources=clusterroles,verbs=get;list;watch;create;update;patch;delete;bind;escalate
// +kubebuilder:rbac:groups="rbac.authorization.k8s.io",resources=clusterrolebindings,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="rbac.authorization.k8s.io",resources=roles,verbs=get;list;watch;create;update;patch;bind;escalate
// +kubebuilder:rbac:groups="rbac.authorization.k8s.io",resources=rolebindings,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="auth.giantswarm.io",resources=rolebindingtemplates,verbs=get;list;watch;create;update;patch

// Reconcile ignores the request and always reconciles all of the static
// default RBAC. Every object is tried, so one failing write does not keep the
// others from being reconciled.
func (r *DefaultRBACStaticReconciler) Reconcile(ctx context.Context, _ ctrl.Request) (ctrl.Result, error) {
	log := logf.FromContext(ctx)

	objs := r.staticRBACObjects()
	var errs []error

	for _, desired := range objs.serviceAccounts {
		sa := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: desired.Name, Namespace: desired.Namespace}}
		result, err := ctrl.CreateOrUpdate(ctx, r.Client, sa, func() error {
			applyMetadata(&sa.ObjectMeta, desired.ObjectMeta)
			return nil
		})
		if err != nil {
			errs = append(errs, fmt.Errorf("creating or updating ServiceAccount %s/%s: %w", desired.Namespace, desired.Name, err))
		} else if result != controllerutil.OperationResultNone {
			log.Info("ServiceAccount "+string(result), "object", client.ObjectKeyFromObject(sa))
		}
	}

	for _, desired := range objs.clusterRoles {
		cr := &rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: desired.Name}}
		result, err := ctrl.CreateOrUpdate(ctx, r.Client, cr, func() error {
			applyMetadata(&cr.ObjectMeta, desired.ObjectMeta)
			cr.Rules = desired.Rules
			return nil
		})
		if err != nil {
			errs = append(errs, fmt.Errorf("creating or updating ClusterRole %s: %w", desired.Name, err))
		} else if result != controllerutil.OperationResultNone {
			log.Info("ClusterRole "+string(result), "object", client.ObjectKeyFromObject(cr))
		}
	}

	for _, name := range obsoleteClusterRoles {
		cr := &rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: name}}
		if err := deleteIfExists(ctx, r.Client, cr); err != nil {
			errs = append(errs, fmt.Errorf("deleting ClusterRole %s: %w", name, err))
		}
	}

	for _, desired := range objs.clusterRoleBindings {
		crb := &rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: desired.Name}}
		result, err := createOrUpdateBinding(ctx, r.Client, crb, &crb.RoleRef, func() error {
			applyMetadata(&crb.ObjectMeta, desired.ObjectMeta)
			crb.Subjects = desired.Subjects
			crb.RoleRef = desired.RoleRef
			return nil
		})
		if err != nil {
			errs = append(errs, fmt.Errorf("creating or updating ClusterRoleBinding %s: %w", desired.Name, err))
		} else if result != controllerutil.OperationResultNone {
			log.Info("ClusterRoleBinding "+string(result), "object", client.ObjectKeyFromObject(crb))
		}
	}

	for _, desired := range objs.roles {
		role := &rbacv1.Role{ObjectMeta: metav1.ObjectMeta{Name: desired.Name, Namespace: desired.Namespace}}
		result, err := ctrl.CreateOrUpdate(ctx, r.Client, role, func() error {
			applyMetadata(&role.ObjectMeta, desired.ObjectMeta)
			role.Rules = desired.Rules
			return nil
		})
		if err != nil {
			errs = append(errs, fmt.Errorf("creating or updating Role %s/%s: %w", desired.Namespace, desired.Name, err))
		} else if result != controllerutil.OperationResultNone {
			log.Info("Role "+string(result), "object", client.ObjectKeyFromObject(role))
		}
	}

	for _, desired := range objs.roleBindings {
		rb := &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Name: desired.Name, Namespace: desired.Namespace}}
		result, err := createOrUpdateBinding(ctx, r.Client, rb, &rb.RoleRef, func() error {
			applyMetadata(&rb.ObjectMeta, desired.ObjectMeta)
			rb.Subjects = desired.Subjects
			rb.RoleRef = desired.RoleRef
			return nil
		})
		if err != nil {
			errs = append(errs, fmt.Errorf("creating or updating RoleBinding %s/%s: %w", desired.Namespace, desired.Name, err))
		} else if result != controllerutil.OperationResultNone {
			log.Info("RoleBinding "+string(result), "object", client.ObjectKeyFromObject(rb))
		}
	}

	for _, desired := range objs.roleBindingTemplates {
		rbt := &v1alpha1.RoleBindingTemplate{ObjectMeta: metav1.ObjectMeta{Name: desired.Name}}
		result, err := ctrl.CreateOrUpdate(ctx, r.Client, rbt, func() error {
			applyMetadata(&rbt.ObjectMeta, desired.ObjectMeta)
			rbt.Spec = desired.Spec
			return nil
		})
		if err != nil {
			errs = append(errs, fmt.Errorf("creating or updating RoleBindingTemplate %s: %w", desired.Name, err))
		} else if result != controllerutil.OperationResultNone {
			log.Info("RoleBindingTemplate "+string(result), "object", client.ObjectKeyFromObject(rbt))
		}
	}

	return ctrl.Result{}, errors.Join(errs...)
}

func (r *DefaultRBACStaticReconciler) SetupWithManager(mgr ctrl.Manager) error {
	// Every watch maps to the same request.
	req := ctrl.Request{NamespacedName: types.NamespacedName{Name: "default-rbac-static"}}
	enqueue := handler.EnqueueRequestsFromMapFunc(func(context.Context, client.Object) []reconcile.Request {
		return []reconcile.Request{req}
	})
	objs := r.staticRBACObjects()

	return ctrl.NewControllerManagedBy(mgr).
		Named("default-rbac-static").
		// Reconcile once at startup, so a fresh cluster without any of the
		// objects still gets them. The watches below only see existing ones.
		WatchesRawSource(source.Func(func(_ context.Context, q workqueue.TypedRateLimitingInterface[reconcile.Request]) error {
			q.Add(req)
			return nil
		})).
		Watches(&corev1.ServiceAccount{}, enqueue, builder.WithPredicates(objectKeyPredicate(objs.serviceAccounts))).
		Watches(&rbacv1.ClusterRole{}, enqueue, builder.WithPredicates(objectKeyPredicate(objs.clusterRoles))).
		Watches(&rbacv1.ClusterRoleBinding{}, enqueue, builder.WithPredicates(objectKeyPredicate(objs.clusterRoleBindings))).
		Watches(&rbacv1.Role{}, enqueue, builder.WithPredicates(objectKeyPredicate(objs.roles))).
		Watches(&rbacv1.RoleBinding{}, enqueue, builder.WithPredicates(objectKeyPredicate(objs.roleBindings))).
		Watches(&v1alpha1.RoleBindingTemplate{}, enqueue, builder.WithPredicates(objectKeyPredicate(objs.roleBindingTemplates))).
		Complete(r)
}
