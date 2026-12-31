/*
Copyright 2025.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package controller

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/giantswarm/k8smetadata/pkg/annotation"
	k8smetadata "github.com/giantswarm/k8smetadata/pkg/label"
	security "github.com/giantswarm/organization-operator/api/v1alpha1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"

	"github.com/giantswarm/rbac-operator/api/v1alpha1"
	pkgkey "github.com/giantswarm/rbac-operator/pkg/key"
	"github.com/giantswarm/rbac-operator/pkg/project"
)

// RoleBindingTemplateReconciler reconciles a RoleBindingTemplate object
type RoleBindingTemplateReconciler struct {
	client.Client
	Scheme   *runtime.Scheme
	Recorder events.EventRecorder
}

const (
	errGetRBT           = "could not get RoleBindingTemplate"
	errUpdateStatus     = "unable to update status"
	errNamespacesFailed = "failed to reconcile RoleBindings in one or more namespaces"
	errGetNamespaces    = "unable to get namespaces from scope"
	errCreateOrUpdateRB = "could not create or update RoleBinding"
	errDeleteRB         = "could not delete RoleBinding"
	errListRBs          = "could not list RoleBindings"

	msgReconcileStarted   = "RoleBindingTemplate is being reconciled"
	msgReconcileSucceeded = "RoleBindings provisioned successfully"

	reasonNamespaceSkipped           = "NamespaceSkipped"
	reasonRoleBindingDeleteFailed    = "RoleBindingDeleteFailed"
	reasonRoleBindingProvisionFailed = "RoleBindingProvisionFailed"
	reasonScopeLookupFailed          = "ScopeLookupFailed"

	actionLookupScopes         = "LookupScopes"
	actionDeleteRoleBinding    = "DeleteRoleBinding"
	actionProvisionRoleBinding = "ProvisionRoleBinding"
)

// +kubebuilder:rbac:groups=events.k8s.io,resources=events,verbs=create;patch
// +kubebuilder:rbac:groups=auth.giantswarm.io,resources=rolebindingtemplates,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups=auth.giantswarm.io,resources=rolebindingtemplates/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=auth.giantswarm.io,resources=rolebindingtemplates/finalizers,verbs=update
// +kubebuilder:rbac:groups="",resources=namespaces,verbs=get;list;watch
// +kubebuilder:rbac:groups="security.giantswarm.io",resources=organizations,verbs=get;list;watch
// +kubebuilder:rbac:groups="rbac.authorization.k8s.io",resources=rolebindings,verbs=*

// Reconcile is part of the main kubernetes reconciliation loop which aims to
// move the current state of the cluster closer to the desired state.
//
// For more details, check Reconcile and its Result here:
// - https://pkg.go.dev/sigs.k8s.io/controller-runtime@v0.24.1/pkg/reconcile
func (r *RoleBindingTemplateReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	log := logf.FromContext(ctx)

	// Get the RoleBindingTemplate resource
	template := &v1alpha1.RoleBindingTemplate{}
	if err := r.Get(ctx, req.NamespacedName, template); err != nil {
		if apierrors.IsNotFound(err) {
			// If the custom resource is not found then it usually means that it was deleted or not created
			// In this way, we will stop the reconciliation
			return ctrl.Result{}, nil
		}
		log.Error(err, errGetRBT)
		return ctrl.Result{}, err
	}

	// Skip reconciliation for objects that are being deleted
	// ownerReferences handle RoleBinding cleanup.
	if !template.DeletionTimestamp.IsZero() {
		return ctrl.Result{}, nil
	}

	observed := template.Status.DeepCopy()

	// Initialize status conditions if not already set
	if len(template.Status.Conditions) == 0 {
		meta.SetStatusCondition(&template.Status.Conditions, metav1.Condition{
			Type:    v1alpha1.ReadyCondition,
			Status:  metav1.ConditionUnknown,
			Reason:  v1alpha1.ProgressingReason,
			Message: msgReconcileStarted,
		})
		// Also migrate deprecated .status.namespaces into ProvisionedNamespaces so the stale-cleanup loop can act on it.
		// Only relevant when migrating from the old controller
		// TODO: remove when Namespaces is removed.
		if len(template.Status.ProvisionedNamespaces) == 0 && len(template.Status.Namespaces) > 0 { //nolint:staticcheck
			template.Status.ProvisionedNamespaces = template.Status.Namespaces //nolint:staticcheck
		}
		if err := r.Status().Update(ctx, template); err != nil {
			log.Error(err, errUpdateStatus)
			return ctrl.Result{}, err
		}
		observed = template.Status.DeepCopy()
	}

	// Get namespaces from the specified scopes
	namespaces, terminating, err := r.getNamespacesFromScope(ctx, template.Spec.Scopes)
	if err != nil {
		log.Error(err, errGetNamespaces)
		r.Recorder.Eventf(template, nil, corev1.EventTypeWarning, reasonScopeLookupFailed, actionLookupScopes,
			"could not list namespaces from scope: %v", err)
		meta.SetStatusCondition(&template.Status.Conditions, metav1.Condition{
			Type:    v1alpha1.ReadyCondition,
			Status:  metav1.ConditionFalse,
			Reason:  v1alpha1.FailedReason,
			Message: errGetNamespaces,
		})
		if updateErr := r.updateStatus(ctx, template, observed); updateErr != nil {
			log.Error(updateErr, errUpdateStatus)
		}
		return ctrl.Result{}, err
	}

	provisionedNamespaces := []string{}
	failedNamespaces := map[string]string{}

	// Reconcile RoleBindings for each namespace in scope
	for _, ns := range namespaces {
		rolebinding := cleanSubjects(getRoleBindingFromTemplate(template, ns), ns)
		if len(rolebinding.Subjects) == 0 {
			// If there are no subjects after cleaning, delete the RoleBinding
			log.Info("removing RoleBinding due to empty subjects after cleaning", "namespace", ns, "rolebinding", rolebinding.Name)
			r.Recorder.Eventf(template, rolebinding, corev1.EventTypeNormal, reasonNamespaceSkipped, actionProvisionRoleBinding,
				"namespace %s skipped: all subjects were filtered out", ns)
			if err = deleteIfExists(ctx, r.Client, rolebinding); err != nil {
				log.Error(err, errDeleteRB, "namespace", ns, "rolebinding", rolebinding.Name)
				r.Recorder.Eventf(template, rolebinding, corev1.EventTypeWarning, reasonRoleBindingDeleteFailed, actionDeleteRoleBinding,
					"failed to delete RoleBinding %s in namespace %s: %v", rolebinding.Name, ns, err)
				failedNamespaces[ns] = errDeleteRB
			} else {
				// Treat as provisioned namespace
				provisionedNamespaces = append(provisionedNamespaces, ns)
			}
		} else {
			// Create or update the RoleBinding
			err := r.ensureRoleBinding(ctx, template, rolebinding)
			if err != nil {
				log.Error(err, errCreateOrUpdateRB, "namespace", ns, "rolebinding", rolebinding.Name)
				r.Recorder.Eventf(template, rolebinding, corev1.EventTypeWarning, reasonRoleBindingProvisionFailed, actionProvisionRoleBinding,
					"failed to provision RoleBinding %s in namespace %s: %v", rolebinding.Name, ns, err)
				failedNamespaces[ns] = errCreateOrUpdateRB
			} else {
				provisionedNamespaces = append(provisionedNamespaces, ns)
			}
		}
	}

	// Remove outdated RoleBindings after creating the current ones, so that
	// renaming a RoleBinding does not interrupt access.
	outdated, err := r.outdatedRoleBindings(ctx, template, namespaces)
	if err != nil {
		log.Error(err, errListRBs)
		return ctrl.Result{}, err
	}
	var staleFailedNamespaces []string
	for _, rb := range outdated {
		if slices.Contains(terminating, rb.Namespace) {
			// The RoleBinding goes away with its namespace. Until then,
			// controllers may need it to finalize the namespace's resources.
			continue
		}
		if _, failed := failedNamespaces[rb.Namespace]; failed {
			// Keep the previous RoleBinding until its replacement exists
			continue
		}
		// Delete without checking the cache first: a RoleBinding that is only known
		// from the status is not retried if it is missed here.
		if err := r.Delete(ctx, rb); client.IgnoreNotFound(err) != nil {
			log.Error(err, errDeleteRB, "namespace", rb.Namespace, "rolebinding", rb.Name)
			r.Recorder.Eventf(template, rb, corev1.EventTypeWarning, reasonRoleBindingDeleteFailed, actionDeleteRoleBinding,
				"failed to remove outdated RoleBinding %s from namespace %s: %v", rb.Name, rb.Namespace, err)
			staleFailedNamespaces = append(staleFailedNamespaces, rb.Namespace)
			// Treat as provisioned namespace so we can retry deletion on the next reconcile
			provisionedNamespaces = append(provisionedNamespaces, rb.Namespace)
		}
	}
	provisionedNamespaces = sortedUnique(provisionedNamespaces)
	staleFailedNamespaces = sortedUnique(staleFailedNamespaces)

	template.Status.ProvisionedNamespaces = provisionedNamespaces
	// Keep deprecated Namespaces field in sync
	// TODO: remove when Namespaces is removed.
	template.Status.Namespaces = provisionedNamespaces // nolint:staticcheck

	template.Status.FailedNamespaces = nil
	for _, ns := range slices.Sorted(maps.Keys(failedNamespaces)) {
		template.Status.FailedNamespaces = append(template.Status.FailedNamespaces, v1alpha1.RoleBindingTemplateNamespaceFailure{
			Namespace: ns,
			Reason:    failedNamespaces[ns],
		})
	}

	// > 0 failed namespaces means reconciliation was not successful
	if len(template.Status.FailedNamespaces) > 0 {
		err := errors.New(errNamespacesFailed)
		log.Error(err, "reconciliation incomplete", "failedNamespaces", template.Status.FailedNamespaces)
		meta.SetStatusCondition(&template.Status.Conditions, metav1.Condition{
			Type:    v1alpha1.ReadyCondition,
			Status:  metav1.ConditionFalse,
			Reason:  v1alpha1.FailedReason,
			Message: errNamespacesFailed,
		})
		if updateErr := r.updateStatus(ctx, template, observed); updateErr != nil {
			log.Error(updateErr, errUpdateStatus)
		}
		return ctrl.Result{}, err
	}

	// Requeue if stale RB deletion failed so the next reconcile retries
	if len(staleFailedNamespaces) > 0 {
		err := fmt.Errorf("%s: %v", errDeleteRB, staleFailedNamespaces)
		meta.SetStatusCondition(&template.Status.Conditions, metav1.Condition{
			Type:    v1alpha1.ReadyCondition,
			Status:  metav1.ConditionFalse,
			Reason:  v1alpha1.FailedReason,
			Message: err.Error(),
		})
		if updateErr := r.updateStatus(ctx, template, observed); updateErr != nil {
			log.Error(updateErr, errUpdateStatus)
		}
		return ctrl.Result{}, err
	}

	log.Info(msgReconcileSucceeded, "name", req.Name, "provisionedNamespaces", provisionedNamespaces)
	meta.SetStatusCondition(&template.Status.Conditions, metav1.Condition{
		Type:    v1alpha1.ReadyCondition,
		Status:  metav1.ConditionTrue,
		Reason:  v1alpha1.SucceededReason,
		Message: msgReconcileSucceeded,
	})
	if updateErr := r.updateStatus(ctx, template, observed); updateErr != nil {
		log.Error(updateErr, errUpdateStatus)
		return ctrl.Result{}, updateErr
	}

	return ctrl.Result{}, nil
}

// updateStatus writes the status of template unless it equals observed, the
// status last read from or written to the API server. Each status write triggers
// another reconcile, so writing an unchanged status is wasted work.
func (r *RoleBindingTemplateReconciler) updateStatus(ctx context.Context, template *v1alpha1.RoleBindingTemplate, observed *v1alpha1.RoleBindingTemplateStatus) error {
	if equality.Semantic.DeepEqual(&template.Status, observed) {
		return nil
	}
	return r.Status().Update(ctx, template)
}

// ensureRoleBinding creates or updates desired. The API server rejects changes
// to a RoleBinding's roleRef, so a RoleBinding with another roleRef is replaced.
func (r *RoleBindingTemplateReconciler) ensureRoleBinding(ctx context.Context, template *v1alpha1.RoleBindingTemplate, desired *rbacv1.RoleBinding) error {
	rb := &rbacv1.RoleBinding{}
	err := r.Get(ctx, client.ObjectKeyFromObject(desired), rb)
	if client.IgnoreNotFound(err) != nil {
		return err
	}
	if err == nil && rb.RoleRef != desired.RoleRef && isReplaceable(rb, template) {
		// The UID protects a replacement that the cache does not show yet.
		if err := r.Delete(ctx, rb, client.Preconditions{UID: &rb.UID}); client.IgnoreNotFound(err) != nil {
			return err
		}
		// Create directly, as the cache may still hold the deleted RoleBinding.
		replacement := desired.DeepCopy()
		if err := ctrl.SetControllerReference(template, replacement, r.Scheme); err != nil {
			return err
		}
		return r.Create(ctx, replacement)
	}

	rb = &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{
			Name:      desired.Name,
			Namespace: desired.Namespace,
		},
	}
	_, err = ctrl.CreateOrUpdate(ctx, r.Client, rb, func() error {
		applyMetadata(&rb.ObjectMeta, desired.ObjectMeta)
		rb.Subjects = desired.Subjects
		rb.RoleRef = desired.RoleRef
		return ctrl.SetControllerReference(template, rb, r.Scheme)
	})
	return err
}

// isReplaceable reports whether rb may be deleted to change its roleRef:
// template controls it, or the operator created it before it set owner
// references.
func isReplaceable(rb *rbacv1.RoleBinding, template *v1alpha1.RoleBindingTemplate) bool {
	if metav1.GetControllerOf(rb) == nil {
		return rb.Labels[k8smetadata.ManagedBy] == project.Name()
	}
	return metav1.IsControlledBy(rb, template)
}

// outdatedRoleBindings returns the RoleBindings that template no longer asks
// for, because their namespace left the scope or their name changed.
func (r *RoleBindingTemplateReconciler) outdatedRoleBindings(ctx context.Context, template *v1alpha1.RoleBindingTemplate, namespaces []string) ([]*rbacv1.RoleBinding, error) {
	name := getRoleBindingNameFromTemplate(template)

	roleBindings := &rbacv1.RoleBindingList{}
	if err := r.List(ctx, roleBindings); err != nil {
		return nil, err
	}

	var outdated []*rbacv1.RoleBinding
	for i := range roleBindings.Items {
		rb := &roleBindings.Items[i]
		if metav1.IsControlledBy(rb, template) && (rb.Name != name || !slices.Contains(namespaces, rb.Namespace)) {
			outdated = append(outdated, rb)
		}
	}

	// RoleBindings created before the operator set owner references are only
	// known from the status.
	for _, ns := range template.Status.ProvisionedNamespaces {
		known := slices.ContainsFunc(outdated, func(rb *rbacv1.RoleBinding) bool {
			return rb.Namespace == ns && rb.Name == name
		})
		if !known && !slices.Contains(namespaces, ns) {
			outdated = append(outdated, &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns}})
		}
	}
	return outdated, nil
}

// getNamespacesFromScope returns the organization and cluster namespaces of the
// organizations in scope, sorted by name. Namespaces that are being deleted
// accept no new objects, so they are returned separately. Namespaces that do not
// exist are left out; their creation triggers another reconcile.
func (r *RoleBindingTemplateReconciler) getNamespacesFromScope(ctx context.Context, scopes v1alpha1.RoleBindingTemplateScopes) (active, terminating []string, err error) {
	labelSelector, err := metav1.LabelSelectorAsSelector(&scopes.OrganizationSelector)
	if err != nil {
		return nil, nil, err
	}

	organizations := &security.OrganizationList{}
	if err := r.List(ctx, organizations, &client.ListOptions{LabelSelector: labelSelector}); err != nil {
		return nil, nil, err
	}
	organizationNames := map[string]bool{}
	organizationNamespaces := map[string]bool{}
	for _, o := range organizations.Items {
		organizationNames[o.Name] = true
		organizationNamespaces[o.Status.Namespace] = true
	}

	namespaces := &corev1.NamespaceList{}
	if err := r.List(ctx, namespaces); err != nil {
		return nil, nil, err
	}
	for _, ns := range namespaces.Items {
		_, isClusterNamespace := ns.Labels[k8smetadata.Cluster]
		inScope := organizationNamespaces[ns.Name] ||
			isClusterNamespace && organizationNames[ns.Labels[k8smetadata.Organization]]
		switch {
		case !inScope:
		case !ns.DeletionTimestamp.IsZero():
			terminating = append(terminating, ns.Name)
		default:
			active = append(active, ns.Name)
		}
	}
	return sortedUnique(active), terminating, nil
}

// sortedUnique sorts s and removes duplicates. Cache lists come back in random
// order, so an unsorted list would make the status differ on every reconcile.
func sortedUnique(s []string) []string {
	slices.Sort(s)
	return slices.Compact(s)
}

func getRoleBindingNameFromTemplate(template *v1alpha1.RoleBindingTemplate) string {
	roleBindingName := template.Spec.Template.Metadata.Name
	if roleBindingName == "" {
		roleBindingName = template.Name
	}
	return roleBindingName
}

func getRoleBindingFromTemplate(template *v1alpha1.RoleBindingTemplate, namespace string) *rbacv1.RoleBinding {
	roleBinding := rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{
			Labels:      maps.Clone(template.Spec.Template.Metadata.Labels),
			Annotations: maps.Clone(template.Spec.Template.Metadata.Annotations),
		},
		RoleRef: template.Spec.Template.RoleRef,
	}
	roleBinding.Name = getRoleBindingNameFromTemplate(template)
	roleBinding.Namespace = namespace

	if roleBinding.Labels == nil {
		roleBinding.Labels = map[string]string{}
	}
	roleBinding.Labels[k8smetadata.ManagedBy] = project.Name()

	if roleBinding.Annotations == nil {
		roleBinding.Annotations = map[string]string{}
	}
	if roleBinding.Annotations[annotation.Notes] == "" {
		roleBinding.Annotations[annotation.Notes] = fmt.Sprintf("Generated based on RoleBindingTemplate %s", template.Name)
	}

	if roleBinding.RoleRef.APIGroup == "" {
		roleBinding.RoleRef.APIGroup = "rbac.authorization.k8s.io"
	}

	subjects := []rbacv1.Subject{}
	for _, subject := range template.Spec.Template.Subjects {
		if subject.Kind == rbacv1.ServiceAccountKind && subject.Namespace == "" {
			subject.Namespace = namespace
		}
		subjects = append(subjects, subject)
	}
	roleBinding.Subjects = subjects

	return &roleBinding
}

func cleanSubjects(roleBinding *rbacv1.RoleBinding, namespace string) *rbacv1.RoleBinding {
	// if the rolebinding is in a protected namespace, subjects can only be serviceAccounts in flux namespace or the same namespace
	if !pkgkey.IsProtectedNamespace(namespace) {
		return roleBinding
	}
	var validSubjects []rbacv1.Subject
	for _, subject := range roleBinding.Subjects {
		if subject.Kind == rbacv1.ServiceAccountKind && (subject.Namespace == pkgkey.FluxNamespaceName || subject.Namespace == namespace) {
			validSubjects = append(validSubjects, subject)
		}
	}
	roleBinding.Subjects = validSubjects
	return roleBinding
}

// enqueueAllTemplates requests a reconcile of every RoleBindingTemplate.
func (r *RoleBindingTemplateReconciler) enqueueAllTemplates(ctx context.Context, _ client.Object) []ctrl.Request {
	templates := &v1alpha1.RoleBindingTemplateList{}
	if err := r.List(ctx, templates); err != nil {
		logf.FromContext(ctx).Error(err, "could not list RoleBindingTemplates")
		return nil
	}
	requests := make([]ctrl.Request, 0, len(templates.Items))
	for i := range templates.Items {
		requests = append(requests, ctrl.Request{NamespacedName: client.ObjectKeyFromObject(&templates.Items[i])})
	}
	return requests
}

// scopeChangedPredicate matches the changes to Organizations and Namespaces that
// can change the namespaces a RoleBindingTemplate applies to.
func scopeChangedPredicate() predicate.Predicate {
	return predicate.Funcs{
		UpdateFunc: func(e event.UpdateEvent) bool {
			if !maps.Equal(e.ObjectOld.GetLabels(), e.ObjectNew.GetLabels()) ||
				e.ObjectOld.GetDeletionTimestamp().IsZero() != e.ObjectNew.GetDeletionTimestamp().IsZero() {
				return true
			}
			oldOrg, ok := e.ObjectOld.(*security.Organization)
			if !ok {
				return false
			}
			newOrg, ok := e.ObjectNew.(*security.Organization)
			return ok && oldOrg.Status.Namespace != newOrg.Status.Namespace
		},
	}
}

// SetupWithManager sets up the controller with the Manager.
func (r *RoleBindingTemplateReconciler) SetupWithManager(mgr ctrl.Manager) error {
	enqueueAll := handler.EnqueueRequestsFromMapFunc(r.enqueueAllTemplates)
	scopeChanged := builder.WithPredicates(scopeChangedPredicate())
	return ctrl.NewControllerManagedBy(mgr).
		Named("rolebindingtemplate").
		For(&v1alpha1.RoleBindingTemplate{}).
		Owns(&rbacv1.RoleBinding{}).
		Watches(&security.Organization{}, enqueueAll, scopeChanged).
		Watches(&corev1.Namespace{}, enqueueAll, scopeChanged).
		Complete(r)
}
