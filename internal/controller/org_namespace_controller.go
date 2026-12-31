package controller

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	k8smetadata "github.com/giantswarm/k8smetadata/pkg/label"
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
	pkglabel "github.com/giantswarm/rbac-operator/pkg/label"
	"github.com/giantswarm/rbac-operator/pkg/project"
)

// sharedRBACResyncPeriod is how often an org namespace is reconciled without an
// event. The Roles and RoleBindings that all orgs share live in namespaces that
// aren't watched, so this is what reverts changes to them and creates them in
// namespaces that appear later.
const sharedRBACResyncPeriod = 5 * time.Minute

// OrgNamespaceReconciler manages RBAC resources in namespaces that belong to an organization.
type OrgNamespaceReconciler struct {
	client.Client
	Scheme *runtime.Scheme

	// CustomerAdminSubjects are the RBAC subjects that receive write-all access in org namespaces.
	CustomerAdminSubjects []rbacv1.Subject
}

// +kubebuilder:rbac:groups="",resources=namespaces,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=namespaces/finalizers,verbs=update
// +kubebuilder:rbac:groups="",resources=serviceaccounts,verbs=get;list;watch;create;update;patch
// +kubebuilder:rbac:groups="rbac.authorization.k8s.io",resources=roles,verbs=get;list;watch;create;update;patch;bind;escalate
// +kubebuilder:rbac:groups="rbac.authorization.k8s.io",resources=clusterroles,verbs=get;list;watch;create;update;patch;bind;escalate
// +kubebuilder:rbac:groups="rbac.authorization.k8s.io",resources=clusterrolebindings,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="rbac.authorization.k8s.io",resources=rolebindings,verbs=get;list;watch;create;update;patch;delete

func (r *OrgNamespaceReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	ns := &corev1.Namespace{}
	if err := r.Get(ctx, req.NamespacedName, ns); err != nil {
		if apierrors.IsNotFound(err) {
			// Rebuild shared bindings to drop the stale automation ServiceAccount.
			return ctrl.Result{}, r.ensureAutomationSharedRBAC(ctx)
		}
		return ctrl.Result{}, fmt.Errorf("getting Namespace %s: %w", req.Name, err)
	}

	if !ns.DeletionTimestamp.IsZero() {
		// Drop this namespace's automation ServiceAccount from the shared bindings
		return ctrl.Result{}, r.ensureAutomationSharedRBAC(ctx)
	}

	// The steps below don't depend on each other's success. Every step is tried,
	// so one failing write does not keep the others from being reconciled, and
	// all failures are returned together.
	//
	// Customer-admin access must come before the RoleBindings are listed below, so
	// its subjects count as members and writers in the same pass.
	errs := []error{r.ensureCustomerAdminAccess(ctx, ns)}

	// TODO: Preserved from old controller, might not be required
	if !pkgkey.IsOrgNamespace(ns.Name) {
		return ctrl.Result{}, errors.Join(errs...)
	}

	errs = append(errs,
		r.ensureAutomationControlledRBAC(ctx, ns),
		r.ensureAutomationSharedRBAC(ctx),
		// Deleting them enqueues the namespace again, and that pass no longer
		// counts their subjects as members.
		r.deleteClusterNamespaceAccess(ctx, ns),
		// Members come from the RoleBindings that exist, so this is correct even
		// when a step above failed. The retry picks up what is missing.
		r.reconcileMemberReadAccess(ctx, ns),
	)

	if err := errors.Join(errs...); err != nil {
		return ctrl.Result{}, err
	}

	return ctrl.Result{RequeueAfter: sharedRBACResyncPeriod}, nil
}

// reconcileMemberReadAccess collects the members of the org namespace from its
// RoleBindings and gives them read access.
func (r *OrgNamespaceReconciler) reconcileMemberReadAccess(ctx context.Context, ns *corev1.Namespace) error {
	rbs := &rbacv1.RoleBindingList{}
	if err := r.List(ctx, rbs, client.InNamespace(ns.Name)); err != nil {
		return fmt.Errorf("listing RoleBindings in %s: %w", ns.Name, err)
	}
	// HACK: Keep only RoleBindings with at least one named User or Group subject.
	// Kept RoleBindings contribute all their subjects, ServiceAccounts included.
	rbs.Items = slices.DeleteFunc(rbs.Items, func(rb rbacv1.RoleBinding) bool {
		return !slices.ContainsFunc(rb.Subjects, func(s rbacv1.Subject) bool {
			return (s.Kind == rbacv1.UserKind || s.Kind == rbacv1.GroupKind) && s.Name != ""
		})
	})
	return r.ensureMemberReadAccess(ctx, ns, uniqueSubjectsFromRBs(rbs.Items))
}

// ensureAutomationControlledRBAC creates the automation ServiceAccount in the org
// namespace and binds it to the "write-silences", "kamaji-datastore-manager" and
// "cluster-app-chart-lookups" ClusterRoles, and binds Kyverno's background
// controller to "write-kyverno-generated-externalsecrets" in the namespace. All
// of these are controlled by the org namespace.
func (r *OrgNamespaceReconciler) ensureAutomationControlledRBAC(ctx context.Context, ns *corev1.Namespace) error {
	log := logf.FromContext(ctx)
	var errs []error

	sa := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{
		Name: pkgkey.AutomationServiceAccountName, Namespace: ns.Name,
	}}
	result, err := ctrl.CreateOrUpdate(ctx, r.Client, sa, func() error {
		metav1.SetMetaDataLabel(&sa.ObjectMeta, k8smetadata.ManagedBy, project.Name())
		return controllerutil.SetControllerReference(ns, sa, r.Scheme)
	})
	if err != nil {
		errs = append(errs, fmt.Errorf("creating or updating ServiceAccount %s/%s: %w", sa.Namespace, sa.Name, err))
	} else if result != controllerutil.OperationResultNone {
		log.Info("ServiceAccount "+string(result), "object", client.ObjectKeyFromObject(sa))
	}

	// Cluster-wide permissions needed by the automation SA.
	automationCRBs := []struct {
		name        string
		clusterRole string
	}{
		// ClusterRole is provisioned by DefaultRBACStaticReconciler.
		{pkgkey.WriteSilencesAutomationSAinNSRoleBindingName(ns.Name), pkgkey.WriteSilencesPermissionsName},
		// ClusterRole is provisioned by the global Kamaji app.
		{pkgkey.KamajiDatastoreManagerAutomationSAinNSRoleBindingName(ns.Name), pkgkey.KamajiDatastoreManagerPermissionsName},
		// ClusterRole is provisioned by DefaultRBACStaticReconciler.
		// The purpose of this role is to grant read-only access to the cluster-app-chart-lookups
		// resources, which are created by the cluster-* (release-*) charts.
		{pkgkey.ClusterAppChartLookupsAutomationSAinNSRoleBindingName(ns.Name), pkgkey.ClusterAppChartLookupsPermissionsName},
	}
	for _, binding := range automationCRBs {
		crb := &rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{
			Name: binding.name,
		}}
		result, err := ctrl.CreateOrUpdate(ctx, r.Client, crb, func() error {
			metav1.SetMetaDataLabel(&crb.ObjectMeta, k8smetadata.ManagedBy, project.Name())
			crb.Subjects = []rbacv1.Subject{{
				Kind:      rbacv1.ServiceAccountKind,
				Name:      pkgkey.AutomationServiceAccountName,
				Namespace: ns.Name,
			}}
			crb.RoleRef = rbacv1.RoleRef{
				APIGroup: rbacv1.GroupName,
				Kind:     "ClusterRole",
				Name:     binding.clusterRole,
			}
			return controllerutil.SetControllerReference(ns, crb, r.Scheme)
		})
		if err != nil {
			errs = append(errs, fmt.Errorf("creating or updating ClusterRoleBinding %s: %w", crb.Name, err))
		} else if result != controllerutil.OperationResultNone {
			log.Info("ClusterRoleBinding "+string(result), "object", client.ObjectKeyFromObject(crb))
		}
	}

	// Lets Kyverno generate policies create ExternalSecrets and SecretStores
	// from the Secrets that trigger them, in this org namespace only. The
	// ClusterRole is provisioned by DefaultRBACStaticReconciler.
	kyvernoRB := &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{
		Name: pkgkey.WriteKyvernoGeneratedESOResourcesPermissionsName, Namespace: ns.Name,
	}}
	result, err = ctrl.CreateOrUpdate(ctx, r.Client, kyvernoRB, func() error {
		metav1.SetMetaDataLabel(&kyvernoRB.ObjectMeta, k8smetadata.ManagedBy, project.Name())
		kyvernoRB.Subjects = []rbacv1.Subject{{
			Kind:      rbacv1.ServiceAccountKind,
			Name:      pkgkey.KyvernoBackgroundControllerServiceAccountName,
			Namespace: pkgkey.KyvernoNamespaceName,
		}}
		kyvernoRB.RoleRef = rbacv1.RoleRef{
			APIGroup: rbacv1.GroupName,
			Kind:     "ClusterRole",
			Name:     pkgkey.WriteKyvernoGeneratedESOResourcesPermissionsName,
		}
		return controllerutil.SetControllerReference(ns, kyvernoRB, r.Scheme)
	})
	if err != nil {
		errs = append(errs, fmt.Errorf("creating or updating RoleBinding %s/%s: %w", kyvernoRB.Namespace, kyvernoRB.Name, err))
	} else if result != controllerutil.OperationResultNone {
		log.Info("RoleBinding "+string(result), "object", client.ObjectKeyFromObject(kyvernoRB))
	}

	return errors.Join(errs...)
}

// TODO: Move to a dedicated reconciler with a fixed request key, triggered by
// org namespace create/delete and policy-exceptions namespace creation. Merge
// the per-org automation ClusterRoleBindings into one ClusterRoleBinding per
// ClusterRole there, cleaning up the old per-org bindings, and watch the shared
// Roles/RoleBindings there for drift.
// ensureAutomationSharedRBAC binds the automation ServiceAccounts of all org
// namespaces to the "patch-charts" and "write-policy-exceptions" Roles. These
// resources are shared across org namespaces and must be recomputed whenever an
// org namespace is created or deleted.
func (r *OrgNamespaceReconciler) ensureAutomationSharedRBAC(ctx context.Context) error {
	log := logf.FromContext(ctx)
	var errs []error

	automationSASubjects, err := r.allOrgAutomationSubjects(ctx)
	if err != nil {
		return err
	}

	// Create the shared `patch-charts` Role and RoleBinding in the `giantswarm`
	// namespace, bound to every org's automation ServiceAccount. This is required
	// for the App to HelmRelease migration.
	// TODO: Remove once that migration is complete.
	// TODO: Role is not dependent on org namespace, could be managed elsewhere
	patchChartsRole := &rbacv1.Role{ObjectMeta: metav1.ObjectMeta{
		Name: pkgkey.PatchChartsPermissionsName, Namespace: pkgkey.GiantSwarmNamespaceName,
	}}
	result, err := ctrl.CreateOrUpdate(ctx, r.Client, patchChartsRole, func() error {
		metav1.SetMetaDataLabel(&patchChartsRole.ObjectMeta, k8smetadata.ManagedBy, project.Name())
		patchChartsRole.Rules = []rbacv1.PolicyRule{{
			APIGroups: []string{"application.giantswarm.io"},
			Resources: []string{"charts"},
			Verbs:     []string{"list", "get", "patch"},
		}}
		return nil
	})
	if err != nil {
		errs = append(errs, fmt.Errorf("creating or updating Role %s/%s: %w", patchChartsRole.Namespace, patchChartsRole.Name, err))
	} else if result != controllerutil.OperationResultNone {
		log.Info("Role "+string(result), "object", client.ObjectKeyFromObject(patchChartsRole))
	}

	patchChartsRB := &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{
		Name: pkgkey.PatchChartsPermissionsName, Namespace: pkgkey.GiantSwarmNamespaceName,
	}}
	result, err = ctrl.CreateOrUpdate(ctx, r.Client, patchChartsRB, func() error {
		metav1.SetMetaDataLabel(&patchChartsRB.ObjectMeta, k8smetadata.ManagedBy, project.Name())
		patchChartsRB.Subjects = automationSASubjects
		patchChartsRB.RoleRef = rbacv1.RoleRef{
			APIGroup: rbacv1.GroupName,
			Kind:     "Role",
			Name:     pkgkey.PatchChartsPermissionsName,
		}
		return nil
	})
	if err != nil {
		errs = append(errs, fmt.Errorf("creating or updating RoleBinding %s/%s: %w", patchChartsRB.Namespace, patchChartsRB.Name, err))
	} else if result != controllerutil.OperationResultNone {
		log.Info("RoleBinding "+string(result), "object", client.ObjectKeyFromObject(patchChartsRB))
	}

	// Create the shared `write-policy-exceptions` Role and RoleBinding in every
	// namespace in which PolicyExceptions are managed, bound to every org's
	// automation ServiceAccount.
	for _, namespace := range pkgkey.WritePolicyExceptionsNamespaces {
		// The `policy-exceptions` namespace is created by the policy apps and is
		// absent on clusters which don't run them, so skip namespaces that don't
		// exist instead of failing the whole reconciliation. When it is created
		// later, the periodic reconcile picks it up.
		ns := &corev1.Namespace{}
		if err := r.Get(ctx, types.NamespacedName{Name: namespace}, ns); err != nil {
			if !apierrors.IsNotFound(err) {
				errs = append(errs, fmt.Errorf("getting Namespace %s: %w", namespace, err))
			}
			continue
		}
		if !ns.DeletionTimestamp.IsZero() {
			// It accepts no new objects.
			continue
		}

		// TODO: Role is not dependent on org namespace, could be managed elsewhere
		role := &rbacv1.Role{ObjectMeta: metav1.ObjectMeta{
			Name: pkgkey.WritePolicyExceptionsPermissionsName, Namespace: namespace,
		}}
		result, err := ctrl.CreateOrUpdate(ctx, r.Client, role, func() error {
			metav1.SetMetaDataLabel(&role.ObjectMeta, k8smetadata.ManagedBy, project.Name())
			role.Rules = []rbacv1.PolicyRule{{
				APIGroups: []string{"kyverno.io"},
				Resources: []string{"policyexceptions"},
				Verbs:     []string{"*"},
			}}
			return nil
		})
		if err != nil {
			errs = append(errs, fmt.Errorf("creating or updating Role %s/%s: %w", role.Namespace, role.Name, err))
		} else if result != controllerutil.OperationResultNone {
			log.Info("Role "+string(result), "object", client.ObjectKeyFromObject(role))
		}

		rb := &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{
			Name: pkgkey.WritePolicyExceptionsPermissionsName, Namespace: namespace,
		}}
		result, err = ctrl.CreateOrUpdate(ctx, r.Client, rb, func() error {
			metav1.SetMetaDataLabel(&rb.ObjectMeta, k8smetadata.ManagedBy, project.Name())
			rb.Subjects = automationSASubjects
			rb.RoleRef = rbacv1.RoleRef{
				APIGroup: rbacv1.GroupName,
				Kind:     "Role",
				Name:     pkgkey.WritePolicyExceptionsPermissionsName,
			}
			return nil
		})
		if err != nil {
			errs = append(errs, fmt.Errorf("creating or updating RoleBinding %s/%s: %w", rb.Namespace, rb.Name, err))
		} else if result != controllerutil.OperationResultNone {
			log.Info("RoleBinding "+string(result), "object", client.ObjectKeyFromObject(rb))
		}
	}

	return errors.Join(errs...)
}

// allOrgAutomationSubjects returns the automation ServiceAccount of every org
// namespace that isn't being deleted, sorted.
func (r *OrgNamespaceReconciler) allOrgAutomationSubjects(ctx context.Context) ([]rbacv1.Subject, error) {
	namespaces := &corev1.NamespaceList{}
	if err := r.List(ctx, namespaces, client.HasLabels{k8smetadata.Organization}); err != nil {
		return nil, fmt.Errorf("listing organization namespaces: %w", err)
	}
	var subjects []rbacv1.Subject
	for _, ns := range namespaces.Items {
		if !ns.DeletionTimestamp.IsZero() {
			continue
		}
		subjects = append(subjects, rbacv1.Subject{
			Kind:      rbacv1.ServiceAccountKind,
			Name:      pkgkey.AutomationServiceAccountName,
			Namespace: ns.Name,
		})
	}
	sortSubjects(subjects)
	return subjects, nil
}

// ensureCustomerAdminAccess binds the write-all customer groups to cluster-admin
// in the namespace. The binding is removed in protected namespaces and when no
// write-all customer groups are configured.
func (r *OrgNamespaceReconciler) ensureCustomerAdminAccess(ctx context.Context, ns *corev1.Namespace) error {
	rb := &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{
		Name: pkgkey.WriteAllCustomerGroupRoleBindingName(), Namespace: ns.Name,
	}}
	if len(r.CustomerAdminSubjects) == 0 || pkgkey.IsProtectedNamespace(ns.Name) {
		if err := deleteIfExists(ctx, r.Client, rb); err != nil {
			return fmt.Errorf("deleting RoleBinding %s/%s: %w", rb.Namespace, rb.Name, err)
		}
		return nil
	}
	result, err := ctrl.CreateOrUpdate(ctx, r.Client, rb, func() error {
		metav1.SetMetaDataLabel(&rb.ObjectMeta, k8smetadata.ManagedBy, project.Name())
		rb.Subjects = r.CustomerAdminSubjects
		// NOTE: cluster-admin is the built-in Kubernetes ClusterRole
		rb.RoleRef = rbacv1.RoleRef{
			APIGroup: rbacv1.GroupName,
			Kind:     "ClusterRole",
			Name:     pkgkey.ClusterAdminClusterRoleName,
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("creating or updating RoleBinding %s/%s: %w", rb.Namespace, rb.Name, err)
	}
	if result != controllerutil.OperationResultNone {
		logf.FromContext(ctx).Info("RoleBinding "+string(result), "object", client.ObjectKeyFromObject(rb))
	}
	return nil
}

// ensureMemberReadAccess gives members of the org namespace read access to
//   - the organization's own Organization CR,
//   - releases (cluster-scoped),
//   - app catalogs and app catalog entries in the default namespace.
func (r *OrgNamespaceReconciler) ensureMemberReadAccess(ctx context.Context, ns *corev1.Namespace, members []rbacv1.Subject) error {
	log := logf.FromContext(ctx)
	org := pkgkey.OrganizationName(ns.Name)
	var errs []error

	cr := &rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{
		Name: pkgkey.OrganizationReadClusterRoleName(ns.Name),
	}}
	result, err := ctrl.CreateOrUpdate(ctx, r.Client, cr, func() error {
		metav1.SetMetaDataLabel(&cr.ObjectMeta, k8smetadata.ManagedBy, project.Name())
		cr.Rules = []rbacv1.PolicyRule{{
			APIGroups:     []string{"security.giantswarm.io"},
			Resources:     []string{"organizations"},
			ResourceNames: []string{org},
			Verbs:         []string{"get"},
		}}
		return controllerutil.SetControllerReference(ns, cr, r.Scheme)
	})
	if err != nil {
		errs = append(errs, fmt.Errorf("creating or updating ClusterRole %s: %w", cr.Name, err))
	} else if result != controllerutil.OperationResultNone {
		log.Info("ClusterRole "+string(result), "object", client.ObjectKeyFromObject(cr))
	}

	organizationReadCRB := &rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{
		Name: pkgkey.OrganizationReadOrganizationClusterRoleBindingName(org),
	}}
	result, err = ctrl.CreateOrUpdate(ctx, r.Client, organizationReadCRB, func() error {
		metav1.SetMetaDataLabel(&organizationReadCRB.ObjectMeta, k8smetadata.ManagedBy, project.Name())
		organizationReadCRB.Subjects = members
		organizationReadCRB.RoleRef = rbacv1.RoleRef{
			APIGroup: rbacv1.GroupName,
			Kind:     "ClusterRole",
			Name:     cr.Name,
		}
		return controllerutil.SetControllerReference(ns, organizationReadCRB, r.Scheme)
	})
	if err != nil {
		errs = append(errs, fmt.Errorf("creating or updating ClusterRoleBinding %s: %w", organizationReadCRB.Name, err))
	} else if result != controllerutil.OperationResultNone {
		log.Info("ClusterRoleBinding "+string(result), "object", client.ObjectKeyFromObject(organizationReadCRB))
	}

	releasesCRB := &rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{
		Name: pkgkey.OrganizationReadReleasesClusterRoleBindingName(org),
	}}
	result, err = ctrl.CreateOrUpdate(ctx, r.Client, releasesCRB, func() error {
		metav1.SetMetaDataLabel(&releasesCRB.ObjectMeta, k8smetadata.ManagedBy, project.Name())
		releasesCRB.Subjects = members
		// NOTE: ClusterRole is provisioned by DefaultRBACStaticReconciler
		releasesCRB.RoleRef = rbacv1.RoleRef{
			APIGroup: rbacv1.GroupName,
			Kind:     "ClusterRole",
			Name:     pkgkey.ReadReleasesRole,
		}
		return controllerutil.SetControllerReference(ns, releasesCRB, r.Scheme)
	})
	if err != nil {
		errs = append(errs, fmt.Errorf("creating or updating ClusterRoleBinding %s: %w", releasesCRB.Name, err))
	} else if result != controllerutil.OperationResultNone {
		log.Info("ClusterRoleBinding "+string(result), "object", client.ObjectKeyFromObject(releasesCRB))
	}

	catalogsRB := &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{
		Name: pkgkey.OrganizationReadDefaultCatalogsRoleBindingName(org), Namespace: pkgkey.DefaultNamespaceName,
	}}
	result, err = ctrl.CreateOrUpdate(ctx, r.Client, catalogsRB, func() error {
		metav1.SetMetaDataLabel(&catalogsRB.ObjectMeta, k8smetadata.ManagedBy, project.Name())
		catalogsRB.Subjects = members
		// NOTE: Role is provisioned by DefaultRBACStaticReconciler
		catalogsRB.RoleRef = rbacv1.RoleRef{
			APIGroup: rbacv1.GroupName,
			Kind:     "Role",
			Name:     pkgkey.ReadDefaultCatalogsRole,
		}
		return controllerutil.SetControllerReference(ns, catalogsRB, r.Scheme)
	})
	if err != nil {
		errs = append(errs, fmt.Errorf("creating or updating RoleBinding %s/%s: %w", catalogsRB.Namespace, catalogsRB.Name, err))
	} else if result != controllerutil.OperationResultNone {
		log.Info("RoleBinding "+string(result), "object", client.ObjectKeyFromObject(catalogsRB))
	}

	return errors.Join(errs...)
}

// deleteClusterNamespaceAccess deletes the RoleBindings that granted access to
// the organization's cluster namespaces. Their subjects would otherwise keep
// counting as organization members after the bindings they came from are gone.
// TODO: Remove once every installation runs a release that has deleted them.
func (r *OrgNamespaceReconciler) deleteClusterNamespaceAccess(ctx context.Context, ns *corev1.Namespace) error {
	org := pkgkey.OrganizationName(ns.Name)
	var errs []error
	for _, name := range []string{
		pkgkey.OrganizationReadClusterNamespaceRoleBindingName(org),
		pkgkey.OrganizationWriteClusterNamespaceRoleBindingName(org),
	} {
		rb := &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: ns.Name}}
		if err := deleteIfExists(ctx, r.Client, rb); err != nil {
			errs = append(errs, fmt.Errorf("deleting RoleBinding %s/%s: %w", rb.Namespace, rb.Name, err))
		}
	}
	return errors.Join(errs...)
}

func HasOrganizationOrCustomerLabel(ns *corev1.Namespace) bool {
	_, org := ns.Labels[k8smetadata.Organization]
	_, cust := ns.Labels[pkglabel.LegacyCustomer]
	return org || cust
}

// SetupWithManager registers the reconciler. Org- or customer-labeled namespaces are the
// primary trigger. RoleBinding changes in those namespaces also enqueue the namespace, so
// changes to its bindings are propagated immediately to derived resources.
func (r *OrgNamespaceReconciler) SetupWithManager(mgr ctrl.Manager) error {
	// TODO: Identify org namespaces via Organization CRs (status.namespace)
	nsPredicate := predicate.NewPredicateFuncs(func(obj client.Object) bool {
		ns, ok := obj.(*corev1.Namespace)
		return ok && HasOrganizationOrCustomerLabel(ns)
	})

	// Enqueue the namespace of a RoleBinding when it changes. Only RoleBindings
	// inside org or customer namespaces are inputs to Reconcile, which relies on
	// this check and doesn't look at the labels itself.
	rbMapper := handler.MapFunc(func(ctx context.Context, obj client.Object) []reconcile.Request {
		ns := &corev1.Namespace{}
		if err := r.Get(ctx, types.NamespacedName{Name: obj.GetNamespace()}, ns); err != nil {
			if !apierrors.IsNotFound(err) {
				logf.FromContext(ctx).Error(err, "could not get the namespace of a changed RoleBinding", "object", client.ObjectKeyFromObject(obj))
			}
			return nil
		}
		if !HasOrganizationOrCustomerLabel(ns) {
			return nil
		}
		return []reconcile.Request{{NamespacedName: client.ObjectKeyFromObject(ns)}}
	})

	return ctrl.NewControllerManagedBy(mgr).
		Named("org-namespace").
		For(&corev1.Namespace{}, builder.WithPredicates(nsPredicate)).
		Watches(&rbacv1.RoleBinding{}, handler.EnqueueRequestsFromMapFunc(rbMapper)).
		Owns(&rbacv1.ClusterRole{}).
		Owns(&rbacv1.ClusterRoleBinding{}).
		Owns(&rbacv1.RoleBinding{}).
		Owns(&corev1.ServiceAccount{}).
		Complete(r)
}
