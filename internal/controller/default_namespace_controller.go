package controller

import (
	"context"
	"fmt"
	"reflect"
	"time"

	"github.com/giantswarm/k8smetadata/pkg/annotation"
	k8smetadata "github.com/giantswarm/k8smetadata/pkg/label"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/discovery"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/predicate"

	"github.com/giantswarm/rbac-operator/api/v1alpha1"

	pkgkey "github.com/giantswarm/rbac-operator/pkg/key"
	"github.com/giantswarm/rbac-operator/pkg/project"
)

// DefaultNamespaceReconciler bootstraps global ClusterRoles, the automation ServiceAccount,
// user-group bindings, and flux RoleBindingTemplates. Triggered by the default namespace.
type DefaultNamespaceReconciler struct {
	client.Client
	Scheme          *runtime.Scheme
	DiscoveryClient discovery.DiscoveryInterface // needed for read-all ClusterRole

	// Subjects are []rbacv1.Subject instead of []accessgroup.AccessGroup because
	// service/internal/accessgroup cannot be imported from internal/controller.
	// Callers in service/service.go must convert via accessgroup.GroupsToSubjects().
	CustomerAdminSubjects  []rbacv1.Subject
	CustomerReaderSubjects []rbacv1.Subject
	GSAdminSubjects        []rbacv1.Subject
	Provider               string
}

// +kubebuilder:rbac:groups="",resources=namespaces,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=serviceaccounts,verbs=get;list;watch;create;update;patch
// +kubebuilder:rbac:groups="rbac.authorization.k8s.io",resources=clusterroles,verbs=get;list;watch;create;update;patch;bind;escalate
// +kubebuilder:rbac:groups="rbac.authorization.k8s.io",resources=clusterrolebindings,verbs=get;list;watch;create;update;patch;delete
// +kubebuilder:rbac:groups="rbac.authorization.k8s.io",resources=roles,verbs=get;list;watch;create;update;patch;bind;escalate
// +kubebuilder:rbac:groups="rbac.authorization.k8s.io",resources=rolebindings,verbs=get;list;watch;create;update;patch
// +kubebuilder:rbac:groups="auth.giantswarm.io",resources=rolebindingtemplates,verbs=get;list;watch;create;update;patch

func (r *DefaultNamespaceReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	log := logf.FromContext(ctx)

	ns := &corev1.Namespace{}
	if err := r.Get(ctx, req.NamespacedName, ns); err != nil {
		if apierrors.IsNotFound(err) {
			return ctrl.Result{}, nil
		}
		return ctrl.Result{}, err
	}
	if ns.Name != pkgkey.DefaultNamespaceName {
		return ctrl.Result{}, nil
	}

	log.Info("reconciling default namespace RBAC")

	if err := r.ensureReadAllClusterRole(ctx); err != nil {
		return ctrl.Result{}, fmt.Errorf("read-all ClusterRole: %w", err)
	}
	for _, spec := range r.namedClusterRoleSpecs() {
		if err := r.ensureClusterRole(ctx, spec.name, spec.note, spec.displayInUI, spec.rules); err != nil {
			return ctrl.Result{}, fmt.Errorf("ClusterRole %s: %w", spec.name, err)
		}
	}
	if err := r.ensureWriteKyvernoGeneratedESOClusterRole(ctx); err != nil {
		return ctrl.Result{}, fmt.Errorf("ClusterRole %s: %w", pkgkey.WriteKyvernoGeneratedESOResourcesPermissionsName, err)
	}
	if err := r.labelBuiltinClusterRoles(ctx); err != nil {
		return ctrl.Result{}, fmt.Errorf("label built-in ClusterRoles: %w", err)
	}
	if err := r.ensureAutomationSA(ctx); err != nil {
		return ctrl.Result{}, fmt.Errorf("automation SA: %w", err)
	}
	if err := r.ensureUserGroupBindings(ctx); err != nil {
		return ctrl.Result{}, fmt.Errorf("user group bindings: %w", err)
	}
	if err := r.ensureCatalogsRole(ctx); err != nil {
		return ctrl.Result{}, fmt.Errorf("catalogs Role: %w", err)
	}
	if err := r.ensureFluxRoleBindingTemplates(ctx); err != nil {
		return ctrl.Result{}, fmt.Errorf("flux RoleBindingTemplates: %w", err)
	}

	// Nothing watches the objects created here, so re-run periodically like the
	// operatorkit controller did, to undo drift and pick up new resource types
	// for read-all.
	return ctrl.Result{RequeueAfter: defaultNamespaceResyncPeriod}, nil
}

// defaultNamespaceResyncPeriod matches operatorkit's DefaultResyncPeriod.
const defaultNamespaceResyncPeriod = 5 * time.Minute

// ensureReadAllClusterRole builds the read-all ClusterRole from server-discovered
// resources, leaving out ConfigMaps and Secrets.
func (r *DefaultNamespaceReconciler) ensureReadAllClusterRole(ctx context.Context) error {
	// No fallback: a wildcard rule would grant read access to Secrets.
	if r.DiscoveryClient == nil {
		return fmt.Errorf("discovery client is required to build the %s ClusterRole", pkgkey.DefaultReadAllPermissionsName)
	}

	lists, err := r.DiscoveryClient.ServerPreferredResources()
	if err != nil {
		return err
	}
	var rules []rbacv1.PolicyRule
	for _, list := range lists {
		if len(list.APIResources) == 0 {
			continue
		}
		gv, err := schema.ParseGroupVersion(list.GroupVersion)
		if err != nil {
			continue
		}
		for _, res := range list.APIResources {
			if len(res.Verbs) == 0 {
				continue
			}
			if res.Name == "configmaps" || res.Name == "secrets" {
				continue
			}
			rules = append(rules, rbacv1.PolicyRule{
				APIGroups: []string{gv.Group},
				Resources: []string{res.Name},
				Verbs:     []string{"get", "list", "watch"},
			})
		}
	}
	// ServerPreferredResources leaves out subresources, but customers need
	// pods/log for pod logging.
	rules = append(rules, rbacv1.PolicyRule{
		APIGroups: []string{""}, Resources: []string{"pods/log"}, Verbs: []string{"get", "list"},
	})

	return r.ensureClusterRole(ctx, pkgkey.DefaultReadAllPermissionsName,
		"Grants read-only (get, list, watch) permissions to almost all resource types known on the management cluster, with exception of ConfigMap and Secret.",
		true, rules)
}

type clusterRoleSpec struct {
	name        string
	note        string
	displayInUI bool
	rules       []rbacv1.PolicyRule
}

// namedClusterRoleSpecs returns all global ClusterRoles except read-all (which needs discovery).
func (r *DefaultNamespaceReconciler) namedClusterRoleSpecs() []clusterRoleSpec {
	specs := []clusterRoleSpec{
		{
			name:        pkgkey.WriteOrganizationsPermissionsName,
			note:        "Grants full permissions to Organization CRs.",
			displayInUI: true,
			rules: []rbacv1.PolicyRule{{
				APIGroups: []string{"security.giantswarm.io"}, Resources: []string{"organizations"}, Verbs: []string{"*"},
			}},
		},
		{
			name:        pkgkey.WriteFluxResourcesPermissionsName,
			note:        "Grants full permissions to FluxCD related resource types.",
			displayInUI: true,
			rules: []rbacv1.PolicyRule{{
				APIGroups: []string{
					"helm.toolkit.fluxcd.io", "image.toolkit.fluxcd.io",
					"kustomize.toolkit.fluxcd.io",
					"notification.toolkit.fluxcd.io", "source.toolkit.fluxcd.io",
				},
				Resources: []string{
					"alerts", "buckets", "gitrepositories", "helmcharts", "helmreleases",
					"helmrepositories", "imagepolicies", "imagerepositories",
					"imageupdateautomations", "kustomizations", "ocirepositories",
					"providers", "receivers",
				},
				Verbs: []string{"*"},
			}},
		},
		{
			name:        pkgkey.WriteClientCertsPermissionsName,
			note:        "Grants full permissions on certconfigs.core.giantswarm.io resources.",
			displayInUI: true,
			rules: []rbacv1.PolicyRule{{
				APIGroups: []string{"core.giantswarm.io"}, Resources: []string{"certconfigs"}, Verbs: []string{"*"},
			}},
		},
		{
			name:        pkgkey.WriteSilencesPermissionsName,
			note:        "Grants full permissions for silences.monitoring.giantswarm.io resources.",
			displayInUI: true,
			rules: []rbacv1.PolicyRule{{
				APIGroups: []string{"monitoring.giantswarm.io"}, Resources: []string{"silences"}, Verbs: []string{"*"},
			}},
		},
		{
			name:        pkgkey.WritePolicyExceptionsPermissionsName,
			note:        "Grants full permissions for policyexceptions.kyverno.io resources.",
			displayInUI: true,
			rules: []rbacv1.PolicyRule{{
				APIGroups: []string{"kyverno.io"}, Resources: []string{"policyexceptions"}, Verbs: []string{"*"},
			}},
		},
		{
			// Bound to the automation ServiceAccount of every org namespace by
			// OrgNamespaceReconciler.
			name: pkgkey.ClusterAppChartLookupsPermissionsName,
			note: "Contains read-only permissions to cluster-scoped resources looked up " +
				"when rendering cluster Helm charts. It is bound to the organization automation " +
				"service account and thus cluster installing HelmReleases should use that service " +
				"account to reconcile.",
			displayInUI: true,
			rules: []rbacv1.PolicyRule{
				{APIGroups: []string{"release.giantswarm.io"}, Resources: []string{"releases"}, Verbs: []string{"get", "list", "watch"}},
				{APIGroups: []string{""}, Resources: []string{"nodes"}, Verbs: []string{"get", "list", "watch"}},
				{APIGroups: []string{"infrastructure.cluster.x-k8s.io"}, Resources: []string{"awsclusterroleidentities"}, Verbs: []string{"get", "list", "watch"}},
			},
		},
		{
			name:        pkgkey.ReadReleasesRole,
			note:        "Grants permissions needed for fetching Release CRs, which are cluster scoped. Will be granted automatically to any subject bound in an Organization namespace.",
			displayInUI: false,
			rules: []rbacv1.PolicyRule{{
				APIGroups: []string{"release.giantswarm.io"}, Resources: []string{"releases"}, Verbs: []string{"get", "list", "watch"},
			}},
		},
		// No rules — used as RoleRef in RoleBindings created by ClusterNamespaceReconciler.
		{
			name:        pkgkey.ReadClusterNamespaceAppsRole,
			note:        "If referenced within an organization namespace, grants read-only (get, list, watch) permissions to app resources in cluster namespaces belonging to the organization.",
			displayInUI: true,
			rules:       nil,
		},
		{
			name:        pkgkey.WriteClusterNamespaceAppsRole,
			note:        "If referenced within an organization namespace, grants read and write permissions to app resources in cluster namespaces belonging to the organization.",
			displayInUI: true,
			rules:       nil,
		},
	}
	if r.Provider == "capa" {
		specs = append(specs, clusterRoleSpec{
			name:        pkgkey.WriteAWSClusterRoleIdentityPermissionsName,
			note:        "Grants full permissions for awsclusterroleidentities.infrastructure.cluster.x-k8s.io resources.",
			displayInUI: true,
			rules: []rbacv1.PolicyRule{{
				APIGroups: []string{"infrastructure.cluster.x-k8s.io"},
				Resources: []string{"awsclusterroleidentities"},
				Verbs:     []string{"*"},
			}},
		})
	}
	return specs
}

func (r *DefaultNamespaceReconciler) ensureClusterRole(ctx context.Context, name, note string, displayInUI bool, rules []rbacv1.PolicyRule) error {
	displayVal := "false"
	if displayInUI {
		displayVal = "true"
	}
	cr := &rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: name}}
	_, err := ctrl.CreateOrUpdate(ctx, r.Client, cr, func() error {
		if cr.Labels == nil {
			cr.Labels = map[string]string{}
		}
		cr.Labels[k8smetadata.ManagedBy] = project.Name()
		cr.Labels[k8smetadata.DisplayInUserInterface] = displayVal
		if cr.Annotations == nil {
			cr.Annotations = map[string]string{}
		}
		cr.Annotations[annotation.Notes] = note
		cr.Rules = rules
		return nil
	})
	return err
}

// ensureWriteKyvernoGeneratedESOClusterRole ensures the ClusterRole bound to
// Kyverno's background controller in every org namespace. It has no
// DisplayInUserInterface label: it grants read access to Secrets, so it isn't
// offered to customers.
func (r *DefaultNamespaceReconciler) ensureWriteKyvernoGeneratedESOClusterRole(ctx context.Context) error {
	cr := &rbacv1.ClusterRole{ObjectMeta: metav1.ObjectMeta{Name: pkgkey.WriteKyvernoGeneratedESOResourcesPermissionsName}}
	_, err := ctrl.CreateOrUpdate(ctx, r.Client, cr, func() error {
		if cr.Labels == nil {
			cr.Labels = map[string]string{}
		}
		cr.Labels[k8smetadata.ManagedBy] = project.Name()
		if cr.Annotations == nil {
			cr.Annotations = map[string]string{}
		}
		cr.Annotations[annotation.Notes] = "Grants Kyverno's background controller the permissions to generate " +
			"externalsecrets.external-secrets.io and secretstores.external-secrets.io resources " +
			"from the Secrets which trigger them. It is bound to that controller in each " +
			"organization namespace."
		cr.Rules = []rbacv1.PolicyRule{
			{APIGroups: []string{"external-secrets.io"}, Resources: []string{"externalsecrets", "secretstores"}, Verbs: []string{"get", "list", "watch", "create", "update", "patch", "delete"}},
			{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get", "list", "watch"}},
		}
		return nil
	})
	return err
}

// labelBuiltinClusterRoles adds display and managed-by labels to Kubernetes built-in ClusterRoles.
// The list comes from service/controller/defaultnamespace/key/key.go DefaultClusterRolesToDisplayInUI().
func (r *DefaultNamespaceReconciler) labelBuiltinClusterRoles(ctx context.Context) error {
	for _, name := range defaultBuiltinClusterRoles() {
		cr := &rbacv1.ClusterRole{}
		if err := r.Get(ctx, client.ObjectKey{Name: name}, cr); apierrors.IsNotFound(err) {
			continue
		} else if err != nil {
			return err
		}
		if cr.Labels[k8smetadata.DisplayInUserInterface] == "true" && cr.Labels[k8smetadata.ManagedBy] == "Kubernetes" {
			continue
		}
		if cr.Labels == nil {
			cr.Labels = map[string]string{}
		}
		cr.Labels[k8smetadata.DisplayInUserInterface] = "true"
		cr.Labels[k8smetadata.ManagedBy] = "Kubernetes"
		if err := r.Update(ctx, cr); err != nil {
			return err
		}
	}
	return nil
}

// defaultBuiltinClusterRoles returns the list from service/controller/defaultnamespace/key/key.go
// DefaultClusterRolesToDisplayInUI(). That function returns ["cluster-admin"].
func defaultBuiltinClusterRoles() []string {
	return []string{"cluster-admin"}
}

func (r *DefaultNamespaceReconciler) ensureAutomationSA(ctx context.Context) error {
	sa := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{
		Name: pkgkey.AutomationServiceAccountName, Namespace: pkgkey.DefaultNamespaceName,
	}}
	if _, err := ctrl.CreateOrUpdate(ctx, r.Client, sa, func() error {
		if sa.Labels == nil {
			sa.Labels = map[string]string{}
		}
		sa.Labels[k8smetadata.ManagedBy] = project.Name()
		return nil
	}); err != nil {
		return err
	}

	type crbSpec struct{ name, role string }
	crbs := []crbSpec{
		{pkgkey.ReadAllAutomationSAClusterRoleBindingName(), pkgkey.DefaultReadAllPermissionsName},
		{pkgkey.WriteOrganizationsAutomationSARoleBindingName(), pkgkey.WriteOrganizationsPermissionsName},
		{pkgkey.WriteClientCertsAutomationSARoleBindingName(), pkgkey.WriteClientCertsPermissionsName},
		{pkgkey.WriteSilencesAutomationSARoleBindingName(), pkgkey.WriteSilencesPermissionsName},
		{pkgkey.WritePolicyExceptionsAutomationSARoleBindingName(), pkgkey.WritePolicyExceptionsPermissionsName},
	}
	if r.Provider == "capa" {
		crbs = append(crbs, crbSpec{
			pkgkey.WriteAWSClusterRoleIdentityAutomationSARoleBindingName(),
			pkgkey.WriteAWSClusterRoleIdentityPermissionsName,
		})
	}
	for _, spec := range crbs {
		crb := &rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: spec.name}}
		if _, err := ctrl.CreateOrUpdate(ctx, r.Client, crb, func() error {
			if crb.Labels == nil {
				crb.Labels = map[string]string{}
			}
			crb.Labels[k8smetadata.ManagedBy] = project.Name()
			crb.Subjects = []rbacv1.Subject{{
				Kind: "ServiceAccount", Name: pkgkey.AutomationServiceAccountName, Namespace: pkgkey.DefaultNamespaceName,
			}}
			crb.RoleRef = rbacv1.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "ClusterRole", Name: spec.role}
			return nil
		}); err != nil {
			return fmt.Errorf("ClusterRoleBinding %s: %w", spec.name, err)
		}
	}

	// write-all RoleBinding in default namespace for automation SA
	rb := &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{
		Name: pkgkey.WriteAllAutomationSARoleBindingName(), Namespace: pkgkey.DefaultNamespaceName,
	}}
	_, err := ctrl.CreateOrUpdate(ctx, r.Client, rb, func() error {
		if rb.Labels == nil {
			rb.Labels = map[string]string{}
		}
		rb.Labels[k8smetadata.ManagedBy] = project.Name()
		rb.Subjects = []rbacv1.Subject{{
			Kind: "ServiceAccount", Name: pkgkey.AutomationServiceAccountName, Namespace: pkgkey.DefaultNamespaceName,
		}}
		rb.RoleRef = rbacv1.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "ClusterRole", Name: pkgkey.ClusterAdminClusterRoleName}
		return nil
	})
	return err
}

func (r *DefaultNamespaceReconciler) ensureUserGroupBindings(ctx context.Context) error {
	if err := r.ensureCRB(ctx,
		pkgkey.WriteAllGSGroupClusterRoleBindingName(),
		pkgkey.ClusterAdminClusterRoleName,
		r.GSAdminSubjects); err != nil {
		return err
	}
	// Customer groups must not get cluster-admin on the whole management
	// cluster. Delete the ClusterRoleBinding created by earlier releases.
	crb := &rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: pkgkey.WriteAllCustomerGroupClusterRoleBindingName()}}
	if err := r.Delete(ctx, crb); client.IgnoreNotFound(err) != nil {
		return fmt.Errorf("deleting ClusterRoleBinding %s: %w", crb.Name, err)
	}
	if len(r.CustomerAdminSubjects) > 0 {
		allCustomer := make([]rbacv1.Subject, len(r.CustomerAdminSubjects)+len(r.CustomerReaderSubjects))
		copy(allCustomer, r.CustomerAdminSubjects)
		copy(allCustomer[len(r.CustomerAdminSubjects):], r.CustomerReaderSubjects)
		if err := r.ensureCRB(ctx,
			pkgkey.ReadAllCustomerGroupClusterRoleBindingName(),
			pkgkey.DefaultReadAllPermissionsName, allCustomer); err != nil {
			return err
		}
		if err := r.ensureCRB(ctx,
			pkgkey.WriteOrganizationsCustomerGroupClusterRoleBindingName(),
			pkgkey.WriteOrganizationsPermissionsName,
			r.CustomerAdminSubjects); err != nil {
			return err
		}
		rb := &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{
			Name: pkgkey.WriteAllCustomerGroupRoleBindingName(), Namespace: pkgkey.DefaultNamespaceName,
		}}
		if _, err := ctrl.CreateOrUpdate(ctx, r.Client, rb, func() error {
			if rb.Labels == nil {
				rb.Labels = map[string]string{}
			}
			rb.Labels[k8smetadata.ManagedBy] = project.Name()
			rb.Subjects = r.CustomerAdminSubjects
			rb.RoleRef = rbacv1.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "ClusterRole", Name: pkgkey.ClusterAdminClusterRoleName}
			return nil
		}); err != nil {
			return err
		}
		if r.Provider == "capa" {
			if err := r.ensureCRB(ctx,
				pkgkey.WriteAWSClusterRoleIdentityCustomerGroupClusterRoleBindingName(),
				pkgkey.WriteAWSClusterRoleIdentityPermissionsName,
				r.CustomerAdminSubjects); err != nil {
				return err
			}
		}
	} else if len(r.CustomerReaderSubjects) > 0 {
		all := make([]rbacv1.Subject, len(r.CustomerAdminSubjects)+len(r.CustomerReaderSubjects))
		copy(all, r.CustomerAdminSubjects)
		copy(all[len(r.CustomerAdminSubjects):], r.CustomerReaderSubjects)
		if err := r.ensureCRB(ctx,
			pkgkey.ReadAllCustomerGroupClusterRoleBindingName(),
			pkgkey.DefaultReadAllPermissionsName, all); err != nil {
			return err
		}
	}
	return nil
}

func (r *DefaultNamespaceReconciler) ensureCRB(ctx context.Context, name, roleName string, subjects []rbacv1.Subject) error {
	crb := &rbacv1.ClusterRoleBinding{ObjectMeta: metav1.ObjectMeta{Name: name}}
	_, err := ctrl.CreateOrUpdate(ctx, r.Client, crb, func() error {
		if crb.Labels == nil {
			crb.Labels = map[string]string{}
		}
		crb.Labels[k8smetadata.ManagedBy] = project.Name()
		crb.Subjects = subjects
		crb.RoleRef = rbacv1.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "ClusterRole", Name: roleName}
		return nil
	})
	return err
}

func (r *DefaultNamespaceReconciler) ensureCatalogsRole(ctx context.Context) error {
	role := &rbacv1.Role{ObjectMeta: metav1.ObjectMeta{
		Name: pkgkey.ReadDefaultCatalogsRole, Namespace: pkgkey.DefaultNamespaceName,
	}}
	_, err := ctrl.CreateOrUpdate(ctx, r.Client, role, func() error {
		if role.Labels == nil {
			role.Labels = map[string]string{}
		}
		role.Labels[k8smetadata.ManagedBy] = project.Name()
		role.Labels[k8smetadata.DisplayInUserInterface] = "false"
		if role.Annotations == nil {
			role.Annotations = map[string]string{}
		}
		role.Annotations[annotation.Notes] = "Grants permissions needed for fetching Catalog and AppCatalogEntry CRs in the default namespace. Will be granted automatically to any subject bound to an Organization namespace."
		role.Rules = []rbacv1.PolicyRule{
			{APIGroups: []string{"application.giantswarm.io"}, Resources: []string{"catalogs"}, Verbs: []string{"get", "list", "watch"}},
			{APIGroups: []string{"application.giantswarm.io"}, Resources: []string{"appcatalogentries"}, Verbs: []string{"get", "list", "watch"}},
		}
		return nil
	})
	return err
}

func (r *DefaultNamespaceReconciler) ensureFluxRoleBindingTemplates(ctx context.Context) error {
	writeAllSubjects := []rbacv1.Subject{
		{Kind: "ServiceAccount", Name: pkgkey.AutomationServiceAccountName},
		{Kind: "ServiceAccount", Name: pkgkey.AutomationServiceAccountName, Namespace: pkgkey.DefaultNamespaceName},
	}
	var crdSubjects []rbacv1.Subject
	for _, sa := range pkgkey.FluxCrdServiceAccounts {
		crdSubjects = append(crdSubjects, rbacv1.Subject{
			Kind: "ServiceAccount", Name: sa, Namespace: pkgkey.FluxNamespaceName,
		})
	}
	var reconcilerSubjects []rbacv1.Subject
	for _, sa := range pkgkey.FluxReconcilerServiceAccounts {
		reconcilerSubjects = append(reconcilerSubjects, rbacv1.Subject{
			Kind: "ServiceAccount", Name: sa, Namespace: pkgkey.FluxNamespaceName,
		})
	}

	templates := []v1alpha1.RoleBindingTemplate{
		makeFluxRBT(pkgkey.WriteAllAutomationSARoleBindingName(), pkgkey.ClusterAdminClusterRoleName, writeAllSubjects),
		makeFluxRBT(pkgkey.FluxCRDRoleBindingName, pkgkey.UpstreamFluxCRDClusterRole, crdSubjects),
		makeFluxRBT(pkgkey.FluxReconcilerRoleBindingName, pkgkey.ClusterAdminClusterRoleName, reconcilerSubjects),
	}

	for i := range templates {
		t := &templates[i]
		existing := &v1alpha1.RoleBindingTemplate{}
		err := r.Get(ctx, client.ObjectKey{Name: t.Name}, existing)
		if apierrors.IsNotFound(err) {
			if err := r.Create(ctx, t); err != nil && !apierrors.IsAlreadyExists(err) {
				return fmt.Errorf("create RoleBindingTemplate %s: %w", t.Name, err)
			}
		} else if err != nil {
			return err
		} else if !reflect.DeepEqual(existing.Spec, t.Spec) {
			existing.Spec = t.Spec
			if err := r.Update(ctx, existing); err != nil {
				return fmt.Errorf("update RoleBindingTemplate %s: %w", t.Name, err)
			}
		}
	}
	return nil
}

func makeFluxRBT(name, role string, subjects []rbacv1.Subject) v1alpha1.RoleBindingTemplate {
	return v1alpha1.RoleBindingTemplate{
		ObjectMeta: metav1.ObjectMeta{
			Name:   name,
			Labels: map[string]string{k8smetadata.ManagedBy: project.Name()},
		},
		Spec: v1alpha1.RoleBindingTemplateSpec{
			Template: v1alpha1.RoleBindingTemplateResource{
				Metadata: v1alpha1.RoleBindingTemplateMetadata{Name: name},
				Subjects: subjects,
				RoleRef:  rbacv1.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "ClusterRole", Name: role},
			},
		},
	}
}

func (r *DefaultNamespaceReconciler) SetupWithManager(mgr ctrl.Manager) error {
	defaultPredicate := predicate.NewPredicateFuncs(func(obj client.Object) bool {
		return obj.GetName() == pkgkey.DefaultNamespaceName
	})
	// Named, because the org namespace controller also reconciles Namespaces
	// and controller names must be unique.
	return ctrl.NewControllerManagedBy(mgr).
		Named("defaultnamespace").
		For(&corev1.Namespace{}, builder.WithPredicates(defaultPredicate)).
		Complete(r)
}
