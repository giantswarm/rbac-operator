package controller

import (
	"slices"

	"github.com/giantswarm/k8smetadata/pkg/annotation"
	k8smetadata "github.com/giantswarm/k8smetadata/pkg/label"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/giantswarm/rbac-operator/api/v1alpha1"
	pkgkey "github.com/giantswarm/rbac-operator/pkg/key"
	"github.com/giantswarm/rbac-operator/pkg/project"
)

// This file holds the static part of the default RBAC: objects that only
// depend on the operator's configuration, which comes from Helm values.
//
// TODO: all of these can probably be templates in the Helm chart instead.
// The operator would then only keep what Helm cannot do, see Reconcile.

// defaultRBACObjects is the desired state of the static default RBAC.
type defaultRBACObjects struct {
	ClusterRoles         []*rbacv1.ClusterRole
	ClusterRoleBindings  []*rbacv1.ClusterRoleBinding
	Roles                []*rbacv1.Role
	RoleBindings         []*rbacv1.RoleBinding
	ServiceAccounts      []*corev1.ServiceAccount
	RoleBindingTemplates []*v1alpha1.RoleBindingTemplate
}

func (r *DefaultRBACStaticReconciler) desiredDefaultRBAC() defaultRBACObjects {
	var objs defaultRBACObjects
	objs.ClusterRoles = r.desiredClusterRoles()
	objs.Roles = []*rbacv1.Role{desiredCatalogsRole()}
	objs.ServiceAccounts = []*corev1.ServiceAccount{desiredAutomationServiceAccount()}

	crbs, rbs := r.desiredAutomationBindings()
	objs.ClusterRoleBindings = append(objs.ClusterRoleBindings, crbs...)
	objs.RoleBindings = append(objs.RoleBindings, rbs...)

	crbs, rbs = r.desiredAccessGroupBindings()
	objs.ClusterRoleBindings = append(objs.ClusterRoleBindings, crbs...)
	objs.RoleBindings = append(objs.RoleBindings, rbs...)

	objs.RoleBindingTemplates = desiredFluxRoleBindingTemplates()
	return objs
}

// desiredClusterRoles returns the global ClusterRoles, except read-all, which
// is built from API discovery.
//
// TODO: static, can probably move to the Helm chart.
func (r *DefaultRBACStaticReconciler) desiredClusterRoles() []*rbacv1.ClusterRole {
	allVerbs := []string{"*"}
	readVerbs := []string{"get", "list", "watch"}

	clusterRoles := []*rbacv1.ClusterRole{
		newClusterRole(pkgkey.WriteOrganizationsPermissionsName, "Grants full permissions to Organization CRs.", true,
			rbacv1.PolicyRule{APIGroups: []string{"security.giantswarm.io"}, Resources: []string{"organizations"}, Verbs: allVerbs},
		),
		newClusterRole(pkgkey.WriteFluxResourcesPermissionsName, "Grants full permissions to FluxCD related resource types.", true,
			rbacv1.PolicyRule{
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
				Verbs: allVerbs,
			},
		),
		newClusterRole(pkgkey.WriteClientCertsPermissionsName, "Grants full permissions on certconfigs.core.giantswarm.io resources.", true,
			rbacv1.PolicyRule{APIGroups: []string{"core.giantswarm.io"}, Resources: []string{"certconfigs"}, Verbs: allVerbs},
		),
		newClusterRole(pkgkey.WriteSilencesPermissionsName, "Grants full permissions for silences.monitoring.giantswarm.io resources.", true,
			rbacv1.PolicyRule{APIGroups: []string{"monitoring.giantswarm.io"}, Resources: []string{"silences"}, Verbs: allVerbs},
		),
		newClusterRole(pkgkey.WritePolicyExceptionsPermissionsName, "Grants full permissions for policyexceptions.kyverno.io resources.", true,
			rbacv1.PolicyRule{APIGroups: []string{"kyverno.io"}, Resources: []string{"policyexceptions"}, Verbs: allVerbs},
		),
		writeKyvernoGeneratedESOClusterRole(),
		// Bound to the automation ServiceAccount of every org namespace by
		// OrgNamespaceReconciler.
		newClusterRole(pkgkey.ClusterAppChartLookupsPermissionsName,
			"Contains read-only permissions to cluster-scoped resources looked up "+
				"when rendering cluster Helm charts. It is bound to the organization automation "+
				"service account and thus cluster installing HelmReleases should use that service "+
				"account to reconcile.",
			true,
			rbacv1.PolicyRule{APIGroups: []string{"release.giantswarm.io"}, Resources: []string{"releases"}, Verbs: readVerbs},
			rbacv1.PolicyRule{APIGroups: []string{""}, Resources: []string{"nodes"}, Verbs: readVerbs},
			rbacv1.PolicyRule{APIGroups: []string{"infrastructure.cluster.x-k8s.io"}, Resources: []string{"awsclusterroleidentities"}, Verbs: readVerbs},
		),
		newClusterRole(pkgkey.ReadReleasesRole,
			"Grants permissions needed for fetching Release CRs, which are cluster scoped. Will be granted automatically to any subject bound in an Organization namespace.",
			false,
			rbacv1.PolicyRule{APIGroups: []string{"release.giantswarm.io"}, Resources: []string{"releases"}, Verbs: readVerbs},
		),
		// No rules: only used as the role reference of RoleBindings in
		// organization namespaces, which the cluster namespace controller
		// turns into access to cluster namespace apps.
		newClusterRole(pkgkey.ReadClusterNamespaceAppsRole,
			"If referenced within an organization namespace, grants read-only (get, list, watch) permissions to app resources in cluster namespaces belonging to the organization.",
			true,
		),
		newClusterRole(pkgkey.WriteClusterNamespaceAppsRole,
			"If referenced within an organization namespace, grants read and write permissions to app resources in cluster namespaces belonging to the organization.",
			true,
		),
	}
	if r.Provider == "capa" {
		clusterRoles = append(clusterRoles, newClusterRole(pkgkey.WriteAWSClusterRoleIdentityPermissionsName,
			"Grants full permissions for awsclusterroleidentities.infrastructure.cluster.x-k8s.io resources.", true,
			rbacv1.PolicyRule{APIGroups: []string{"infrastructure.cluster.x-k8s.io"}, Resources: []string{"awsclusterroleidentities"}, Verbs: allVerbs},
		))
	}
	return clusterRoles
}

// desiredCatalogsRole grants access to the catalogs in the default namespace.
//
// TODO: static, can probably move to the Helm chart.
func desiredCatalogsRole() *rbacv1.Role {
	role := &rbacv1.Role{
		ObjectMeta: managedObjectMeta(pkgkey.ReadDefaultCatalogsRole, pkgkey.DefaultNamespaceName),
		Rules: []rbacv1.PolicyRule{
			{APIGroups: []string{"application.giantswarm.io"}, Resources: []string{"catalogs"}, Verbs: []string{"get", "list", "watch"}},
			{APIGroups: []string{"application.giantswarm.io"}, Resources: []string{"appcatalogentries"}, Verbs: []string{"get", "list", "watch"}},
		},
	}
	role.Labels[k8smetadata.DisplayInUserInterface] = "false"
	role.Annotations = map[string]string{
		annotation.Notes: "Grants permissions needed for fetching Catalog and AppCatalogEntry CRs in the default namespace. Will be granted automatically to any subject bound to an Organization namespace.",
	}
	return role
}

// desiredAutomationServiceAccount is the automation ServiceAccount in the
// default namespace.
//
// TODO: static, can probably move to the Helm chart.
func desiredAutomationServiceAccount() *corev1.ServiceAccount {
	return &corev1.ServiceAccount{
		ObjectMeta: managedObjectMeta(pkgkey.AutomationServiceAccountName, pkgkey.DefaultNamespaceName),
	}
}

// desiredAutomationBindings binds the automation ServiceAccount in the
// default namespace to the global ClusterRoles, and to cluster-admin in the
// default namespace.
//
// TODO: static, can probably move to the Helm chart.
func (r *DefaultRBACStaticReconciler) desiredAutomationBindings() ([]*rbacv1.ClusterRoleBinding, []*rbacv1.RoleBinding) {
	automationSA := []rbacv1.Subject{{
		Kind: rbacv1.ServiceAccountKind, Name: pkgkey.AutomationServiceAccountName, Namespace: pkgkey.DefaultNamespaceName,
	}}

	crbs := []*rbacv1.ClusterRoleBinding{
		newClusterRoleBinding(pkgkey.ReadAllAutomationSAClusterRoleBindingName(), pkgkey.DefaultReadAllPermissionsName, automationSA),
		newClusterRoleBinding(pkgkey.WriteOrganizationsAutomationSARoleBindingName(), pkgkey.WriteOrganizationsPermissionsName, automationSA),
		newClusterRoleBinding(pkgkey.WriteClientCertsAutomationSARoleBindingName(), pkgkey.WriteClientCertsPermissionsName, automationSA),
		newClusterRoleBinding(pkgkey.WriteSilencesAutomationSARoleBindingName(), pkgkey.WriteSilencesPermissionsName, automationSA),
		newClusterRoleBinding(pkgkey.WritePolicyExceptionsAutomationSARoleBindingName(), pkgkey.WritePolicyExceptionsPermissionsName, automationSA),
	}
	if r.Provider == "capa" {
		crbs = append(crbs, newClusterRoleBinding(
			pkgkey.WriteAWSClusterRoleIdentityAutomationSARoleBindingName(),
			pkgkey.WriteAWSClusterRoleIdentityPermissionsName,
			automationSA,
		))
	}

	rbs := []*rbacv1.RoleBinding{
		newRoleBinding(pkgkey.WriteAllAutomationSARoleBindingName(), pkgkey.DefaultNamespaceName, pkgkey.ClusterAdminClusterRoleName, automationSA),
	}
	return crbs, rbs
}

// desiredAccessGroupBindings binds the configured Giant Swarm and customer
// access groups.
//
// TODO: only depends on the access groups and the provider, which are Helm
// values, so this can probably move to the Helm chart.
func (r *DefaultRBACStaticReconciler) desiredAccessGroupBindings() ([]*rbacv1.ClusterRoleBinding, []*rbacv1.RoleBinding) {
	crbs := []*rbacv1.ClusterRoleBinding{
		newClusterRoleBinding(pkgkey.WriteAllGSGroupClusterRoleBindingName(), pkgkey.ClusterAdminClusterRoleName, r.GSAdminSubjects),
	}
	var rbs []*rbacv1.RoleBinding

	allCustomers := slices.Concat(r.CustomerAdminSubjects, r.CustomerReaderSubjects)
	if len(allCustomers) > 0 {
		crbs = append(crbs, newClusterRoleBinding(pkgkey.ReadAllCustomerGroupClusterRoleBindingName(), pkgkey.DefaultReadAllPermissionsName, allCustomers))
	}
	if len(r.CustomerAdminSubjects) > 0 {
		crbs = append(crbs, newClusterRoleBinding(
			pkgkey.WriteOrganizationsCustomerGroupClusterRoleBindingName(),
			pkgkey.WriteOrganizationsPermissionsName,
			r.CustomerAdminSubjects,
		))
		if r.Provider == "capa" {
			crbs = append(crbs, newClusterRoleBinding(
				pkgkey.WriteAWSClusterRoleIdentityCustomerGroupClusterRoleBindingName(),
				pkgkey.WriteAWSClusterRoleIdentityPermissionsName,
				r.CustomerAdminSubjects,
			))
		}
		rbs = append(rbs, newRoleBinding(
			pkgkey.WriteAllCustomerGroupRoleBindingName(),
			pkgkey.DefaultNamespaceName,
			pkgkey.ClusterAdminClusterRoleName,
			r.CustomerAdminSubjects,
		))
	}
	return crbs, rbs
}

// desiredFluxRoleBindingTemplates returns the RoleBindingTemplates that give
// the automation and Flux ServiceAccounts access in organization namespaces.
//
// TODO: static, can probably move to the Helm chart.
func desiredFluxRoleBindingTemplates() []*v1alpha1.RoleBindingTemplate {
	writeAllSubjects := []rbacv1.Subject{
		{Kind: rbacv1.ServiceAccountKind, Name: pkgkey.AutomationServiceAccountName},
		{Kind: rbacv1.ServiceAccountKind, Name: pkgkey.AutomationServiceAccountName, Namespace: pkgkey.DefaultNamespaceName},
	}
	fluxSubjects := func(serviceAccounts []string) []rbacv1.Subject {
		var subjects []rbacv1.Subject
		for _, sa := range serviceAccounts {
			subjects = append(subjects, rbacv1.Subject{Kind: rbacv1.ServiceAccountKind, Name: sa, Namespace: pkgkey.FluxNamespaceName})
		}
		return subjects
	}

	return []*v1alpha1.RoleBindingTemplate{
		newFluxRoleBindingTemplate(pkgkey.WriteAllAutomationSARoleBindingName(), pkgkey.ClusterAdminClusterRoleName, writeAllSubjects),
		newFluxRoleBindingTemplate(pkgkey.FluxCRDRoleBindingName, pkgkey.UpstreamFluxCRDClusterRole, fluxSubjects(pkgkey.FluxCrdServiceAccounts)),
		newFluxRoleBindingTemplate(pkgkey.FluxReconcilerRoleBindingName, pkgkey.ClusterAdminClusterRoleName, fluxSubjects(pkgkey.FluxReconcilerServiceAccounts)),
	}
}

func managedObjectMeta(name, namespace string) metav1.ObjectMeta {
	return metav1.ObjectMeta{
		Name:      name,
		Namespace: namespace,
		Labels:    map[string]string{k8smetadata.ManagedBy: project.Name()},
	}
}

// writeKyvernoGeneratedESOClusterRole is bound to Kyverno's background
// controller in every org namespace by the rbac controller. It has no
// DisplayInUserInterface label: it grants read access to Secrets, so it isn't
// offered to customers.
func writeKyvernoGeneratedESOClusterRole() *rbacv1.ClusterRole {
	clusterRole := newClusterRole(pkgkey.WriteKyvernoGeneratedESOResourcesPermissionsName,
		"Grants Kyverno's background controller the permissions to generate "+
			"externalsecrets.external-secrets.io and secretstores.external-secrets.io resources "+
			"from the Secrets which trigger them. It is bound to that controller in each "+
			"organization namespace.",
		false,
		rbacv1.PolicyRule{APIGroups: []string{"external-secrets.io"}, Resources: []string{"externalsecrets", "secretstores"}, Verbs: []string{"get", "list", "watch", "create", "update", "patch", "delete"}},
		rbacv1.PolicyRule{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get", "list", "watch"}},
	)
	delete(clusterRole.Labels, k8smetadata.DisplayInUserInterface)
	return clusterRole
}

func newClusterRole(name, note string, displayInUI bool, rules ...rbacv1.PolicyRule) *rbacv1.ClusterRole {
	clusterRole := &rbacv1.ClusterRole{
		ObjectMeta: managedObjectMeta(name, ""),
		Rules:      rules,
	}
	clusterRole.Labels[k8smetadata.DisplayInUserInterface] = "false"
	if displayInUI {
		clusterRole.Labels[k8smetadata.DisplayInUserInterface] = "true"
	}
	clusterRole.Annotations = map[string]string{annotation.Notes: note}
	return clusterRole
}

func newClusterRoleBinding(name, clusterRole string, subjects []rbacv1.Subject) *rbacv1.ClusterRoleBinding {
	return &rbacv1.ClusterRoleBinding{
		ObjectMeta: managedObjectMeta(name, ""),
		Subjects:   subjects,
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: clusterRole},
	}
}

func newRoleBinding(name, namespace, clusterRole string, subjects []rbacv1.Subject) *rbacv1.RoleBinding {
	return &rbacv1.RoleBinding{
		ObjectMeta: managedObjectMeta(name, namespace),
		Subjects:   subjects,
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: clusterRole},
	}
}

func newFluxRoleBindingTemplate(name, clusterRole string, subjects []rbacv1.Subject) *v1alpha1.RoleBindingTemplate {
	return &v1alpha1.RoleBindingTemplate{
		ObjectMeta: managedObjectMeta(name, ""),
		Spec: v1alpha1.RoleBindingTemplateSpec{
			Template: v1alpha1.RoleBindingTemplateResource{
				Metadata: v1alpha1.RoleBindingTemplateMetadata{Name: name},
				Subjects: subjects,
				RoleRef:  rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: clusterRole},
			},
		},
	}
}
