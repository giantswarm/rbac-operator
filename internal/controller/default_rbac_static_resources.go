package controller

import (
	"slices"

	"github.com/giantswarm/k8smetadata/pkg/annotation"
	k8smetadata "github.com/giantswarm/k8smetadata/pkg/label"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/giantswarm/rbac-operator/api/v1alpha1"
	pkgkey "github.com/giantswarm/rbac-operator/pkg/key"
	"github.com/giantswarm/rbac-operator/pkg/project"
)

// staticObjects returns the static part of the default RBAC: objects that
// only depend on the operator's configuration, which comes from Helm values.
// read-all is not part of it, since it is built from API discovery.
//
// TODO: all of these can probably be templates in the Helm chart instead.
// The operator would then only keep DefaultRBACReconciler.
func (r *DefaultRBACStaticReconciler) staticObjects() []client.Object {
	allVerbs := []string{"*"}
	readVerbs := []string{"get", "list", "watch"}
	capa := r.Provider == "capa"
	automationSA := []rbacv1.Subject{{
		Kind: rbacv1.ServiceAccountKind, Name: pkgkey.AutomationServiceAccountName, Namespace: pkgkey.DefaultNamespaceName,
	}}

	// Global ClusterRoles.
	objs := []client.Object{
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
	if capa {
		objs = append(objs, newClusterRole(pkgkey.WriteAWSClusterRoleIdentityPermissionsName,
			"Grants full permissions for awsclusterroleidentities.infrastructure.cluster.x-k8s.io resources.", true,
			rbacv1.PolicyRule{APIGroups: []string{"infrastructure.cluster.x-k8s.io"}, Resources: []string{"awsclusterroleidentities"}, Verbs: allVerbs},
		))
	}

	// Access to the catalogs in the default namespace.
	catalogs := &rbacv1.Role{
		ObjectMeta: managedObjectMeta(pkgkey.ReadDefaultCatalogsRole, pkgkey.DefaultNamespaceName),
		Rules: []rbacv1.PolicyRule{
			{APIGroups: []string{"application.giantswarm.io"}, Resources: []string{"catalogs"}, Verbs: readVerbs},
			{APIGroups: []string{"application.giantswarm.io"}, Resources: []string{"appcatalogentries"}, Verbs: readVerbs},
		},
	}
	catalogs.Labels[k8smetadata.DisplayInUserInterface] = "false"
	catalogs.Annotations = map[string]string{
		annotation.Notes: "Grants permissions needed for fetching Catalog and AppCatalogEntry CRs in the default namespace. Will be granted automatically to any subject bound to an Organization namespace.",
	}
	objs = append(objs, catalogs)

	// The automation ServiceAccount in the default namespace, bound to the
	// global ClusterRoles and to cluster-admin in the default namespace.
	objs = append(objs,
		&corev1.ServiceAccount{ObjectMeta: managedObjectMeta(pkgkey.AutomationServiceAccountName, pkgkey.DefaultNamespaceName)},
		newClusterRoleBinding(pkgkey.ReadAllAutomationSAClusterRoleBindingName(), pkgkey.DefaultReadAllPermissionsName, automationSA),
		newClusterRoleBinding(pkgkey.WriteOrganizationsAutomationSARoleBindingName(), pkgkey.WriteOrganizationsPermissionsName, automationSA),
		newClusterRoleBinding(pkgkey.WriteClientCertsAutomationSARoleBindingName(), pkgkey.WriteClientCertsPermissionsName, automationSA),
		newClusterRoleBinding(pkgkey.WriteSilencesAutomationSARoleBindingName(), pkgkey.WriteSilencesPermissionsName, automationSA),
		newClusterRoleBinding(pkgkey.WritePolicyExceptionsAutomationSARoleBindingName(), pkgkey.WritePolicyExceptionsPermissionsName, automationSA),
		newRoleBinding(pkgkey.WriteAllAutomationSARoleBindingName(), pkgkey.DefaultNamespaceName, pkgkey.ClusterAdminClusterRoleName, automationSA),
	)
	if capa {
		objs = append(objs, newClusterRoleBinding(
			pkgkey.WriteAWSClusterRoleIdentityAutomationSARoleBindingName(), pkgkey.WriteAWSClusterRoleIdentityPermissionsName, automationSA,
		))
	}

	// The configured access groups: Giant Swarm admins get cluster-admin,
	// customers get read-all, and customer admins can also write
	// organizations and have cluster-admin in the default namespace.
	objs = append(objs, newClusterRoleBinding(pkgkey.WriteAllGSGroupClusterRoleBindingName(), pkgkey.ClusterAdminClusterRoleName, r.GSAdminSubjects))
	if customers := slices.Concat(r.CustomerAdminSubjects, r.CustomerReaderSubjects); len(customers) > 0 {
		objs = append(objs, newClusterRoleBinding(pkgkey.ReadAllCustomerGroupClusterRoleBindingName(), pkgkey.DefaultReadAllPermissionsName, customers))
	}
	if admins := r.CustomerAdminSubjects; len(admins) > 0 {
		objs = append(objs,
			newClusterRoleBinding(pkgkey.WriteOrganizationsCustomerGroupClusterRoleBindingName(), pkgkey.WriteOrganizationsPermissionsName, admins),
			newRoleBinding(pkgkey.WriteAllCustomerGroupRoleBindingName(), pkgkey.DefaultNamespaceName, pkgkey.ClusterAdminClusterRoleName, admins),
		)
		if capa {
			objs = append(objs, newClusterRoleBinding(
				pkgkey.WriteAWSClusterRoleIdentityCustomerGroupClusterRoleBindingName(), pkgkey.WriteAWSClusterRoleIdentityPermissionsName, admins,
			))
		}
	}

	// RoleBindingTemplates that give the automation and Flux ServiceAccounts
	// access in organization namespaces.
	fluxSubjects := func(serviceAccounts []string) []rbacv1.Subject {
		var subjects []rbacv1.Subject
		for _, sa := range serviceAccounts {
			subjects = append(subjects, rbacv1.Subject{Kind: rbacv1.ServiceAccountKind, Name: sa, Namespace: pkgkey.FluxNamespaceName})
		}
		return subjects
	}
	objs = append(objs,
		newFluxRoleBindingTemplate(pkgkey.WriteAllAutomationSARoleBindingName(), pkgkey.ClusterAdminClusterRoleName, []rbacv1.Subject{
			{Kind: rbacv1.ServiceAccountKind, Name: pkgkey.AutomationServiceAccountName},
			{Kind: rbacv1.ServiceAccountKind, Name: pkgkey.AutomationServiceAccountName, Namespace: pkgkey.DefaultNamespaceName},
		}),
		newFluxRoleBindingTemplate(pkgkey.FluxCRDRoleBindingName, pkgkey.UpstreamFluxCRDClusterRole, fluxSubjects(pkgkey.FluxCrdServiceAccounts)),
		newFluxRoleBindingTemplate(pkgkey.FluxReconcilerRoleBindingName, pkgkey.ClusterAdminClusterRoleName, fluxSubjects(pkgkey.FluxReconcilerServiceAccounts)),
	)

	return objs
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
