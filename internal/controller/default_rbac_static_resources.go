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
)

// staticRBACSet holds the static default RBAC, one slice per type.
type staticRBACSet struct {
	clusterRoles         []*rbacv1.ClusterRole
	roles                []*rbacv1.Role
	serviceAccounts      []*corev1.ServiceAccount
	clusterRoleBindings  []*rbacv1.ClusterRoleBinding
	roleBindings         []*rbacv1.RoleBinding
	roleBindingTemplates []*v1alpha1.RoleBindingTemplate
}

// staticRBACObjects returns the static part of the default RBAC: objects that
// only depend on the operator's configuration, which comes from Helm values.
// read-all is not part of it, since it is built from API discovery.
// Reconcile adds the managed-by label to all of them.
//
// TODO: all of these can probably be templates in the Helm chart instead.
// The operator would then only keep DefaultRBACReconciler.
func (r *DefaultRBACStaticReconciler) staticRBACObjects() staticRBACSet {
	// Global ClusterRoles.
	clusterRoles := []*rbacv1.ClusterRole{
		{
			ObjectMeta: metav1.ObjectMeta{
				Name:        pkgkey.WriteOrganizationsPermissionsName,
				Labels:      map[string]string{k8smetadata.DisplayInUserInterface: "true"},
				Annotations: map[string]string{annotation.Notes: "Grants full permissions to Organization CRs."},
			},
			Rules: []rbacv1.PolicyRule{
				{APIGroups: []string{"security.giantswarm.io"}, Resources: []string{"organizations"}, Verbs: []string{"*"}},
			},
		},
		{
			ObjectMeta: metav1.ObjectMeta{
				Name:        pkgkey.WriteFluxResourcesPermissionsName,
				Labels:      map[string]string{k8smetadata.DisplayInUserInterface: "true"},
				Annotations: map[string]string{annotation.Notes: "Grants full permissions to FluxCD related resource types."},
			},
			Rules: []rbacv1.PolicyRule{
				{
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
				},
			},
		},
		{
			ObjectMeta: metav1.ObjectMeta{
				Name:        pkgkey.WriteClientCertsPermissionsName,
				Labels:      map[string]string{k8smetadata.DisplayInUserInterface: "true"},
				Annotations: map[string]string{annotation.Notes: "Grants full permissions on certconfigs.core.giantswarm.io resources."},
			},
			Rules: []rbacv1.PolicyRule{
				{APIGroups: []string{"core.giantswarm.io"}, Resources: []string{"certconfigs"}, Verbs: []string{"*"}},
			},
		},
		{
			ObjectMeta: metav1.ObjectMeta{
				Name:        pkgkey.WriteSilencesPermissionsName,
				Labels:      map[string]string{k8smetadata.DisplayInUserInterface: "true"},
				Annotations: map[string]string{annotation.Notes: "Grants full permissions for silences.monitoring.giantswarm.io resources."},
			},
			Rules: []rbacv1.PolicyRule{
				{APIGroups: []string{"monitoring.giantswarm.io"}, Resources: []string{"silences"}, Verbs: []string{"*"}},
			},
		},
		{
			ObjectMeta: metav1.ObjectMeta{
				Name:        pkgkey.WritePolicyExceptionsPermissionsName,
				Labels:      map[string]string{k8smetadata.DisplayInUserInterface: "true"},
				Annotations: map[string]string{annotation.Notes: "Grants full permissions for policyexceptions.kyverno.io resources."},
			},
			Rules: []rbacv1.PolicyRule{
				{APIGroups: []string{"kyverno.io"}, Resources: []string{"policyexceptions"}, Verbs: []string{"*"}},
			},
		},
		// Bound to Kyverno's background controller in every org namespace by
		// the rbac controller. It has no DisplayInUserInterface label: it
		// grants read access to Secrets, so it isn't offered to customers.
		{
			ObjectMeta: metav1.ObjectMeta{
				Name: pkgkey.WriteKyvernoGeneratedESOResourcesPermissionsName,
				Annotations: map[string]string{annotation.Notes: "Grants Kyverno's background controller the permissions to generate " +
					"externalsecrets.external-secrets.io and secretstores.external-secrets.io resources " +
					"from the Secrets which trigger them. It is bound to that controller in each " +
					"organization namespace."},
			},
			Rules: []rbacv1.PolicyRule{
				{APIGroups: []string{"external-secrets.io"}, Resources: []string{"externalsecrets", "secretstores"}, Verbs: []string{"get", "list", "watch", "create", "update", "patch", "delete"}},
				{APIGroups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get", "list", "watch"}},
			},
		},
		// Bound to the automation ServiceAccount of every org namespace by OrgNamespaceReconciler.
		{
			ObjectMeta: metav1.ObjectMeta{
				Name:   pkgkey.ClusterAppChartLookupsPermissionsName,
				Labels: map[string]string{k8smetadata.DisplayInUserInterface: "true"},
				Annotations: map[string]string{annotation.Notes: "Contains read-only permissions to cluster-scoped resources looked up " +
					"when rendering cluster Helm charts. It is bound to the organization automation " +
					"service account and thus cluster installing HelmReleases should use that service " +
					"account to reconcile."},
			},
			Rules: []rbacv1.PolicyRule{
				{APIGroups: []string{"release.giantswarm.io"}, Resources: []string{"releases"}, Verbs: []string{"get", "list", "watch"}},
				{APIGroups: []string{""}, Resources: []string{"nodes"}, Verbs: []string{"get", "list", "watch"}},
				{APIGroups: []string{"infrastructure.cluster.x-k8s.io"}, Resources: []string{"awsclusterroleidentities"}, Verbs: []string{"get", "list", "watch"}},
			},
		},
		{
			ObjectMeta: metav1.ObjectMeta{
				Name:        pkgkey.ReadReleasesRole,
				Labels:      map[string]string{k8smetadata.DisplayInUserInterface: "false"},
				Annotations: map[string]string{annotation.Notes: "Grants permissions needed for fetching Release CRs, which are cluster scoped. Will be granted automatically to any subject bound in an Organization namespace."},
			},
			Rules: []rbacv1.PolicyRule{
				{APIGroups: []string{"release.giantswarm.io"}, Resources: []string{"releases"}, Verbs: []string{"get", "list", "watch"}},
			},
		},
		// No rules: only used as the role reference of RoleBindings in
		// organization namespaces, which the cluster namespace controller
		// turns into access to cluster namespace apps.
		{
			ObjectMeta: metav1.ObjectMeta{
				Name:        pkgkey.ReadClusterNamespaceAppsRole,
				Labels:      map[string]string{k8smetadata.DisplayInUserInterface: "true"},
				Annotations: map[string]string{annotation.Notes: "If referenced within an organization namespace, grants read-only (get, list, watch) permissions to app resources in cluster namespaces belonging to the organization."},
			},
		},
		{
			ObjectMeta: metav1.ObjectMeta{
				Name:        pkgkey.WriteClusterNamespaceAppsRole,
				Labels:      map[string]string{k8smetadata.DisplayInUserInterface: "true"},
				Annotations: map[string]string{annotation.Notes: "If referenced within an organization namespace, grants read and write permissions to app resources in cluster namespaces belonging to the organization."},
			},
		},
	}

	// Access to the catalogs in the default namespace.
	roles := []*rbacv1.Role{
		{
			ObjectMeta: metav1.ObjectMeta{
				Name:        pkgkey.ReadDefaultCatalogsRole,
				Namespace:   pkgkey.DefaultNamespaceName,
				Labels:      map[string]string{k8smetadata.DisplayInUserInterface: "false"},
				Annotations: map[string]string{annotation.Notes: "Grants permissions needed for fetching Catalog and AppCatalogEntry CRs in the default namespace. Will be granted automatically to any subject bound to an Organization namespace."},
			},
			Rules: []rbacv1.PolicyRule{
				{APIGroups: []string{"application.giantswarm.io"}, Resources: []string{"catalogs"}, Verbs: []string{"get", "list", "watch"}},
				{APIGroups: []string{"application.giantswarm.io"}, Resources: []string{"appcatalogentries"}, Verbs: []string{"get", "list", "watch"}},
			},
		},
	}

	// The automation ServiceAccount in the default namespace, bound to the
	// global ClusterRoles and to cluster-admin in the default namespace.
	serviceAccounts := []*corev1.ServiceAccount{
		{ObjectMeta: metav1.ObjectMeta{Name: pkgkey.AutomationServiceAccountName, Namespace: pkgkey.DefaultNamespaceName}},
	}
	automationSASubject := []rbacv1.Subject{{
		Kind: rbacv1.ServiceAccountKind, Name: pkgkey.AutomationServiceAccountName, Namespace: pkgkey.DefaultNamespaceName,
	}}
	clusterRoleBindings := []*rbacv1.ClusterRoleBinding{
		{
			ObjectMeta: metav1.ObjectMeta{Name: pkgkey.ReadAllAutomationSAClusterRoleBindingName()},
			Subjects:   automationSASubject,
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: pkgkey.DefaultReadAllPermissionsName},
		},
		{
			ObjectMeta: metav1.ObjectMeta{Name: pkgkey.WriteOrganizationsAutomationSARoleBindingName()},
			Subjects:   automationSASubject,
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: pkgkey.WriteOrganizationsPermissionsName},
		},
		{
			ObjectMeta: metav1.ObjectMeta{Name: pkgkey.WriteClientCertsAutomationSARoleBindingName()},
			Subjects:   automationSASubject,
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: pkgkey.WriteClientCertsPermissionsName},
		},
		{
			ObjectMeta: metav1.ObjectMeta{Name: pkgkey.WriteSilencesAutomationSARoleBindingName()},
			Subjects:   automationSASubject,
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: pkgkey.WriteSilencesPermissionsName},
		},
		{
			ObjectMeta: metav1.ObjectMeta{Name: pkgkey.WritePolicyExceptionsAutomationSARoleBindingName()},
			Subjects:   automationSASubject,
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: pkgkey.WritePolicyExceptionsPermissionsName},
		},
		// Giant Swarm admins get cluster-admin.
		{
			ObjectMeta: metav1.ObjectMeta{Name: pkgkey.WriteAllGSGroupClusterRoleBindingName()},
			Subjects:   r.GSAdminSubjects,
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: pkgkey.ClusterAdminClusterRoleName},
		},
	}
	roleBindings := []*rbacv1.RoleBinding{
		{
			ObjectMeta: metav1.ObjectMeta{Name: pkgkey.WriteAllAutomationSARoleBindingName(), Namespace: pkgkey.DefaultNamespaceName},
			Subjects:   automationSASubject,
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: pkgkey.ClusterAdminClusterRoleName},
		},
	}

	// RoleBindingTemplates that give the automation and Flux ServiceAccounts
	// access in organization namespaces.
	var fluxCRDSubjects, fluxReconcilerSubjects []rbacv1.Subject
	for _, sa := range pkgkey.FluxCrdServiceAccounts {
		fluxCRDSubjects = append(fluxCRDSubjects, rbacv1.Subject{Kind: rbacv1.ServiceAccountKind, Name: sa, Namespace: pkgkey.FluxNamespaceName})
	}
	for _, sa := range pkgkey.FluxReconcilerServiceAccounts {
		fluxReconcilerSubjects = append(fluxReconcilerSubjects, rbacv1.Subject{Kind: rbacv1.ServiceAccountKind, Name: sa, Namespace: pkgkey.FluxNamespaceName})
	}
	roleBindingTemplates := []*v1alpha1.RoleBindingTemplate{
		{
			ObjectMeta: metav1.ObjectMeta{Name: pkgkey.WriteAllAutomationSARoleBindingName()},
			Spec: v1alpha1.RoleBindingTemplateSpec{
				Template: v1alpha1.RoleBindingTemplateResource{
					Metadata: v1alpha1.RoleBindingTemplateMetadata{Name: pkgkey.WriteAllAutomationSARoleBindingName()},
					Subjects: []rbacv1.Subject{
						{Kind: rbacv1.ServiceAccountKind, Name: pkgkey.AutomationServiceAccountName},
						{Kind: rbacv1.ServiceAccountKind, Name: pkgkey.AutomationServiceAccountName, Namespace: pkgkey.DefaultNamespaceName},
					},
					RoleRef: rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: pkgkey.ClusterAdminClusterRoleName},
				},
			},
		},
		{
			ObjectMeta: metav1.ObjectMeta{Name: pkgkey.FluxCRDRoleBindingName},
			Spec: v1alpha1.RoleBindingTemplateSpec{
				Template: v1alpha1.RoleBindingTemplateResource{
					Metadata: v1alpha1.RoleBindingTemplateMetadata{Name: pkgkey.FluxCRDRoleBindingName},
					Subjects: fluxCRDSubjects,
					RoleRef:  rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: pkgkey.UpstreamFluxCRDClusterRole},
				},
			},
		},
		{
			ObjectMeta: metav1.ObjectMeta{Name: pkgkey.FluxReconcilerRoleBindingName},
			Spec: v1alpha1.RoleBindingTemplateSpec{
				Template: v1alpha1.RoleBindingTemplateResource{
					Metadata: v1alpha1.RoleBindingTemplateMetadata{Name: pkgkey.FluxReconcilerRoleBindingName},
					Subjects: fluxReconcilerSubjects,
					RoleRef:  rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: pkgkey.ClusterAdminClusterRoleName},
				},
			},
		},
	}

	// AWS cluster role identities only exist on CAPA.
	if r.Provider == "capa" {
		clusterRoles = append(clusterRoles, &rbacv1.ClusterRole{
			ObjectMeta: metav1.ObjectMeta{
				Name:        pkgkey.WriteAWSClusterRoleIdentityPermissionsName,
				Labels:      map[string]string{k8smetadata.DisplayInUserInterface: "true"},
				Annotations: map[string]string{annotation.Notes: "Grants full permissions for awsclusterroleidentities.infrastructure.cluster.x-k8s.io resources."},
			},
			Rules: []rbacv1.PolicyRule{
				{APIGroups: []string{"infrastructure.cluster.x-k8s.io"}, Resources: []string{"awsclusterroleidentities"}, Verbs: []string{"*"}},
			},
		})
		clusterRoleBindings = append(clusterRoleBindings, &rbacv1.ClusterRoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: pkgkey.WriteAWSClusterRoleIdentityAutomationSARoleBindingName()},
			Subjects:   automationSASubject,
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: pkgkey.WriteAWSClusterRoleIdentityPermissionsName},
		})
	}

	// Customers get read-all, and customer admins can also write organizations
	// and have cluster-admin in the default namespace.
	if customers := slices.Concat(r.CustomerAdminSubjects, r.CustomerReaderSubjects); len(customers) > 0 {
		clusterRoleBindings = append(clusterRoleBindings, &rbacv1.ClusterRoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: pkgkey.ReadAllCustomerGroupClusterRoleBindingName()},
			Subjects:   customers,
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: pkgkey.DefaultReadAllPermissionsName},
		})
	}
	if admins := r.CustomerAdminSubjects; len(admins) > 0 {
		clusterRoleBindings = append(clusterRoleBindings, &rbacv1.ClusterRoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: pkgkey.WriteOrganizationsCustomerGroupClusterRoleBindingName()},
			Subjects:   admins,
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: pkgkey.WriteOrganizationsPermissionsName},
		})
		roleBindings = append(roleBindings, &rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: pkgkey.WriteAllCustomerGroupRoleBindingName(), Namespace: pkgkey.DefaultNamespaceName},
			Subjects:   admins,
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: pkgkey.ClusterAdminClusterRoleName},
		})
		if r.Provider == "capa" {
			clusterRoleBindings = append(clusterRoleBindings, &rbacv1.ClusterRoleBinding{
				ObjectMeta: metav1.ObjectMeta{Name: pkgkey.WriteAWSClusterRoleIdentityCustomerGroupClusterRoleBindingName()},
				Subjects:   admins,
				RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: pkgkey.WriteAWSClusterRoleIdentityPermissionsName},
			})
		}
	}

	return staticRBACSet{
		clusterRoles:         clusterRoles,
		roles:                roles,
		serviceAccounts:      serviceAccounts,
		clusterRoleBindings:  clusterRoleBindings,
		roleBindings:         roleBindings,
		roleBindingTemplates: roleBindingTemplates,
	}
}
