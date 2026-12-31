package controller

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/giantswarm/k8smetadata/pkg/annotation"
	k8smetadata "github.com/giantswarm/k8smetadata/pkg/label"
	security "github.com/giantswarm/organization-operator/api/v1alpha1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	clientfake "sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"github.com/giantswarm/rbac-operator/api/v1alpha1"
	pkgkey "github.com/giantswarm/rbac-operator/pkg/key"
	"github.com/giantswarm/rbac-operator/pkg/project"
)

func TestGetRoleBindingFromTemplate(t *testing.T) {

	testCases := []struct {
		Name         string
		Template     *rbacv1.RoleBinding
		TemplateName string
		Namespaces   []string

		expectedRoleBindings []*rbacv1.RoleBinding
		expectError          bool
	}{
		{
			Name:         "case0: no changes",
			Template:     getTestRoleBinding(),
			TemplateName: "something",
			Namespaces:   []string{"org-example"},

			expectedRoleBindings: []*rbacv1.RoleBinding{getTestRoleBinding()},
		},

		{
			Name: "case1: add defaults",
			Template: &rbacv1.RoleBinding{
				RoleRef: rbacv1.RoleRef{
					Name: "example",
					Kind: "ClusterRole",
				},
				Subjects: []rbacv1.Subject{
					{Kind: "Group", Name: "test-group"},
					{Kind: "ServiceAccount", Name: "test-SA"},
				},
			},
			TemplateName: "something",
			Namespaces:   []string{"org-example"},

			expectedRoleBindings: []*rbacv1.RoleBinding{getTestRoleBinding()},
		},

		// TODO: remove cases 2 and 3 (forbidden roleRef kind, no roleRef), validated by the CRD schema
		{
			Name: "case2: forbidden roleRef kind",
			Template: &rbacv1.RoleBinding{
				RoleRef: rbacv1.RoleRef{
					Name: "example",
					Kind: "AnotherKind",
				},
				Subjects: []rbacv1.Subject{
					{Kind: "Group", Name: "test-group"},
					{Kind: "ServiceAccount", Name: "test-SA"},
				},
			},
			TemplateName: "something",
			Namespaces:   []string{"org-example"},

			expectError: true,
		},

		{
			Name: "case3: no roleRef",
			Template: &rbacv1.RoleBinding{
				Subjects: []rbacv1.Subject{
					{Kind: "Group", Name: "test-group"},
					{Kind: "ServiceAccount", Name: "test-SA"},
				},
			},
			TemplateName: "something",
			Namespaces:   []string{"org-example"},

			expectError: true,
		},

		{
			Name: "case4: retain values",
			Template: &rbacv1.RoleBinding{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "name",
					Namespace: "org-example",
					Labels: map[string]string{
						"the-label": "the-value",
					},
					Annotations: map[string]string{
						annotation.Notes: "There is already a note here",
					},
				},
				RoleRef: rbacv1.RoleRef{
					Name:     "example",
					Kind:     "ClusterRole",
					APIGroup: "rbac.authorization.k8s.io",
				},
				Subjects: []rbacv1.Subject{
					{Kind: "Group", Name: "test-group"},
					{Kind: "ServiceAccount", Name: "test-SA", Namespace: "org-example"},
					{Kind: "ServiceAccount", Name: "test-SA"},
				},
			},
			TemplateName: "another-name",
			Namespaces:   []string{"another-namespace"},

			expectedRoleBindings: []*rbacv1.RoleBinding{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "name",
						Namespace: "another-namespace",
						Labels: map[string]string{
							"the-label":           "the-value",
							k8smetadata.ManagedBy: project.Name(),
						},
						Annotations: map[string]string{
							annotation.Notes: "There is already a note here",
						},
					},
					RoleRef: rbacv1.RoleRef{
						Name:     "example",
						Kind:     "ClusterRole",
						APIGroup: "rbac.authorization.k8s.io",
					},
					Subjects: []rbacv1.Subject{
						{Kind: "Group", Name: "test-group"},
						{Kind: "ServiceAccount", Name: "test-SA", Namespace: "org-example"},
						{Kind: "ServiceAccount", Name: "test-SA", Namespace: "another-namespace"},
					},
				},
			},
		},

		{
			Name: "case5: apply template to multiple namespaces",
			Template: &rbacv1.RoleBinding{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "name",
					Namespace: "org-example",
					Labels: map[string]string{
						"the-label": "the-value",
					},
					Annotations: map[string]string{
						annotation.Notes: "There is already a note here",
					},
				},
				RoleRef: rbacv1.RoleRef{
					Name:     "example",
					Kind:     "ClusterRole",
					APIGroup: "rbac.authorization.k8s.io",
				},
				Subjects: []rbacv1.Subject{
					{Kind: "Group", Name: "test-group"},
					{Kind: "ServiceAccount", Name: "test-SA", Namespace: "org-example"},
					{Kind: "ServiceAccount", Name: "test-SA"},
				},
			},
			TemplateName: "another-name",
			Namespaces:   []string{"another-namespace-1", "another-namespace-2"},

			expectedRoleBindings: []*rbacv1.RoleBinding{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "name",
						Namespace: "another-namespace-1",
						Labels: map[string]string{
							"the-label":           "the-value",
							k8smetadata.ManagedBy: project.Name(),
						},
						Annotations: map[string]string{
							annotation.Notes: "There is already a note here",
						},
					},
					RoleRef: rbacv1.RoleRef{
						Name:     "example",
						Kind:     "ClusterRole",
						APIGroup: "rbac.authorization.k8s.io",
					},
					Subjects: []rbacv1.Subject{
						{Kind: "Group", Name: "test-group"},
						{Kind: "ServiceAccount", Name: "test-SA", Namespace: "org-example"},
						{Kind: "ServiceAccount", Name: "test-SA", Namespace: "another-namespace-1"},
					},
				},
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "name",
						Namespace: "another-namespace-2",
						Labels: map[string]string{
							"the-label":           "the-value",
							k8smetadata.ManagedBy: project.Name(),
						},
						Annotations: map[string]string{
							annotation.Notes: "There is already a note here",
						},
					},
					RoleRef: rbacv1.RoleRef{
						Name:     "example",
						Kind:     "ClusterRole",
						APIGroup: "rbac.authorization.k8s.io",
					},
					Subjects: []rbacv1.Subject{
						{Kind: "Group", Name: "test-group"},
						{Kind: "ServiceAccount", Name: "test-SA", Namespace: "org-example"},
						{Kind: "ServiceAccount", Name: "test-SA", Namespace: "another-namespace-2"},
					},
				},
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.Name, func(t *testing.T) {

			template := v1alpha1.RoleBindingTemplate{
				ObjectMeta: metav1.ObjectMeta{
					Name: tc.TemplateName,
				},
				Spec: v1alpha1.RoleBindingTemplateSpec{
					Template: v1alpha1.RoleBindingTemplateResource{
						Metadata: v1alpha1.RoleBindingTemplateMetadata{
							Name:        tc.Template.ObjectMeta.Name,
							Labels:      tc.Template.ObjectMeta.Labels,
							Annotations: tc.Template.ObjectMeta.Annotations,
						},
						RoleRef:  tc.Template.RoleRef,
						Subjects: tc.Template.Subjects,
					},
				},
			}

			var results []*rbacv1.RoleBinding

			for _, namespace := range tc.Namespaces {
				result := getRoleBindingFromTemplate(&template, namespace)

				results = append(results, result)
			}

			if !tc.expectError {
				if len(tc.expectedRoleBindings) != len(results) {
					t.Fatalf("Expected %d role bindings, got %d\n", len(tc.expectedRoleBindings), len(results))
				}

				for _, expected := range tc.expectedRoleBindings {
					hasEqualResult := false
					for _, result := range results {
						if reflect.DeepEqual(expected, result) {
							hasEqualResult = true
							break
						}
					}
					if !hasEqualResult {
						t.Fatalf("Did not find expected role binding\n%v\n\n ...in:\n%v\n", expected, results)
					}
				}
			}
		})
	}
}

func TestReconcile(t *testing.T) {
	testCases := []struct {
		Name          string
		Template      *v1alpha1.RoleBindingTemplate
		Organizations []string
		ExtraObjects  []runtime.Object

		expectedStatus       *v1alpha1.RoleBindingTemplateStatus
		expectedRoleBindings []*rbacv1.RoleBinding
		expectError          bool
	}{
		{
			Name: "case1: create role binding in all orgs",
			Template: &v1alpha1.RoleBindingTemplate{
				ObjectMeta: metav1.ObjectMeta{
					Name: "something",
				},
				Spec: v1alpha1.RoleBindingTemplateSpec{
					Template: v1alpha1.RoleBindingTemplateResource{
						Metadata: v1alpha1.RoleBindingTemplateMetadata{
							Name: "something",
						},
						RoleRef: rbacv1.RoleRef{
							Name: "example",
							Kind: "ClusterRole",
						},
						Subjects: []rbacv1.Subject{
							{Kind: "Group", Name: "test-group"},
							{Kind: "ServiceAccount", Name: "test-SA"},
						},
					},
				},
			},
			Organizations:        []string{"example", "example-2"},
			expectedRoleBindings: []*rbacv1.RoleBinding{getTestRoleBinding(), getTestRoleBindingInNS("org-example-2")},
		},
		{
			Name: "case2: create role binding in one org",
			Template: &v1alpha1.RoleBindingTemplate{
				ObjectMeta: metav1.ObjectMeta{
					Name: "something",
				},
				Spec: v1alpha1.RoleBindingTemplateSpec{
					Template: v1alpha1.RoleBindingTemplateResource{
						Metadata: v1alpha1.RoleBindingTemplateMetadata{
							Name: "something",
						},
						RoleRef: rbacv1.RoleRef{
							Name: "example",
							Kind: "ClusterRole",
						},
						Subjects: []rbacv1.Subject{
							{Kind: "Group", Name: "test-group"},
							{Kind: "ServiceAccount", Name: "test-SA"},
						},
					},
					Scopes: v1alpha1.RoleBindingTemplateScopes{
						OrganizationSelector: metav1.LabelSelector{
							MatchLabels: map[string]string{"name": "example"},
						},
					},
				},
			},
			Organizations:        []string{"example", "example-2"},
			expectedRoleBindings: []*rbacv1.RoleBinding{getTestRoleBinding()},
		},
		{
			Name: "case3: no matching orgs",
			Template: &v1alpha1.RoleBindingTemplate{
				ObjectMeta: metav1.ObjectMeta{
					Name: "something",
				},
				Spec: v1alpha1.RoleBindingTemplateSpec{
					Template: v1alpha1.RoleBindingTemplateResource{
						Metadata: v1alpha1.RoleBindingTemplateMetadata{
							Name: "something",
						},
						RoleRef: rbacv1.RoleRef{
							Name: "example",
							Kind: "ClusterRole",
						},
						Subjects: []rbacv1.Subject{
							{Kind: "Group", Name: "test-group"},
							{Kind: "ServiceAccount", Name: "test-SA"},
						},
					},
					Scopes: v1alpha1.RoleBindingTemplateScopes{
						OrganizationSelector: metav1.LabelSelector{
							MatchLabels: map[string]string{"name": "example-3"},
						},
					},
				},
			},
			Organizations:        []string{"example", "example-2"},
			expectedRoleBindings: []*rbacv1.RoleBinding{},
		},
		{
			Name: "case4: do not create rolebinding in org-giantswarm namespace",
			Template: &v1alpha1.RoleBindingTemplate{
				ObjectMeta: metav1.ObjectMeta{
					Name: "something",
				},
				Spec: v1alpha1.RoleBindingTemplateSpec{
					Template: v1alpha1.RoleBindingTemplateResource{
						Metadata: v1alpha1.RoleBindingTemplateMetadata{
							Name: "something",
						},
						RoleRef: rbacv1.RoleRef{
							Name: "example",
							Kind: "ClusterRole",
						},
						Subjects: []rbacv1.Subject{
							{Kind: "Group", Name: "test-group"},
						},
					},
				},
			},
			Organizations: []string{"example", "giantswarm"},
			expectedRoleBindings: []*rbacv1.RoleBinding{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "something",
						Namespace: "org-example",
						Labels: map[string]string{
							k8smetadata.ManagedBy: project.Name(),
						},
						Annotations: map[string]string{
							annotation.Notes: "Generated based on RoleBindingTemplate something",
						},
					},
					TypeMeta: metav1.TypeMeta{
						Kind:       "RoleBinding",
						APIVersion: "rbac.authorization.k8s.io/v1",
					},
					RoleRef: rbacv1.RoleRef{
						Name:     "example",
						Kind:     "ClusterRole",
						APIGroup: "rbac.authorization.k8s.io",
					},
					Subjects: []rbacv1.Subject{
						{Kind: "Group", Name: "test-group"},
					},
				},
			},
		},
		{
			Name: "case5: create rolebinding in org-giantswarm namespace",
			Template: &v1alpha1.RoleBindingTemplate{
				ObjectMeta: metav1.ObjectMeta{
					Name: "something",
				},
				Spec: v1alpha1.RoleBindingTemplateSpec{
					Template: v1alpha1.RoleBindingTemplateResource{
						Metadata: v1alpha1.RoleBindingTemplateMetadata{
							Name: "something",
						},
						RoleRef: rbacv1.RoleRef{
							Name: "example",
							Kind: "ClusterRole",
						},
						Subjects: []rbacv1.Subject{
							{Kind: "ServiceAccount", Name: "test-SA", Namespace: pkgkey.FluxNamespaceName},
						},
					},
				},
			},
			Organizations: []string{"example", "giantswarm"},
			expectedRoleBindings: []*rbacv1.RoleBinding{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "something",
						Namespace: "org-giantswarm",
						Labels: map[string]string{
							k8smetadata.ManagedBy: project.Name(),
						},
						Annotations: map[string]string{
							annotation.Notes: "Generated based on RoleBindingTemplate something",
						},
					},
					TypeMeta: metav1.TypeMeta{
						Kind:       "RoleBinding",
						APIVersion: "rbac.authorization.k8s.io/v1",
					},
					RoleRef: rbacv1.RoleRef{
						Name:     "example",
						Kind:     "ClusterRole",
						APIGroup: "rbac.authorization.k8s.io",
					},
					Subjects: []rbacv1.Subject{
						{Kind: "ServiceAccount", Name: "test-SA", Namespace: pkgkey.FluxNamespaceName},
					},
				},
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "something",
						Namespace: "org-example",
						Labels: map[string]string{
							k8smetadata.ManagedBy: project.Name(),
						},
						Annotations: map[string]string{
							annotation.Notes: "Generated based on RoleBindingTemplate something",
						},
					},
					TypeMeta: metav1.TypeMeta{
						Kind:       "RoleBinding",
						APIVersion: "rbac.authorization.k8s.io/v1",
					},
					RoleRef: rbacv1.RoleRef{
						Name:     "example",
						Kind:     "ClusterRole",
						APIGroup: "rbac.authorization.k8s.io",
					},
					Subjects: []rbacv1.Subject{
						{Kind: "ServiceAccount", Name: "test-SA", Namespace: pkgkey.FluxNamespaceName},
					},
				},
			},
		},
		{
			Name: "case6: create rolebinding in org-giantswarm namespace and remove invalid subjects",
			Template: &v1alpha1.RoleBindingTemplate{
				ObjectMeta: metav1.ObjectMeta{
					Name: "something",
				},
				Spec: v1alpha1.RoleBindingTemplateSpec{
					Template: v1alpha1.RoleBindingTemplateResource{
						Metadata: v1alpha1.RoleBindingTemplateMetadata{
							Name: "something",
						},
						RoleRef: rbacv1.RoleRef{
							Name: "example",
							Kind: "ClusterRole",
						},
						Subjects: []rbacv1.Subject{
							{Kind: "ServiceAccount", Name: "test-SA-1", Namespace: pkgkey.FluxNamespaceName},
							{Kind: "ServiceAccount", Name: "test-SA-2", Namespace: "org-example"},
							{Kind: "ServiceAccount", Name: "test-SA-3", Namespace: "org-giantswarm"},
							{Kind: "ServiceAccount", Name: "test-SA-4"},
							{Kind: "Group", Name: "test-group"},
						},
					},
				},
			},
			Organizations: []string{"example", "giantswarm"},
			expectedRoleBindings: []*rbacv1.RoleBinding{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "something",
						Namespace: "org-example",
						Labels: map[string]string{
							k8smetadata.ManagedBy: project.Name(),
						},
						Annotations: map[string]string{
							annotation.Notes: "Generated based on RoleBindingTemplate something",
						},
					},
					TypeMeta: metav1.TypeMeta{
						Kind:       "RoleBinding",
						APIVersion: "rbac.authorization.k8s.io/v1",
					},
					RoleRef: rbacv1.RoleRef{
						Name:     "example",
						Kind:     "ClusterRole",
						APIGroup: "rbac.authorization.k8s.io",
					},
					Subjects: []rbacv1.Subject{
						{Kind: "ServiceAccount", Name: "test-SA-1", Namespace: pkgkey.FluxNamespaceName},
						{Kind: "ServiceAccount", Name: "test-SA-2", Namespace: "org-example"},
						{Kind: "ServiceAccount", Name: "test-SA-3", Namespace: "org-giantswarm"},
						{Kind: "ServiceAccount", Name: "test-SA-4", Namespace: "org-example"},
						{Kind: "Group", Name: "test-group"},
					},
				},
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "something",
						Namespace: "org-giantswarm",
						Labels: map[string]string{
							k8smetadata.ManagedBy: project.Name(),
						},
						Annotations: map[string]string{
							annotation.Notes: "Generated based on RoleBindingTemplate something",
						},
					},
					TypeMeta: metav1.TypeMeta{
						Kind:       "RoleBinding",
						APIVersion: "rbac.authorization.k8s.io/v1",
					},
					RoleRef: rbacv1.RoleRef{
						Name:     "example",
						Kind:     "ClusterRole",
						APIGroup: "rbac.authorization.k8s.io",
					},
					Subjects: []rbacv1.Subject{
						{Kind: "ServiceAccount", Name: "test-SA-1", Namespace: pkgkey.FluxNamespaceName},
						{Kind: "ServiceAccount", Name: "test-SA-3", Namespace: "org-giantswarm"},
						{Kind: "ServiceAccount", Name: "test-SA-4", Namespace: "org-giantswarm"},
					},
				},
			},
		},
		{
			Name: "case7: sets Ready=True condition on successful reconcile",
			Template: &v1alpha1.RoleBindingTemplate{
				ObjectMeta: metav1.ObjectMeta{Name: "test-template"},
				Spec: v1alpha1.RoleBindingTemplateSpec{
					Template: v1alpha1.RoleBindingTemplateResource{
						Metadata: v1alpha1.RoleBindingTemplateMetadata{Name: "test-rb"},
						RoleRef:  rbacv1.RoleRef{Name: "example", Kind: "ClusterRole"},
						Subjects: []rbacv1.Subject{{Kind: "Group", Name: "test-group"}},
					},
				},
			},
			Organizations: []string{"example"},
			expectedStatus: &v1alpha1.RoleBindingTemplateStatus{
				Conditions: []metav1.Condition{
					{Type: v1alpha1.ReadyCondition, Status: metav1.ConditionTrue, Reason: v1alpha1.SucceededReason},
				},
			},
		},
		{
			Name: "case8: tracks provisioned namespaces in status",
			Template: &v1alpha1.RoleBindingTemplate{
				ObjectMeta: metav1.ObjectMeta{Name: "test-template"},
				Spec: v1alpha1.RoleBindingTemplateSpec{
					Template: v1alpha1.RoleBindingTemplateResource{
						Metadata: v1alpha1.RoleBindingTemplateMetadata{Name: "test-rb"},
						RoleRef:  rbacv1.RoleRef{Name: "example", Kind: "ClusterRole"},
						Subjects: []rbacv1.Subject{{Kind: "Group", Name: "test-group"}},
					},
				},
			},
			Organizations:  []string{"alpha", "beta"},
			expectedStatus: &v1alpha1.RoleBindingTemplateStatus{ProvisionedNamespaces: []string{"org-alpha", "org-beta"}},
		},
		{
			// TODO: remove when Namespaces is removed.
			Name: "case9: cleans up stale RoleBinding on first reconcile (upgrade scenario)",
			Template: &v1alpha1.RoleBindingTemplate{
				ObjectMeta: metav1.ObjectMeta{Name: "test-template"},
				Spec: v1alpha1.RoleBindingTemplateSpec{
					Template: v1alpha1.RoleBindingTemplateResource{
						Metadata: v1alpha1.RoleBindingTemplateMetadata{Name: "test-rb"},
						RoleRef:  rbacv1.RoleRef{Name: "example", Kind: "ClusterRole"},
						Subjects: []rbacv1.Subject{{Kind: "Group", Name: "test-group"}},
					},
					Scopes: v1alpha1.RoleBindingTemplateScopes{
						OrganizationSelector: metav1.LabelSelector{
							MatchLabels: map[string]string{"name": "current"},
						},
					},
				},
				Status: v1alpha1.RoleBindingTemplateStatus{
					Namespaces: []string{"org-stale"},
				},
			},
			Organizations: []string{"current"},
			ExtraObjects: []runtime.Object{
				&rbacv1.RoleBinding{
					ObjectMeta: metav1.ObjectMeta{Name: "test-rb", Namespace: "org-stale"},
					RoleRef:    rbacv1.RoleRef{Name: "example", Kind: "ClusterRole", APIGroup: "rbac.authorization.k8s.io"},
				},
			},
			expectedRoleBindings: []*rbacv1.RoleBinding{
				{
					ObjectMeta: metav1.ObjectMeta{Name: "test-rb", Namespace: "org-current"},
					Subjects:   []rbacv1.Subject{{Kind: "Group", Name: "test-group"}},
				},
			},
		},
		{
			Name: "case10: cleans up stale RoleBinding when namespace removed from scope",
			Template: &v1alpha1.RoleBindingTemplate{
				ObjectMeta: metav1.ObjectMeta{Name: "test-template"},
				Spec: v1alpha1.RoleBindingTemplateSpec{
					Template: v1alpha1.RoleBindingTemplateResource{
						Metadata: v1alpha1.RoleBindingTemplateMetadata{Name: "test-rb"},
						RoleRef:  rbacv1.RoleRef{Name: "example", Kind: "ClusterRole"},
						Subjects: []rbacv1.Subject{{Kind: "Group", Name: "test-group"}},
					},
					Scopes: v1alpha1.RoleBindingTemplateScopes{
						OrganizationSelector: metav1.LabelSelector{
							MatchLabels: map[string]string{"name": "current"},
						},
					},
				},
				Status: v1alpha1.RoleBindingTemplateStatus{
					ProvisionedNamespaces: []string{"org-stale"},
					Conditions: []metav1.Condition{
						{
							Type:               v1alpha1.ReadyCondition,
							Status:             metav1.ConditionTrue,
							Reason:             v1alpha1.SucceededReason,
							LastTransitionTime: metav1.Now(),
						},
					},
				},
			},
			Organizations: []string{"current"},
			ExtraObjects: []runtime.Object{
				&rbacv1.RoleBinding{
					ObjectMeta: metav1.ObjectMeta{Name: "test-rb", Namespace: "org-stale"},
					RoleRef:    rbacv1.RoleRef{Name: "example", Kind: "ClusterRole", APIGroup: "rbac.authorization.k8s.io"},
				},
			},
			expectedRoleBindings: []*rbacv1.RoleBinding{
				{
					ObjectMeta: metav1.ObjectMeta{Name: "test-rb", Namespace: "org-current"},
					Subjects:   []rbacv1.Subject{{Kind: "Group", Name: "test-group"}},
				},
			},
		},
		{
			Name: "case11: sets owner reference on RoleBinding (created by old controller)",
			Template: &v1alpha1.RoleBindingTemplate{
				ObjectMeta: metav1.ObjectMeta{Name: "test-template"},
				Spec: v1alpha1.RoleBindingTemplateSpec{
					Template: v1alpha1.RoleBindingTemplateResource{
						Metadata: v1alpha1.RoleBindingTemplateMetadata{Name: "test-rb"},
						RoleRef:  rbacv1.RoleRef{Name: "example", Kind: "ClusterRole"},
						Subjects: []rbacv1.Subject{{Kind: "Group", Name: "test-group"}},
					},
				},
			},
			Organizations: []string{"example"},
			ExtraObjects: []runtime.Object{
				&rbacv1.RoleBinding{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "test-rb",
						Namespace: "org-example",
					},
					RoleRef: rbacv1.RoleRef{Name: "example", Kind: "ClusterRole", APIGroup: "rbac.authorization.k8s.io"},
				},
			},
			expectedRoleBindings: []*rbacv1.RoleBinding{
				{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "test-rb",
						Namespace: "org-example",
						OwnerReferences: []metav1.OwnerReference{
							{
								APIVersion:         "auth.giantswarm.io/v1alpha1",
								Kind:               "RoleBindingTemplate",
								Name:               "test-template",
								Controller:         new(true),
								BlockOwnerDeletion: new(true),
							},
						},
					},
					Subjects: []rbacv1.Subject{{Kind: "Group", Name: "test-group"}},
				},
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.Name, func(t *testing.T) {
			r, fakeClient := newTestReconciler(t, tc.Template, tc.Organizations, tc.ExtraObjects, interceptor.Funcs{})
			ctx := context.Background()
			_, err := r.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: tc.Template.Name},
			})
			if !tc.expectError && err != nil {
				t.Fatalf("Expected success, got error %v", err)
			}
			if tc.expectError && err == nil {
				t.Fatalf("Expected error, got success")
			}

			if tc.expectedRoleBindings != nil {
				roleBindingList := &rbacv1.RoleBindingList{}
				if err := fakeClient.List(ctx, roleBindingList); err != nil {
					t.Fatalf("failed to get role bindings: %s", err)
				}
				roleBindingsShouldEqual(t, tc.expectedRoleBindings, roleBindingList.Items)
			}

			if tc.expectedStatus != nil {
				result := &v1alpha1.RoleBindingTemplate{}
				if err := fakeClient.Get(ctx, types.NamespacedName{Name: tc.Template.Name}, result); err != nil {
					t.Fatalf("failed to get template: %v", err)
				}
				if tc.expectedStatus.ProvisionedNamespaces != nil {
					if len(result.Status.ProvisionedNamespaces) != len(tc.expectedStatus.ProvisionedNamespaces) {
						t.Fatalf("expected %d provisioned namespaces, got %d: %v", len(tc.expectedStatus.ProvisionedNamespaces), len(result.Status.ProvisionedNamespaces), result.Status.ProvisionedNamespaces)
					}
					for _, expected := range tc.expectedStatus.ProvisionedNamespaces {
						if !slices.Contains(result.Status.ProvisionedNamespaces, expected) {
							t.Fatalf("expected %s in ProvisionedNamespaces, got %v", expected, result.Status.ProvisionedNamespaces)
						}
					}
				}
				for _, expectedCondition := range tc.expectedStatus.Conditions {
					var readyCondition *metav1.Condition
					for i := range result.Status.Conditions {
						if result.Status.Conditions[i].Type == expectedCondition.Type {
							readyCondition = &result.Status.Conditions[i]
							break
						}
					}
					if readyCondition == nil {
						t.Fatalf("expected condition %s to be set, got none", expectedCondition.Type)
					}
					if expectedCondition.Status != "" && readyCondition.Status != expectedCondition.Status {
						t.Fatalf("expected %s=%s, got %s=%s (reason: %s)", expectedCondition.Type, expectedCondition.Status, expectedCondition.Type, readyCondition.Status, readyCondition.Reason)
					}
					if expectedCondition.Reason != "" && readyCondition.Reason != expectedCondition.Reason {
						t.Fatalf("expected reason %s, got %s", expectedCondition.Reason, readyCondition.Reason)
					}
				}
			}
		})
	}
}

func TestReconcileEvents(t *testing.T) {
	testCases := []struct {
		Name          string
		Template      *v1alpha1.RoleBindingTemplate
		Organizations []string
		ExtraObjects  []runtime.Object
		Interceptors  interceptor.Funcs

		expectError    bool
		expectedEvents []string
	}{
		{
			Name: "NamespaceSkipped when subjects filtered to empty in protected namespace",
			Template: &v1alpha1.RoleBindingTemplate{
				ObjectMeta: metav1.ObjectMeta{Name: "test-template"},
				Spec: v1alpha1.RoleBindingTemplateSpec{
					Template: v1alpha1.RoleBindingTemplateResource{
						Metadata: v1alpha1.RoleBindingTemplateMetadata{Name: "test-rb"},
						RoleRef:  rbacv1.RoleRef{Name: "example", Kind: "ClusterRole"},
						Subjects: []rbacv1.Subject{
							{Kind: "Group", Name: "test-group"}, // Groups are filtered in protected namespaces
						},
					},
				},
			},
			Organizations:  []string{"giantswarm"}, // org-giantswarm is a protected namespace
			expectedEvents: []string{"Normal NamespaceSkipped"},
		},
		{
			Name: "RoleBindingDeleteFailed when stale RoleBinding deletion fails",
			Template: &v1alpha1.RoleBindingTemplate{
				ObjectMeta: metav1.ObjectMeta{Name: "test-template"},
				Spec: v1alpha1.RoleBindingTemplateSpec{
					Template: v1alpha1.RoleBindingTemplateResource{
						Metadata: v1alpha1.RoleBindingTemplateMetadata{Name: "test-rb"},
						RoleRef:  rbacv1.RoleRef{Name: "example", Kind: "ClusterRole"},
						Subjects: []rbacv1.Subject{{Kind: "Group", Name: "test-group"}},
					},
					Scopes: v1alpha1.RoleBindingTemplateScopes{
						OrganizationSelector: metav1.LabelSelector{
							MatchLabels: map[string]string{"name": "current"},
						},
					},
				},
				Status: v1alpha1.RoleBindingTemplateStatus{
					ProvisionedNamespaces: []string{"org-stale"},
					Conditions: []metav1.Condition{
						{Type: v1alpha1.ReadyCondition, Status: metav1.ConditionTrue, Reason: v1alpha1.SucceededReason, LastTransitionTime: metav1.Now()},
					},
				},
			},
			Organizations: []string{"current"},
			ExtraObjects: []runtime.Object{
				&rbacv1.RoleBinding{
					ObjectMeta: metav1.ObjectMeta{Name: "test-rb", Namespace: "org-stale"},
					RoleRef:    rbacv1.RoleRef{Name: "example", Kind: "ClusterRole", APIGroup: "rbac.authorization.k8s.io"},
				},
			},
			Interceptors: interceptor.Funcs{
				Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
					if _, ok := obj.(*rbacv1.RoleBinding); ok {
						return apierrors.NewInternalError(fmt.Errorf("injected delete error"))
					}
					return c.Delete(ctx, obj, opts...)
				},
			},
			expectError:    true,
			expectedEvents: []string{"Warning RoleBindingDeleteFailed"},
		},
		{
			Name: "NamespaceSkipped and RoleBindingDeleteFailed when in-scope deletion fails after subject filtering",
			Template: &v1alpha1.RoleBindingTemplate{
				ObjectMeta: metav1.ObjectMeta{Name: "test-template"},
				Spec: v1alpha1.RoleBindingTemplateSpec{
					Template: v1alpha1.RoleBindingTemplateResource{
						Metadata: v1alpha1.RoleBindingTemplateMetadata{Name: "test-rb"},
						RoleRef:  rbacv1.RoleRef{Name: "example", Kind: "ClusterRole"},
						Subjects: []rbacv1.Subject{
							{Kind: "Group", Name: "test-group"}, // filtered in protected ns
						},
					},
				},
			},
			Organizations: []string{"giantswarm"}, // org-giantswarm is protected
			ExtraObjects: []runtime.Object{
				&rbacv1.RoleBinding{
					ObjectMeta: metav1.ObjectMeta{Name: "test-rb", Namespace: "org-giantswarm"},
					RoleRef:    rbacv1.RoleRef{Name: "example", Kind: "ClusterRole", APIGroup: "rbac.authorization.k8s.io"},
				},
			},
			Interceptors: interceptor.Funcs{
				Delete: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.DeleteOption) error {
					if _, ok := obj.(*rbacv1.RoleBinding); ok {
						return apierrors.NewInternalError(fmt.Errorf("injected delete error"))
					}
					return c.Delete(ctx, obj, opts...)
				},
			},
			expectError:    true,
			expectedEvents: []string{"Normal NamespaceSkipped", "Warning RoleBindingDeleteFailed"},
		},
		{
			Name: "RoleBindingProvisionFailed when CreateOrUpdate fails",
			Template: &v1alpha1.RoleBindingTemplate{
				ObjectMeta: metav1.ObjectMeta{Name: "test-template"},
				Spec: v1alpha1.RoleBindingTemplateSpec{
					Template: v1alpha1.RoleBindingTemplateResource{
						Metadata: v1alpha1.RoleBindingTemplateMetadata{Name: "test-rb"},
						RoleRef:  rbacv1.RoleRef{Name: "example", Kind: "ClusterRole"},
						Subjects: []rbacv1.Subject{{Kind: "Group", Name: "test-group"}},
					},
				},
			},
			Organizations: []string{"example"},
			Interceptors: interceptor.Funcs{
				Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
					if _, ok := obj.(*rbacv1.RoleBinding); ok {
						return apierrors.NewInternalError(fmt.Errorf("injected create error"))
					}
					return c.Create(ctx, obj, opts...)
				},
				Patch: func(ctx context.Context, c client.WithWatch, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
					if _, ok := obj.(*rbacv1.RoleBinding); ok {
						return apierrors.NewInternalError(fmt.Errorf("injected patch error"))
					}
					return c.Patch(ctx, obj, patch, opts...)
				},
			},
			expectError:    true,
			expectedEvents: []string{"Warning RoleBindingProvisionFailed"},
		},
		{
			Name: "ScopeLookupFailed when namespace scope resolution fails",
			Template: &v1alpha1.RoleBindingTemplate{
				ObjectMeta: metav1.ObjectMeta{Name: "test-template"},
				Spec: v1alpha1.RoleBindingTemplateSpec{
					Template: v1alpha1.RoleBindingTemplateResource{
						Metadata: v1alpha1.RoleBindingTemplateMetadata{Name: "test-rb"},
						RoleRef:  rbacv1.RoleRef{Name: "example", Kind: "ClusterRole"},
						Subjects: []rbacv1.Subject{{Kind: "Group", Name: "test-group"}},
					},
					Scopes: v1alpha1.RoleBindingTemplateScopes{
						OrganizationSelector: metav1.LabelSelector{
							MatchLabels: map[string]string{"name": "any"},
						},
					},
				},
			},
			Interceptors: interceptor.Funcs{
				List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
					if _, ok := list.(*security.OrganizationList); ok {
						return apierrors.NewInternalError(fmt.Errorf("injected list error"))
					}
					return c.List(ctx, list, opts...)
				},
			},
			expectError:    true,
			expectedEvents: []string{"Warning ScopeLookupFailed"},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.Name, func(t *testing.T) {
			r, _ := newTestReconciler(t, tc.Template, tc.Organizations, tc.ExtraObjects, tc.Interceptors)
			ctx := context.Background()

			_, err := r.Reconcile(ctx, reconcile.Request{
				NamespacedName: types.NamespacedName{Name: tc.Template.Name},
			})
			if !tc.expectError && err != nil {
				t.Fatalf("expected success, got error: %v", err)
			}
			if tc.expectError && err == nil {
				t.Fatalf("expected error, got success")
			}

			var gotEvents []string
			for len(r.Recorder.(*events.FakeRecorder).Events) > 0 {
				gotEvents = append(gotEvents, <-r.Recorder.(*events.FakeRecorder).Events)
			}
			for _, expected := range tc.expectedEvents {
				found := false
				for _, got := range gotEvents {
					if strings.Contains(got, expected) {
						found = true
						break
					}
				}
				if !found {
					t.Fatalf("expected event containing %q, got: %v", expected, gotEvents)
				}
			}
		})
	}
}

// getScopeTestTemplate returns a template that binds a group in all organizations.
func getScopeTestTemplate() *v1alpha1.RoleBindingTemplate {
	return &v1alpha1.RoleBindingTemplate{
		ObjectMeta: metav1.ObjectMeta{Name: "test-template", UID: "template-uid"},
		Spec: v1alpha1.RoleBindingTemplateSpec{
			Template: v1alpha1.RoleBindingTemplateResource{
				Metadata: v1alpha1.RoleBindingTemplateMetadata{Name: "test-rb"},
				RoleRef:  rbacv1.RoleRef{Name: "example", Kind: "ClusterRole"},
				Subjects: []rbacv1.Subject{{Kind: "Group", Name: "test-group"}},
			},
		},
	}
}

func reconcileTemplate(t *testing.T, r *RoleBindingTemplateReconciler, name string) {
	t.Helper()
	if _, err := r.Reconcile(t.Context(), reconcile.Request{NamespacedName: types.NamespacedName{Name: name}}); err != nil {
		t.Fatalf("expected success, got error: %v", err)
	}
}

func getTemplate(t *testing.T, c client.Client, name string) *v1alpha1.RoleBindingTemplate {
	t.Helper()
	template := &v1alpha1.RoleBindingTemplate{}
	if err := c.Get(t.Context(), types.NamespacedName{Name: name}, template); err != nil {
		t.Fatalf("failed to get template: %v", err)
	}
	return template
}

// listRoleBindings returns the RoleBindings as namespace/name -> role name.
func listRoleBindings(t *testing.T, c client.Client) map[string]string {
	t.Helper()
	list := &rbacv1.RoleBindingList{}
	if err := c.List(t.Context(), list); err != nil {
		t.Fatalf("failed to list role bindings: %v", err)
	}
	got := map[string]string{}
	for _, rb := range list.Items {
		got[rb.Namespace+"/"+rb.Name] = rb.RoleRef.Name
	}
	return got
}

// rejectRoleRefChanges mimics the API server, which the fake client does not.
func rejectRoleRefChanges(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
	switch binding := obj.(type) {
	case *rbacv1.RoleBinding:
		current := &rbacv1.RoleBinding{}
		if err := c.Get(ctx, client.ObjectKeyFromObject(binding), current); err != nil {
			return err
		}
		if current.RoleRef != binding.RoleRef {
			return apierrors.NewInvalid(rbacv1.SchemeGroupVersion.WithKind("RoleBinding").GroupKind(), binding.Name, nil)
		}
	case *rbacv1.ClusterRoleBinding:
		current := &rbacv1.ClusterRoleBinding{}
		if err := c.Get(ctx, client.ObjectKeyFromObject(binding), current); err != nil {
			return err
		}
		if current.RoleRef != binding.RoleRef {
			return apierrors.NewInvalid(rbacv1.SchemeGroupVersion.WithKind("ClusterRoleBinding").GroupKind(), binding.Name, nil)
		}
	}
	return c.Update(ctx, obj, opts...)
}

// The status must not depend on the order in which the cache lists objects.
func TestReconcile_StableStatus(t *testing.T) {
	reversed := false
	funcs := interceptor.Funcs{
		List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			if err := c.List(ctx, list, opts...); err != nil {
				return err
			}
			if namespaces, ok := list.(*corev1.NamespaceList); ok && reversed {
				slices.Reverse(namespaces.Items)
			}
			return nil
		},
	}
	r, c := newTestReconciler(t, getScopeTestTemplate(), []string{"b", "a", "c"}, nil, funcs)

	reconcileTemplate(t, r, "test-template")
	first := getTemplate(t, c, "test-template")
	if want := []string{"org-a", "org-b", "org-c"}; !slices.Equal(first.Status.ProvisionedNamespaces, want) {
		t.Fatalf("expected provisioned namespaces %v, got %v", want, first.Status.ProvisionedNamespaces)
	}

	reversed = true
	reconcileTemplate(t, r, "test-template")
	if second := getTemplate(t, c, "test-template"); second.ResourceVersion != first.ResourceVersion {
		t.Fatalf("expected no status write without changes, resource version went from %s to %s", first.ResourceVersion, second.ResourceVersion)
	}
}

func TestReconcile_RoleRefChange(t *testing.T) {
	r, c := newTestReconciler(t, getScopeTestTemplate(), []string{"example"}, nil, interceptor.Funcs{Update: rejectRoleRefChanges})
	reconcileTemplate(t, r, "test-template")

	template := getTemplate(t, c, "test-template")
	template.Spec.Template.RoleRef.Name = "other"
	if err := c.Update(t.Context(), template); err != nil {
		t.Fatal(err)
	}
	reconcileTemplate(t, r, "test-template")

	if got, want := listRoleBindings(t, c), map[string]string{"org-example/test-rb": "other"}; !maps.Equal(got, want) {
		t.Fatalf("expected role bindings %v, got %v", want, got)
	}
	rb := &rbacv1.RoleBinding{}
	if err := c.Get(t.Context(), types.NamespacedName{Namespace: "org-example", Name: "test-rb"}, rb); err != nil {
		t.Fatal(err)
	}
	if !metav1.IsControlledBy(rb, template) {
		t.Fatalf("expected the replacement to be controlled by the template, got %v", rb.OwnerReferences)
	}
}

// A RoleBinding without an owner, created by hand or by an earlier release, is
// replaced like one of the template.
func TestReconcile_RoleRefChange_OwnerlessRoleBinding(t *testing.T) {
	template := getScopeTestTemplate()
	ownerless := &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "test-rb", Namespace: "org-example"},
		RoleRef:    rbacv1.RoleRef{Name: "previous", Kind: "ClusterRole", APIGroup: rbacv1.GroupName},
	}
	r, c := newTestReconciler(t, template, []string{"example"}, []runtime.Object{ownerless}, interceptor.Funcs{Update: rejectRoleRefChanges})

	reconcileTemplate(t, r, "test-template")

	if got, want := listRoleBindings(t, c), map[string]string{"org-example/test-rb": "example"}; !maps.Equal(got, want) {
		t.Fatalf("expected role bindings %v, got %v", want, got)
	}
	rb := &rbacv1.RoleBinding{}
	if err := c.Get(t.Context(), client.ObjectKeyFromObject(ownerless), rb); err != nil {
		t.Fatal(err)
	}
	if !metav1.IsControlledBy(rb, template) {
		t.Fatalf("expected the replacement to be controlled by the template, got %v", rb.OwnerReferences)
	}
}

// otherOwnersRoleBinding returns a RoleBinding with the name that
// getScopeTestTemplate asks for, controlled by another template.
func otherOwnersRoleBinding(namespace, role string) *rbacv1.RoleBinding {
	owner := &v1alpha1.RoleBindingTemplate{ObjectMeta: metav1.ObjectMeta{Name: "other-template", UID: "other-uid"}}
	return &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{
			Name:            "test-rb",
			Namespace:       namespace,
			OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(owner, v1alpha1.SchemeGroupVersion.WithKind("RoleBindingTemplate"))},
		},
		RoleRef: rbacv1.RoleRef{Name: role, Kind: "ClusterRole", APIGroup: rbacv1.GroupName},
	}
}

// A RoleBinding of another owner is left alone, whether or not it has the same
// roleRef, and the event and the status say so.
func TestReconcile_RoleBindingOfOtherOwner(t *testing.T) {
	for _, role := range []string{"example", "other"} {
		t.Run(role, func(t *testing.T) {
			existing := otherOwnersRoleBinding("org-a", role)
			r, c := newTestReconciler(t, getScopeTestTemplate(), []string{"a", "b"}, []runtime.Object{existing}, interceptor.Funcs{Update: rejectRoleRefChanges})
			before := &rbacv1.RoleBinding{}
			if err := c.Get(t.Context(), client.ObjectKeyFromObject(existing), before); err != nil {
				t.Fatal(err)
			}

			_, err := r.Reconcile(t.Context(), reconcile.Request{NamespacedName: types.NamespacedName{Name: "test-template"}})
			var conflict *controllerutil.AlreadyOwnedError
			if !errors.As(err, &conflict) || conflict.Owner.Name != "other-template" {
				t.Fatalf("expected the error to name the other owner, got %v", err)
			}

			after := &rbacv1.RoleBinding{}
			if err := c.Get(t.Context(), client.ObjectKeyFromObject(existing), after); err != nil {
				t.Fatal(err)
			}
			if after.UID != before.UID || after.ResourceVersion != before.ResourceVersion {
				t.Errorf("expected the RoleBinding to be left alone, got %v", after)
			}

			status := getTemplate(t, c, "test-template").Status
			if want := []string{"org-b"}; !slices.Equal(status.ProvisionedNamespaces, want) {
				t.Errorf("expected provisioned namespaces %v, got %v", want, status.ProvisionedNamespaces)
			}
			expected := []v1alpha1.RoleBindingTemplateNamespaceFailure{
				{Namespace: "org-a", Reason: "RoleBinding belongs to another owner: RoleBindingTemplate other-template"},
			}
			if !slices.Equal(status.FailedNamespaces, expected) {
				t.Errorf("expected failed namespaces %v, got %v", expected, status.FailedNamespaces)
			}
			condition := meta.FindStatusCondition(status.Conditions, v1alpha1.ReadyCondition)
			if want := "RoleBinding belongs to another owner in namespaces: [org-a]"; condition == nil || condition.Status != metav1.ConditionFalse || condition.Message != want {
				t.Errorf("expected a false Ready condition with message %q, got %v", want, condition)
			}

			select {
			case event := <-r.Recorder.(*events.FakeRecorder).Events:
				if !strings.Contains(event, reasonRoleBindingConflict) || !strings.Contains(event, "RoleBindingTemplate other-template") {
					t.Errorf("unexpected event %q", event)
				}
			default:
				t.Error("expected an event about the conflict")
			}
		})
	}
}

// Without subjects, or outside the scope, the template would delete its
// RoleBinding. One of another owner stays.
func TestReconcile_KeepsRoleBindingOfOtherOwner(t *testing.T) {
	template := getScopeTestTemplate()
	template.Spec.Template.Subjects = nil
	template.Status.ProvisionedNamespaces = []string{"org-example", "org-stale"}
	r, c := newTestReconciler(t, template, []string{"example"}, []runtime.Object{
		otherOwnersRoleBinding("org-example", "other"),
		otherOwnersRoleBinding("org-stale", "other"),
	}, interceptor.Funcs{})

	reconcileTemplate(t, r, "test-template")

	if got, want := listRoleBindings(t, c), map[string]string{"org-example/test-rb": "other", "org-stale/test-rb": "other"}; !maps.Equal(got, want) {
		t.Fatalf("expected role bindings %v, got %v", want, got)
	}
}

// RoleBindings of earlier releases have no owner, and their templates list the
// namespaces only in the deprecated field.
func TestReconcile_DeletesOwnerlessRoleBindingFromDeprecatedStatus(t *testing.T) {
	template := getScopeTestTemplate()
	template.Status.Namespaces = []string{"org-example", "org-stale"} //nolint:staticcheck
	stale := &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "test-rb", Namespace: "org-stale"},
		RoleRef:    rbacv1.RoleRef{Name: "example", Kind: "ClusterRole", APIGroup: rbacv1.GroupName},
	}
	r, c := newTestReconciler(t, template, []string{"example"}, []runtime.Object{stale}, interceptor.Funcs{})

	reconcileTemplate(t, r, "test-template")

	if got, want := listRoleBindings(t, c), map[string]string{"org-example/test-rb": "example"}; !maps.Equal(got, want) {
		t.Fatalf("expected role bindings %v, got %v", want, got)
	}
}

func TestReconcile_Rename(t *testing.T) {
	failCreate := false
	funcs := interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			if failCreate {
				return apierrors.NewInternalError(fmt.Errorf("injected create error"))
			}
			return c.Create(ctx, obj, opts...)
		},
	}
	unrelated := &rbacv1.RoleBinding{ObjectMeta: metav1.ObjectMeta{Name: "unrelated", Namespace: "org-example"}}
	r, c := newTestReconciler(t, getScopeTestTemplate(), []string{"example"}, []runtime.Object{unrelated}, funcs)
	reconcileTemplate(t, r, "test-template")

	template := getTemplate(t, c, "test-template")
	template.Spec.Template.Metadata.Name = "renamed"
	if err := c.Update(t.Context(), template); err != nil {
		t.Fatal(err)
	}

	// The old RoleBinding stays until the new one exists.
	failCreate = true
	if _, err := r.Reconcile(t.Context(), reconcile.Request{NamespacedName: types.NamespacedName{Name: "test-template"}}); err == nil {
		t.Fatal("expected error, got success")
	}
	if got, want := listRoleBindings(t, c), map[string]string{"org-example/test-rb": "example", "org-example/unrelated": ""}; !maps.Equal(got, want) {
		t.Fatalf("expected role bindings %v, got %v", want, got)
	}

	failCreate = false
	reconcileTemplate(t, r, "test-template")
	if got, want := listRoleBindings(t, c), map[string]string{"org-example/renamed": "example", "org-example/unrelated": ""}; !maps.Equal(got, want) {
		t.Fatalf("expected role bindings %v, got %v", want, got)
	}
}

// Namespaces that are being deleted keep what they have and get nothing new.
func TestReconcile_TerminatingNamespaces(t *testing.T) {
	template := getScopeTestTemplate()
	terminatingNamespace := func(name string) *corev1.Namespace {
		now := metav1.Now()
		ns := getTestNamespace(name)
		ns.DeletionTimestamp = &now
		ns.Finalizers = []string{"test/finalizer"}
		return ns
	}
	existing := &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{
			Name:            "test-rb",
			Namespace:       "org-bound",
			OwnerReferences: []metav1.OwnerReference{*metav1.NewControllerRef(template, v1alpha1.SchemeGroupVersion.WithKind("RoleBindingTemplate"))},
		},
		RoleRef: rbacv1.RoleRef{Name: "example", Kind: "ClusterRole", APIGroup: rbacv1.GroupName},
	}
	r, c := newTestReconciler(t, template, []string{"example"}, []runtime.Object{
		getTestOrganization("bound"), terminatingNamespace("org-bound"), existing,
		getTestOrganization("unbound"), terminatingNamespace("org-unbound"),
	}, interceptor.Funcs{})

	reconcileTemplate(t, r, "test-template")
	if got, want := listRoleBindings(t, c), map[string]string{"org-example/test-rb": "example", "org-bound/test-rb": "example"}; !maps.Equal(got, want) {
		t.Fatalf("expected role bindings %v, got %v", want, got)
	}
	if got, want := getTemplate(t, c, "test-template").Status.ProvisionedNamespaces, []string{"org-example"}; !slices.Equal(got, want) {
		t.Fatalf("expected provisioned namespaces %v, got %v", want, got)
	}
}

func TestEnqueueAllTemplates(t *testing.T) {
	other := getScopeTestTemplate()
	other.Name = "other-template"
	r, _ := newTestReconciler(t, getScopeTestTemplate(), nil, []runtime.Object{other}, interceptor.Funcs{})

	var got []string
	for _, request := range r.enqueueAllTemplates(t.Context(), getTestNamespace("new")) {
		got = append(got, request.Name)
	}
	slices.Sort(got)
	if want := []string{"other-template", "test-template"}; !slices.Equal(got, want) {
		t.Fatalf("expected requests for %v, got %v", want, got)
	}
}

func TestScopeChangedPredicate(t *testing.T) {
	now := metav1.Now()
	namespace := func(change func(*corev1.Namespace)) *corev1.Namespace {
		ns := getTestNamespace("example")
		ns.Labels = map[string]string{k8smetadata.Organization: "example"}
		change(ns)
		return ns
	}
	unchanged := func(*corev1.Namespace) {}
	withoutNamespace := getTestOrganization("example")
	withoutNamespace.Status.Namespace = ""

	testCases := []struct {
		name     string
		old, new client.Object
		want     bool
	}{
		{"namespace unchanged", namespace(unchanged), namespace(unchanged), false},
		{"namespace annotated", namespace(unchanged), namespace(func(ns *corev1.Namespace) { ns.Annotations = map[string]string{"a": "b"} }), false},
		{"namespace label removed", namespace(unchanged), namespace(func(ns *corev1.Namespace) { ns.Labels = nil }), true},
		{"namespace terminating", namespace(unchanged), namespace(func(ns *corev1.Namespace) { ns.DeletionTimestamp = &now }), true},
		{"organization unchanged", getTestOrganization("example"), getTestOrganization("example"), false},
		{"organization gets its namespace", withoutNamespace, getTestOrganization("example"), true},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			if got := scopeChangedPredicate().Update(event.UpdateEvent{ObjectOld: tc.old, ObjectNew: tc.new}); got != tc.want {
				t.Fatalf("expected %t, got %t", tc.want, got)
			}
		})
	}
}

// A RoleBinding that the cache does not show yet must still be deleted when its
// namespace leaves the scope, as the status no longer lists the namespace afterwards.
func TestReconcile_OutOfScopeRoleBindingMissingFromCache(t *testing.T) {
	template := &v1alpha1.RoleBindingTemplate{
		ObjectMeta: metav1.ObjectMeta{Name: "something"},
		Spec: v1alpha1.RoleBindingTemplateSpec{
			Template: v1alpha1.RoleBindingTemplateResource{
				RoleRef:  rbacv1.RoleRef{Name: "example", Kind: "ClusterRole"},
				Subjects: []rbacv1.Subject{{Kind: "Group", Name: "test-group"}},
			},
		},
		Status: v1alpha1.RoleBindingTemplateStatus{
			ProvisionedNamespaces: []string{"org-stale"},
			Conditions: []metav1.Condition{
				{Type: v1alpha1.ReadyCondition, Status: metav1.ConditionTrue, Reason: v1alpha1.SucceededReason, LastTransitionTime: metav1.Now()},
			},
		},
	}
	r, _ := newTestReconciler(t, template, nil, []runtime.Object{getTestRoleBindingInNS("org-stale")}, interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if _, ok := obj.(*rbacv1.RoleBinding); ok {
				return apierrors.NewNotFound(rbacv1.Resource("rolebindings"), key.Name)
			}
			return c.Get(ctx, key, obj, opts...)
		},
	})

	ctx := context.Background()
	if _, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{Name: template.Name}}); err != nil {
		t.Fatalf("expected success, got error: %v", err)
	}

	roleBindings := &rbacv1.RoleBindingList{}
	if err := r.List(ctx, roleBindings); err != nil {
		t.Fatalf("failed to list role bindings: %v", err)
	}
	if len(roleBindings.Items) != 0 {
		t.Fatalf("expected the out-of-scope RoleBinding to be deleted, got %v", roleBindings.Items)
	}
}

// The returned error names the cause of every failed write, and the status is
// recorded too.
func TestReconcile_ReturnsCauses(t *testing.T) {
	r, c := newTestReconciler(t, getScopeTestTemplate(), []string{"a", "b"}, nil, interceptor.Funcs{
		Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
			return fmt.Errorf("rejected in %s", obj.GetNamespace())
		},
	})

	_, err := r.Reconcile(t.Context(), reconcile.Request{NamespacedName: types.NamespacedName{Name: "test-template"}})
	if err == nil {
		t.Fatal("expected the failed writes to be reported")
	}
	for _, namespace := range []string{"org-a", "org-b"} {
		if !strings.Contains(err.Error(), "rejected in "+namespace) {
			t.Errorf("expected the cause in %s to be reported, got %v", namespace, err)
		}
	}

	status := getTemplate(t, c, "test-template").Status
	expected := []v1alpha1.RoleBindingTemplateNamespaceFailure{
		{Namespace: "org-a", Reason: errCreateOrUpdateRB},
		{Namespace: "org-b", Reason: errCreateOrUpdateRB},
	}
	if !slices.Equal(status.FailedNamespaces, expected) {
		t.Errorf("unexpected failed namespaces %v", status.FailedNamespaces)
	}
	if !meta.IsStatusConditionFalse(status.Conditions, v1alpha1.ReadyCondition) {
		t.Errorf("expected the template not to be ready, got %v", status.Conditions)
	}
}

// When the outdated RoleBindings can't be listed, the status is still written,
// and namespaces that left the scope stay in it so that they are cleaned up later.
func TestReconcile_ListRoleBindingsFails(t *testing.T) {
	template := getScopeTestTemplate()
	template.Status.ProvisionedNamespaces = []string{"org-example", "org-stale"}
	r, c := newTestReconciler(t, template, []string{"example"}, nil, interceptor.Funcs{
		List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
			if _, ok := list.(*rbacv1.RoleBindingList); ok {
				return fmt.Errorf("injected list error")
			}
			return c.List(ctx, list, opts...)
		},
	})

	_, err := r.Reconcile(t.Context(), reconcile.Request{NamespacedName: types.NamespacedName{Name: "test-template"}})
	if err == nil || !strings.Contains(err.Error(), "injected list error") {
		t.Fatalf("expected the list error to be reported, got %v", err)
	}

	status := getTemplate(t, c, "test-template").Status
	if !slices.Equal(status.ProvisionedNamespaces, []string{"org-example", "org-stale"}) {
		t.Errorf("unexpected provisioned namespaces %v", status.ProvisionedNamespaces)
	}
	condition := meta.FindStatusCondition(status.Conditions, v1alpha1.ReadyCondition)
	if condition == nil || condition.Status != metav1.ConditionFalse || condition.Message != errListRBs {
		t.Errorf("unexpected Ready condition %v", condition)
	}
}

// newTestReconciler builds a RoleBindingTemplateReconciler backed by a fake client.
// organizations are turned into Organization objects and their namespaces.
// interceptors allow injecting errors into specific client operations.
func newTestReconciler(t *testing.T, template *v1alpha1.RoleBindingTemplate, organizations []string, extraObjects []runtime.Object, funcs interceptor.Funcs) (*RoleBindingTemplateReconciler, client.Client) {
	t.Helper()

	objects := []runtime.Object{template}
	for _, org := range organizations {
		objects = append(objects, getTestOrganization(org), getTestNamespace("org-"+org))
	}
	objects = append(objects, extraObjects...)

	schemeBuilder := runtime.SchemeBuilder{
		security.AddToScheme,
		v1alpha1.AddToScheme,
	}
	if err := schemeBuilder.AddToScheme(scheme.Scheme); err != nil {
		t.Fatal(err)
	}

	ctrlClient := clientfake.NewClientBuilder().
		WithScheme(scheme.Scheme).
		WithRuntimeObjects(objects...).
		WithStatusSubresource(&v1alpha1.RoleBindingTemplate{}).
		WithInterceptorFuncs(funcs).
		Build()

	r := &RoleBindingTemplateReconciler{
		Client:   ctrlClient,
		Scheme:   ctrlClient.Scheme(),
		Recorder: events.NewFakeRecorder(100),
	}
	return r, ctrlClient
}

func getTestOrganization(name string) *security.Organization {
	return &security.Organization{
		ObjectMeta: metav1.ObjectMeta{
			Name: name,
			Labels: map[string]string{
				"name": name,
			},
		},
		Status: security.OrganizationStatus{
			Namespace: "org-" + name,
		},
	}
}

func getTestNamespace(name string) *corev1.Namespace {
	return &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name}}
}

func getTestRoleBinding() *rbacv1.RoleBinding {
	return &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "something",
			Namespace: "org-example",
			Labels: map[string]string{
				k8smetadata.ManagedBy: project.Name(),
			},
			Annotations: map[string]string{
				annotation.Notes: "Generated based on RoleBindingTemplate something",
			},
		},
		RoleRef: rbacv1.RoleRef{
			Name:     "example",
			Kind:     "ClusterRole",
			APIGroup: "rbac.authorization.k8s.io",
		},
		Subjects: []rbacv1.Subject{
			{Kind: "Group", Name: "test-group"},
			{Kind: "ServiceAccount", Name: "test-SA", Namespace: "org-example"},
		},
	}
}

func getTestRoleBindingInNS(namespace string) *rbacv1.RoleBinding {
	return &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "something",
			Namespace: namespace,
			Labels: map[string]string{
				k8smetadata.ManagedBy: project.Name(),
			},
			Annotations: map[string]string{
				annotation.Notes: "Generated based on RoleBindingTemplate something",
			},
		},
		TypeMeta: metav1.TypeMeta{
			Kind:       "RoleBinding",
			APIVersion: "rbac.authorization.k8s.io/v1",
		},
		RoleRef: rbacv1.RoleRef{
			Name:     "example",
			Kind:     "ClusterRole",
			APIGroup: "rbac.authorization.k8s.io",
		},
		Subjects: []rbacv1.Subject{
			{Kind: "Group", Name: "test-group"},
			{Kind: "ServiceAccount", Name: "test-SA", Namespace: "org-example"},
		},
	}
}

// roleBindingsShouldEqual checks that actual holds a RoleBinding for each
// expected one, with the same subjects and, if expected sets them, the same
// owner references.
func roleBindingsShouldEqual(t *testing.T, expected []*rbacv1.RoleBinding, actual []rbacv1.RoleBinding) {
	t.Helper()
	if len(expected) != len(actual) {
		t.Fatalf("role bindings do not equal: expected length %d, actual %d", len(expected), len(actual))
	}
	for _, expectedItem := range expected {
		hasItem := false
		for _, actualItem := range actual {
			if expectedItem.Name == actualItem.Name && expectedItem.Namespace == actualItem.Namespace {
				hasItem = true
				subjectsShouldEqual(t, actualItem.Kind, actualItem.Name, expectedItem.Subjects, actualItem.Subjects)
				if len(expectedItem.OwnerReferences) > 0 {
					if !reflect.DeepEqual(expectedItem.OwnerReferences, actualItem.OwnerReferences) {
						t.Fatalf("owner references mismatch on RoleBinding %s/%s: expected %v, got %v",
							expectedItem.Namespace, expectedItem.Name, expectedItem.OwnerReferences, actualItem.OwnerReferences)
					}
				}
				break
			}
		}
		if !hasItem {
			t.Fatalf("missing role binding %v", expectedItem)
		}
	}
}

// subjectsShouldEqual compares subjects by kind and name.
func subjectsShouldEqual(t *testing.T, kind string, name string, expected []rbacv1.Subject, actual []rbacv1.Subject) {
	t.Helper()
	if len(expected) != len(actual) {
		t.Fatalf("incorrect number of subjects in %s %s: expected %d, actual %d", kind, name, len(expected), len(actual))
	}
	for _, expectedSubject := range expected {
		hasSubject := false
		for _, actualSubject := range actual {
			if expectedSubject.Kind == actualSubject.Kind && expectedSubject.Name == actualSubject.Name {
				hasSubject = true
				break
			}
		}
		if !hasSubject {
			t.Fatalf("missing subject %v in %s %s", expectedSubject, kind, name)
		}
	}
}
