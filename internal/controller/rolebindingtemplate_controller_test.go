package controller

import (
	"context"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/giantswarm/k8sclient/v8/pkg/k8sclienttest"
	"github.com/giantswarm/k8smetadata/pkg/annotation"
	"github.com/giantswarm/k8smetadata/pkg/label"
	security "github.com/giantswarm/organization-operator/api/v1alpha1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	clientgofake "k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/events"
	"sigs.k8s.io/controller-runtime/pkg/client"
	clientfake "sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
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
							"the-label":     "the-value",
							label.ManagedBy: project.Name(),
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
							"the-label":     "the-value",
							label.ManagedBy: project.Name(),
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
							"the-label":     "the-value",
							label.ManagedBy: project.Name(),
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
							label.ManagedBy: project.Name(),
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
							label.ManagedBy: project.Name(),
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
							label.ManagedBy: project.Name(),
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
							label.ManagedBy: project.Name(),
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
							label.ManagedBy: project.Name(),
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
			r, k8sClientFake := newTestReconciler(t, tc.Template, tc.Organizations, tc.ExtraObjects, interceptor.Funcs{})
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
				if err := k8sClientFake.CtrlClient().List(ctx, roleBindingList); err != nil {
					t.Fatalf("failed to get role bindings: %s", err)
				}
				roleBindingsShouldEqual(t, tc.expectedRoleBindings, roleBindingList.Items)
			}

			if tc.expectedStatus != nil {
				result := &v1alpha1.RoleBindingTemplate{}
				if err := k8sClientFake.CtrlClient().Get(ctx, types.NamespacedName{Name: tc.Template.Name}, result); err != nil {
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

func TestReconcileLegacyFinalizer(t *testing.T) {
	template := &v1alpha1.RoleBindingTemplate{
		ObjectMeta: metav1.ObjectMeta{
			Name:       "test-template",
			Finalizers: []string{legacyFinalizer},
		},
		Spec: v1alpha1.RoleBindingTemplateSpec{
			Template: v1alpha1.RoleBindingTemplateResource{
				Metadata: v1alpha1.RoleBindingTemplateMetadata{Name: "test-rb"},
				RoleRef:  rbacv1.RoleRef{Name: "example", Kind: "ClusterRole"},
				Subjects: []rbacv1.Subject{{Kind: "Group", Name: "test-group"}},
			},
		},
	}
	ctx := context.Background()

	t.Run("finalizer is removed", func(t *testing.T) {
		r, k8sClientFake := newTestReconciler(t, template, []string{"example"}, nil, interceptor.Funcs{})
		if _, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{Name: template.Name}}); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}

		result := &v1alpha1.RoleBindingTemplate{}
		if err := k8sClientFake.CtrlClient().Get(ctx, types.NamespacedName{Name: template.Name}, result); err != nil {
			t.Fatalf("failed to get template: %v", err)
		}
		if slices.Contains(result.Finalizers, legacyFinalizer) {
			t.Fatalf("expected legacy finalizer to be removed, still present")
		}
	})

	t.Run("emits warning event when finalizer removal fails", func(t *testing.T) {
		r, _ := newTestReconciler(t, template, []string{"example"}, nil, interceptor.Funcs{
			Update: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.UpdateOption) error {
				if rbt, ok := obj.(*v1alpha1.RoleBindingTemplate); ok && !slices.Contains(rbt.Finalizers, legacyFinalizer) {
					return apierrors.NewInternalError(fmt.Errorf("injected update error"))
				}
				return c.Update(ctx, obj, opts...)
			},
		})
		if _, err := r.Reconcile(ctx, reconcile.Request{NamespacedName: types.NamespacedName{Name: template.Name}}); err == nil {
			t.Fatal("expected error, got nil")
		}

		var gotEvents []string
		for len(r.Recorder.(*events.FakeRecorder).Events) > 0 {
			gotEvents = append(gotEvents, <-r.Recorder.(*events.FakeRecorder).Events)
		}
		found := false
		for _, e := range gotEvents {
			if strings.Contains(e, "Warning LegacyFinalizerRemovalFailed") {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("expected Warning LegacyFinalizerRemovalFailed event, got: %v", gotEvents)
		}
	})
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

// newTestReconciler builds a RoleBindingTemplateReconciler backed by fake clients.
// organizations are turned into Organization objects and org-<name> namespaces.
// interceptors allow injecting errors into specific client operations.
func newTestReconciler(t *testing.T, template *v1alpha1.RoleBindingTemplate, organizations []string, extraObjects []runtime.Object, funcs interceptor.Funcs) (*RoleBindingTemplateReconciler, *k8sclienttest.Clients) {
	t.Helper()

	objects := []runtime.Object{template}
	namespaces := []runtime.Object{
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "example"}},
	}
	for _, org := range organizations {
		objects = append(objects, getTestOrganization(org))
		namespaces = append(namespaces, &corev1.Namespace{
			ObjectMeta: metav1.ObjectMeta{Name: "org-" + org},
		})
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

	k8sClientFake := k8sclienttest.NewClients(k8sclienttest.ClientsConfig{
		CtrlClient: ctrlClient,
		K8sClient:  clientgofake.NewSimpleClientset(namespaces...),
	})

	r := &RoleBindingTemplateReconciler{
		Client:   k8sClientFake.CtrlClient(),
		Scheme:   k8sClientFake.CtrlClient().Scheme(),
		Recorder: events.NewFakeRecorder(100),
	}
	return r, k8sClientFake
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

func getTestRoleBinding() *rbacv1.RoleBinding {
	return &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "something",
			Namespace: "org-example",
			Labels: map[string]string{
				label.ManagedBy: project.Name(),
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
				label.ManagedBy: project.Name(),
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
