package main

import (
	"slices"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
)

func TestGroupNamesSet(t *testing.T) {
	var g groupNames
	for _, name := range []string{"a", "", "b", "a"} {
		if err := g.Set(name); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	}
	if want := (groupNames{"a", "b"}); !slices.Equal(g, want) {
		t.Errorf("got %v, want %v", g, want)
	}
}

func TestGroupNamesSubjects(t *testing.T) {
	got := groupNames{"a", "b"}.subjects()
	want := []rbacv1.Subject{
		{APIGroup: rbacv1.GroupName, Kind: rbacv1.GroupKind, Name: "a"},
		{APIGroup: rbacv1.GroupName, Kind: rbacv1.GroupKind, Name: "b"},
	}
	if !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	if s := (groupNames{}).subjects(); s != nil {
		t.Errorf("got %v for no groups, want nil", s)
	}
}
