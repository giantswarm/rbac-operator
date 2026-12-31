package main

import (
	"slices"
	"strings"

	rbacv1 "k8s.io/api/rbac/v1"
)

// groupNames is a repeatable flag. Empty values are ignored and duplicates are
// dropped.
type groupNames []string

func (g *groupNames) String() string { return strings.Join(*g, ",") }

func (g *groupNames) Set(name string) error {
	if name != "" && !slices.Contains(*g, name) {
		*g = append(*g, name)
	}
	return nil
}

// subjects returns a Group subject for each group name.
func (g groupNames) subjects() []rbacv1.Subject {
	var subjects []rbacv1.Subject
	for _, name := range g {
		subjects = append(subjects, rbacv1.Subject{APIGroup: rbacv1.GroupName, Kind: rbacv1.GroupKind, Name: name})
	}
	return subjects
}
