package main

import (
	"flag"
	"io"
	"slices"
	"testing"

	rbacv1 "k8s.io/api/rbac/v1"
)

const (
	gsAdminGroup = "giantswarm:giantswarm:giantswarm-admins"
	gsAdminFlag  = "--write-all-giantswarm-group=" + gsAdminGroup
)

func TestParseOptions(t *testing.T) {
	testCases := []struct {
		name    string
		args    []string
		wantErr bool

		writeAllCustomerGroups   []string
		readAllCustomerGroups    []string
		writeAllGiantswarmGroups []string
	}{
		{
			name: "group lists",
			args: []string{
				"--write-all-customer-group=customer:acme:Employees",
				"--read-all-customer-group=customer:acme:Observers",
				gsAdminFlag,
				"--write-all-giantswarm-group=giantswarm-ad:giantswarm-admins",
			},
			writeAllCustomerGroups:   []string{"customer:acme:Employees"},
			readAllCustomerGroups:    []string{"customer:acme:Observers"},
			writeAllGiantswarmGroups: []string{gsAdminGroup, "giantswarm-ad:giantswarm-admins"},
		},
		{
			// The chart passes its legacy single-group values next to the lists,
			// and empty when unset.
			name: "empty and duplicate groups are dropped",
			args: []string{
				"--write-all-customer-group=",
				gsAdminFlag,
				gsAdminFlag,
			},
			writeAllGiantswarmGroups: []string{gsAdminGroup},
		},
		{
			name:    "no Giant Swarm admin group",
			args:    []string{"--write-all-customer-group=customer:acme:Employees"},
			wantErr: true,
		},
		{
			name:    "only an empty Giant Swarm admin group",
			args:    []string{"--write-all-giantswarm-group="},
			wantErr: true,
		},
		{
			name:    "unknown flag",
			args:    []string{"--write-all-giantswarm-group=admins", "--write-all-customer-groups=typo"},
			wantErr: true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			fs := flag.NewFlagSet("test", flag.ContinueOnError)
			fs.SetOutput(io.Discard)

			o, err := parseOptions(fs, tc.args)
			if tc.wantErr {
				if err == nil {
					t.Fatal("expected an error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}

			check := func(flagName string, got groupNames, want []string) {
				if !slices.Equal(got, want) {
					t.Errorf("--%s: got %v, want %v", flagName, got, want)
				}
			}
			check("write-all-customer-group", o.writeAllCustomerGroups, tc.writeAllCustomerGroups)
			check("read-all-customer-group", o.readAllCustomerGroups, tc.readAllCustomerGroups)
			check("write-all-giantswarm-group", o.writeAllGiantswarmGroups, tc.writeAllGiantswarmGroups)
		})
	}
}

func TestParseOptionsDefaults(t *testing.T) {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	o, err := parseOptions(fs, []string{"--write-all-giantswarm-group=admins"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if o.metricsAddr != ":8000" || o.probeAddr != ":8081" {
		t.Errorf("got metrics %q and probe %q addresses, want :8000 and :8081", o.metricsAddr, o.probeAddr)
	}
	if o.metricsSecure || o.pprofAddr != "" || o.kubernetesInCluster || o.kubernetesAddress != "" {
		t.Errorf("got secure metrics %v, pprof %q, in-cluster %v, address %q, want all off",
			o.metricsSecure, o.pprofAddr, o.kubernetesInCluster, o.kubernetesAddress)
	}
	if o.crossplaneBindTriggeringClusterRole != "crossplane-edit" {
		t.Errorf("got crossplane ClusterRole %q, want crossplane-edit", o.crossplaneBindTriggeringClusterRole)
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

func TestRestConfigFromAddress(t *testing.T) {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	o, err := parseOptions(fs, []string{
		gsAdminFlag,
		"--kubernetes-address=https://api.example:6443",
		"--kubernetes-tls-ca-file=/certs/ca.pem",
		"--kubernetes-tls-crt-file=/certs/crt.pem",
		"--kubernetes-tls-key-file=/certs/key.pem",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	c, err := o.restConfig("")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if c.Host != "https://api.example:6443" || c.CAFile != "/certs/ca.pem" || c.CertFile != "/certs/crt.pem" || c.KeyFile != "/certs/key.pem" {
		t.Errorf("got host %q, CA %q, cert %q, key %q", c.Host, c.CAFile, c.CertFile, c.KeyFile)
	}
}

func TestRestConfigInClusterBeforeAddress(t *testing.T) {
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	t.Setenv("KUBERNETES_SERVICE_PORT", "")
	o := options{kubernetesInCluster: true, kubernetesAddress: "https://api.example:6443"}

	if _, err := o.restConfig(""); err == nil {
		t.Error("expected the in-cluster config to be used and fail outside a cluster")
	}
}

func TestMetricsOptions(t *testing.T) {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	o, err := parseOptions(fs, []string{
		gsAdminFlag,
		"--metrics-bind-address=:8443",
		"--metrics-secure",
		"--metrics-cert-path=/certs",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	m := o.metricsOptions()
	if m.BindAddress != ":8443" || !m.SecureServing || m.CertDir != "/certs" || m.CertName != "tls.crt" || m.KeyName != "tls.key" {
		t.Errorf("got %+v", m)
	}
	if m.FilterProvider == nil {
		t.Error("expected secure metrics to require authentication and authorization")
	}
}
