package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"slices"
	"strings"

	security "github.com/giantswarm/organization-operator/api/v1alpha1"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/discovery"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	"github.com/giantswarm/rbac-operator/api/v1alpha1"
	"github.com/giantswarm/rbac-operator/internal/controller"
	"github.com/giantswarm/rbac-operator/pkg/project"
)

// options holds the command line configuration of the operator.
type options struct {
	metricsAddr string
	probeAddr   string

	provider                            string
	crossplaneBindTriggeringClusterRole string

	writeAllCustomerGroups   groupNames
	readAllCustomerGroups    groupNames
	writeAllGiantswarmGroups groupNames

	zap zap.Options
}

// groupNames is a repeatable flag. Empty values are ignored and duplicates are
// dropped, so the Helm chart can pass its legacy single-group values alongside
// the group lists.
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

func parseOptions(fs *flag.FlagSet, args []string) (options, error) {
	var o options
	fs.StringVar(&o.metricsAddr, "metrics-bind-address", ":8000", "The address the metrics endpoint binds to. Use 0 to disable it.")
	fs.StringVar(&o.probeAddr, "health-probe-bind-address", ":8081", "The address the health probe endpoint binds to.")
	fs.StringVar(&o.provider, "provider", "", "Infrastructure provider (e.g. capa, capz, capv).")
	fs.StringVar(&o.crossplaneBindTriggeringClusterRole, "crossplane-bind-triggering-cluster-role", "crossplane-edit",
		"ClusterRole name created by rbac-manager from crossplane that triggers binding to customer's admin group.")
	fs.Var(&o.writeAllCustomerGroups, "write-all-customer-group", "Customer group with admin access. Repeatable.")
	fs.Var(&o.readAllCustomerGroups, "read-all-customer-group", "Customer group with read-only access. Repeatable.")
	fs.Var(&o.writeAllGiantswarmGroups, "write-all-giantswarm-group", "Giant Swarm admin group. Repeatable, at least one is required.")
	o.zap.BindFlags(fs)

	if err := fs.Parse(args); err != nil {
		return o, err
	}
	if len(o.writeAllGiantswarmGroups) == 0 {
		return o, errors.New("at least one --write-all-giantswarm-group is required")
	}
	return o, nil
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	// controller-runtime registers --kubeconfig on the default FlagSet; without
	// it, the in-cluster config is used.
	o, err := parseOptions(flag.CommandLine, os.Args[1:])
	if err != nil {
		return err
	}

	ctrl.SetLogger(zap.New(zap.UseFlagOptions(&o.zap)))
	log := ctrl.Log.WithName("setup")
	log.Info("starting", "name", project.Name(), "version", project.Version(), "gitCommit", project.GitSHA(), "provider", o.provider)

	scheme := runtime.NewScheme()
	for _, add := range []func(*runtime.Scheme) error{clientgoscheme.AddToScheme, security.AddToScheme, v1alpha1.AddToScheme} {
		if err := add(scheme); err != nil {
			return fmt.Errorf("building scheme: %w", err)
		}
	}

	restConfig, err := ctrl.GetConfig()
	if err != nil {
		return fmt.Errorf("loading kubeconfig: %w", err)
	}

	mgr, err := ctrl.NewManager(restConfig, ctrl.Options{
		Scheme:                 scheme,
		Metrics:                metricsserver.Options{BindAddress: o.metricsAddr},
		HealthProbeBindAddress: o.probeAddr,
	})
	if err != nil {
		return fmt.Errorf("creating manager: %w", err)
	}

	discoveryClient, err := discovery.NewDiscoveryClientForConfig(restConfig)
	if err != nil {
		return fmt.Errorf("creating discovery client: %w", err)
	}

	customerAdmins := o.writeAllCustomerGroups.subjects()
	customerReaders := o.readAllCustomerGroups.subjects()

	reconcilers := []interface{ SetupWithManager(ctrl.Manager) error }{
		&controller.RoleBindingTemplateReconciler{
			Client:   mgr.GetClient(),
			Scheme:   mgr.GetScheme(),
			Recorder: mgr.GetEventRecorder("rolebindingtemplate-controller"),
		},
		&controller.CrossplaneReconciler{
			Client:                              mgr.GetClient(),
			Scheme:                              mgr.GetScheme(),
			CustomerAdminGroups:                 customerAdmins,
			CrossplaneBindTriggeringClusterRole: o.crossplaneBindTriggeringClusterRole,
		},
		&controller.OrgNamespaceReconciler{
			Client:                   mgr.GetClient(),
			Scheme:                   mgr.GetScheme(),
			WriteAllCustomerSubjects: customerAdmins,
			ReadAllCustomerSubjects:  customerReaders,
		},
		&controller.DefaultRBACStaticReconciler{
			Client:                 mgr.GetClient(),
			CustomerAdminSubjects:  customerAdmins,
			CustomerReaderSubjects: customerReaders,
			GSAdminSubjects:        o.writeAllGiantswarmGroups.subjects(),
			Provider:               o.provider,
		},
		&controller.DefaultRBACReconciler{
			Client:          mgr.GetClient(),
			DiscoveryClient: discoveryClient,
		},
	}
	for _, r := range controller.LegacyFinalizerReconcilers(mgr.GetClient()) {
		reconcilers = append(reconcilers, r)
	}
	for _, r := range reconcilers {
		if err := r.SetupWithManager(mgr); err != nil {
			return fmt.Errorf("setting up %T: %w", r, err)
		}
	}

	if err := mgr.AddHealthzCheck("healthz", healthz.Ping); err != nil {
		return fmt.Errorf("adding health check: %w", err)
	}
	if err := mgr.AddReadyzCheck("readyz", healthz.Ping); err != nil {
		return fmt.Errorf("adding ready check: %w", err)
	}

	if err := mgr.Start(ctrl.SetupSignalHandler()); err != nil {
		return fmt.Errorf("running manager: %w", err)
	}
	return nil
}
