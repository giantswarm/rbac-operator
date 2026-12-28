package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"runtime"
	"slices"
	"strings"

	security "github.com/giantswarm/organization-operator/api/v1alpha1"
	rbacv1 "k8s.io/api/rbac/v1"
	k8sruntime "k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/discovery"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/healthz"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"
	"sigs.k8s.io/controller-runtime/pkg/metrics/filters"
	metricsserver "sigs.k8s.io/controller-runtime/pkg/metrics/server"

	"github.com/giantswarm/rbac-operator/api/v1alpha1"
	"github.com/giantswarm/rbac-operator/internal/controller"
	"github.com/giantswarm/rbac-operator/pkg/project"
)

// options holds the command line configuration of the operator.
type options struct {
	metricsAddr     string
	metricsSecure   bool
	metricsCertPath string
	metricsCertName string
	metricsCertKey  string
	probeAddr       string
	pprofAddr       string
	leaderElect     bool

	kubernetesAddress   string
	kubernetesInCluster bool
	kubernetesCAFile    string
	kubernetesCrtFile   string
	kubernetesKeyFile   string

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
	fs.BoolVar(&o.metricsSecure, "metrics-secure", false, "Serve the metrics endpoint over HTTPS.")
	fs.StringVar(&o.metricsCertPath, "metrics-cert-path", "",
		"The directory that contains the metrics server certificate. When empty, a self-signed certificate is generated.")
	fs.StringVar(&o.metricsCertName, "metrics-cert-name", "tls.crt", "The name of the metrics server certificate file.")
	fs.StringVar(&o.metricsCertKey, "metrics-cert-key", "tls.key", "The name of the metrics server key file.")
	fs.StringVar(&o.probeAddr, "health-probe-bind-address", ":8081", "The address the health probe endpoint binds to.")
	fs.StringVar(&o.pprofAddr, "pprof-bind-address", "", "The address the pprof debug endpoint binds to. Empty disables it.")
	fs.BoolVar(&o.leaderElect, "leader-elect", false,
		"Enable leader election for controller manager. Enabling this will ensure there is only one active controller manager.")
	fs.StringVar(&o.kubernetesAddress, "kubernetes-address", "",
		"Address of the Kubernetes API server. Used when neither --kubeconfig nor --kubernetes-in-cluster is set.")
	fs.BoolVar(&o.kubernetesInCluster, "kubernetes-in-cluster", false,
		"Use the in-cluster config to connect to Kubernetes. Ignored when --kubeconfig is set.")
	fs.StringVar(&o.kubernetesCAFile, "kubernetes-tls-ca-file", "", "CA file to verify the API server given in --kubernetes-address.")
	fs.StringVar(&o.kubernetesCrtFile, "kubernetes-tls-crt-file", "", "Client certificate file to authenticate to --kubernetes-address.")
	fs.StringVar(&o.kubernetesKeyFile, "kubernetes-tls-key-file", "", "Client key file to authenticate to --kubernetes-address.")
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

// restConfig returns the config to connect to Kubernetes. The order matches
// the old operator: kubeconfig, then in-cluster, then the address. With none
// of them set, controller-runtime looks for $KUBECONFIG, the in-cluster config
// and ~/.kube/config.
func (o options) restConfig(kubeconfig string) (*rest.Config, error) {
	switch {
	case kubeconfig != "":
		return ctrl.GetConfig()
	case o.kubernetesInCluster:
		return rest.InClusterConfig()
	case o.kubernetesAddress != "":
		return &rest.Config{
			Host: o.kubernetesAddress,
			TLSClientConfig: rest.TLSClientConfig{
				CAFile:   o.kubernetesCAFile,
				CertFile: o.kubernetesCrtFile,
				KeyFile:  o.kubernetesKeyFile,
			},
		}, nil
	default:
		return ctrl.GetConfig()
	}
}

func (o options) metricsOptions() metricsserver.Options {
	m := metricsserver.Options{
		BindAddress:   o.metricsAddr,
		SecureServing: o.metricsSecure,
		CertDir:       o.metricsCertPath,
		CertName:      o.metricsCertName,
		KeyName:       o.metricsCertKey,
	}
	if o.metricsSecure {
		// Only authenticated and authorized clients may read the metrics. The
		// RBAC for it is in config/rbac.
		m.FilterProvider = filters.WithAuthenticationAndAuthorization
	}
	return m
}

func printVersion() {
	fmt.Printf("description: %s\ngitCommit: %s\ngoVersion: %s\nname: %s\nosArch: %s/%s\nsource: %s\nversion: %s\n",
		project.Description(), project.GitSHA(), runtime.Version(), project.Name(),
		runtime.GOOS, runtime.GOARCH, project.Source(), project.Version())
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	if len(os.Args) > 1 && os.Args[1] == "version" {
		printVersion()
		return nil
	}

	// controller-runtime registers --kubeconfig on the default FlagSet.
	o, err := parseOptions(flag.CommandLine, os.Args[1:])
	if err != nil {
		return err
	}

	ctrl.SetLogger(zap.New(zap.UseFlagOptions(&o.zap)))
	log := ctrl.Log.WithName("setup")
	log.Info("starting", "name", project.Name(), "version", project.Version(), "gitCommit", project.GitSHA(), "provider", o.provider)

	scheme := k8sruntime.NewScheme()
	for _, add := range []func(*k8sruntime.Scheme) error{clientgoscheme.AddToScheme, security.AddToScheme, v1alpha1.AddToScheme} {
		if err := add(scheme); err != nil {
			return fmt.Errorf("building scheme: %w", err)
		}
	}

	var kubeconfig string
	if f := flag.CommandLine.Lookup("kubeconfig"); f != nil {
		kubeconfig = f.Value.String()
	}
	restConfig, err := o.restConfig(kubeconfig)
	if err != nil {
		return fmt.Errorf("loading kubeconfig: %w", err)
	}

	mgr, err := ctrl.NewManager(restConfig, ctrl.Options{
		Scheme:                 scheme,
		Metrics:                o.metricsOptions(),
		HealthProbeBindAddress: o.probeAddr,
		PprofBindAddress:       o.pprofAddr,
		LeaderElection:         o.leaderElect,
		LeaderElectionID:       "rbac-operator.giantswarm.io",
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
