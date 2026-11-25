// Package service implements business logic to create Kubernetes resources
// against the Kubernetes API.
package service

import (
	"context"
	"sync"

	"github.com/giantswarm/k8sclient/v8/pkg/k8sclient"
	"github.com/giantswarm/k8sclient/v8/pkg/k8srestconfig"
	"github.com/giantswarm/microendpoint/service/version"
	"github.com/giantswarm/microerror"
	"github.com/giantswarm/micrologger"
	security "github.com/giantswarm/organization-operator/api/v1alpha1"
	"github.com/go-viper/mapstructure/v2"
	"github.com/spf13/viper"
	rbacv1 "k8s.io/api/rbac/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/discovery"
	clientgoscheme "k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/rest"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/log/zap"

	"github.com/giantswarm/rbac-operator/api/v1alpha1"
	"github.com/giantswarm/rbac-operator/flag"
	"github.com/giantswarm/rbac-operator/internal/controller"
	"github.com/giantswarm/rbac-operator/pkg/project"
	"github.com/giantswarm/rbac-operator/service/collector"
	"github.com/giantswarm/rbac-operator/service/controller/clusternamespace"
	"github.com/giantswarm/rbac-operator/service/internal/accessgroup"
)

// Config represents the configuration used to create a new service.
type Config struct {
	Logger micrologger.Logger

	Flag  *flag.Flag
	Viper *viper.Viper
}

type Service struct {
	Version *version.Service

	bootOnce                   sync.Once
	clusterNamespaceController *clusternamespace.ClusterNamespace
	operatorCollector          *collector.Set

	writeAllCustomerSubjects []rbacv1.Subject
	readAllCustomerSubjects  []rbacv1.Subject
	gsAdminSubjects          []rbacv1.Subject
	provider                 string

	kubebuilderManager ctrl.Manager
	discoveryClient    discovery.DiscoveryInterface

	crossplaneBindTriggeringClusterRole string
	customerAdminSubjects               []rbacv1.Subject
}

// New creates a new configured service object.
func New(config Config) (*Service, error) {
	var serviceAddress string
	// Settings.
	if config.Flag == nil {
		return nil, microerror.Maskf(invalidConfigError, "config.Flag must not be empty")
	}
	if config.Viper == nil {
		return nil, microerror.Maskf(invalidConfigError, "config.Viper must not be empty")
	}

	kubeConfig := config.Viper.GetString(config.Flag.Service.Kubernetes.KubeConfig)
	if kubeConfig == "" {
		serviceAddress = config.Viper.GetString(config.Flag.Service.Kubernetes.Address)
	} else {
		serviceAddress = ""
	}

	// Dependencies.
	if config.Logger == nil {
		return nil, microerror.Maskf(invalidConfigError, "logger must not be empty")
	}

	var err error

	var restConfig *rest.Config
	{
		c := k8srestconfig.Config{
			Logger: config.Logger,

			Address:    serviceAddress,
			InCluster:  config.Viper.GetBool(config.Flag.Service.Kubernetes.InCluster),
			KubeConfig: kubeConfig,
			TLS: k8srestconfig.ConfigTLS{
				CAFile:  config.Viper.GetString(config.Flag.Service.Kubernetes.TLS.CAFile),
				CrtFile: config.Viper.GetString(config.Flag.Service.Kubernetes.TLS.CrtFile),
				KeyFile: config.Viper.GetString(config.Flag.Service.Kubernetes.TLS.KeyFile),
			},
		}

		restConfig, err = k8srestconfig.New(c)
		if err != nil {
			return nil, microerror.Mask(err)
		}
	}

	var k8sClient k8sclient.Interface
	{
		c := k8sclient.ClientsConfig{
			Logger: config.Logger,
			SchemeBuilder: k8sclient.SchemeBuilder{
				security.AddToScheme,
				v1alpha1.AddToScheme,
			},
			RestConfig: restConfig,
		}

		k8sClient, err = k8sclient.NewClients(c)
		if err != nil {
			return nil, microerror.Mask(err)
		}
	}

	var accessGroups accessgroup.AccessGroups
	{
		// The flag defaults to an empty string, which means no access groups are
		// configured and only the legacy group flags apply.
		if raw := config.Viper.Get(config.Flag.Service.AccessGroups); raw != nil && raw != "" {
			// Fail on unknown keys too. a typo must not silently drop groups,
			// since empty customer groups revoke their bindings.
			err = config.Viper.UnmarshalKey(config.Flag.Service.AccessGroups, &accessGroups, func(c *mapstructure.DecoderConfig) {
				c.ErrorUnused = true
			})
			if err != nil {
				return nil, microerror.Maskf(invalidConfigError, "parsing %s: %s", config.Flag.Service.AccessGroups, err)
			}
		}

		legacyCustomerAdminGroup := config.Viper.GetString(config.Flag.Service.WriteAllCustomerGroup)
		accessGroups.AddLegacyCustomerAdminGroup(legacyCustomerAdminGroup)

		legacyGiantswarmAdminGroup := config.Viper.GetString(config.Flag.Service.WriteAllGiantswarmGroup)
		accessGroups.AddLegacyGiantswarmAdminGroup(legacyGiantswarmAdminGroup)

		if !accessGroups.HasValidWriteAllGiantswarmAdminGroups() {
			return nil, microerror.Maskf(invalidConfigError, "Giantswarm Write All Admin groups must not be empty")
		}
	}

	provider := config.Viper.GetString(config.Flag.Service.Provider)
	config.Logger.Log("level", "info", "message", "starting with provider setting", "provider", provider)

	var discoveryClient discovery.DiscoveryInterface
	{
		discoveryClient, err = discovery.NewDiscoveryClientForConfig(restConfig)
		if err != nil {
			return nil, microerror.Mask(err)
		}
	}

	var clusterNamespaceController *clusternamespace.ClusterNamespace
	{

		c := clusternamespace.ClusterNamespaceConfig{
			K8sClient: k8sClient,
			Logger:    config.Logger,
		}

		clusterNamespaceController, err = clusternamespace.NewClusterNamespace(c)
		if err != nil {
			return nil, microerror.Mask(err)
		}
	}

	crossplaneBindTriggeringClusterRole := config.Viper.GetString(config.Flag.Service.CrossplaneBindTriggeringClusterRoleName)

	var customerAdminSubjects []rbacv1.Subject
	for _, g := range accessGroups.WriteAllCustomerGroups {
		customerAdminSubjects = append(customerAdminSubjects, rbacv1.Subject{
			APIGroup: "rbac.authorization.k8s.io",
			Kind:     "Group",
			Name:     g.Name,
		})
	}

	var operatorCollector *collector.Set
	{
		c := collector.SetConfig{
			K8sClient: k8sClient.K8sClient(),
			Logger:    config.Logger,
		}

		operatorCollector, err = collector.NewSet(c)
		if err != nil {
			return nil, microerror.Mask(err)
		}
	}

	var versionService *version.Service
	{
		c := version.Config{
			Description: project.Description(),
			GitCommit:   project.GitSHA(),
			Name:        project.Name(),
			Source:      project.Source(),
			Version:     project.Version(),
		}

		versionService, err = version.New(c)
		if err != nil {
			return nil, microerror.Mask(err)
		}
	}

	var kubebuilderManager ctrl.Manager
	{
		scheme := runtime.NewScheme()
		if err = clientgoscheme.AddToScheme(scheme); err != nil {
			return nil, microerror.Mask(err)
		}
		if err = security.AddToScheme(scheme); err != nil {
			return nil, microerror.Mask(err)
		}
		if err = v1alpha1.AddToScheme(scheme); err != nil {
			return nil, microerror.Mask(err)
		}
		kubebuilderManager, err = ctrl.NewManager(restConfig, ctrl.Options{
			Scheme: scheme,
			Logger: zap.New(),
		})
		if err != nil {
			return nil, microerror.Mask(err)
		}
	}

	s := &Service{
		Version: versionService,

		bootOnce:                   sync.Once{},
		clusterNamespaceController: clusterNamespaceController,
		operatorCollector:          operatorCollector,

		writeAllCustomerSubjects: accessgroup.GroupsToSubjects(accessGroups.WriteAllCustomerGroups),
		readAllCustomerSubjects:  accessgroup.GroupsToSubjects(accessGroups.ReadAllCustomerGroups),
		gsAdminSubjects:          accessgroup.GroupsToSubjects(accessGroups.WriteAllGiantswarmGroups),
		provider:                 provider,

		kubebuilderManager:                  kubebuilderManager,
		discoveryClient:                     discoveryClient,
		crossplaneBindTriggeringClusterRole: crossplaneBindTriggeringClusterRole,
		customerAdminSubjects:               customerAdminSubjects,
	}

	return s, nil
}

func (s *Service) Boot(ctx context.Context) {
	s.bootOnce.Do(func() {
		// kubebuilderManager is created in New but controllers are registered in Boot for
		// now to avoid duplicate-name errors when New() is called multiple times in tests.
		if err := (&controller.RoleBindingTemplateReconciler{
			Client:   s.kubebuilderManager.GetClient(),
			Scheme:   s.kubebuilderManager.GetScheme(),
			Recorder: s.kubebuilderManager.GetEventRecorder("rolebindingtemplate-controller"),
		}).SetupWithManager(s.kubebuilderManager); err != nil {
			panic(microerror.JSON(microerror.Mask(err)))
		}

		if err := (&controller.CrossplaneReconciler{
			Client:                              s.kubebuilderManager.GetClient(),
			Scheme:                              s.kubebuilderManager.GetScheme(),
			CustomerAdminGroups:                 s.customerAdminSubjects,
			CrossplaneBindTriggeringClusterRole: s.crossplaneBindTriggeringClusterRole,
		}).SetupWithManager(s.kubebuilderManager); err != nil {
			panic(microerror.JSON(microerror.Mask(err)))
		}

		if err := (&controller.OrgNamespaceReconciler{
			Client:                   s.kubebuilderManager.GetClient(),
			Scheme:                   s.kubebuilderManager.GetScheme(),
			WriteAllCustomerSubjects: s.writeAllCustomerSubjects,
			ReadAllCustomerSubjects:  s.readAllCustomerSubjects,
		}).SetupWithManager(s.kubebuilderManager); err != nil {
			panic(microerror.JSON(microerror.Mask(err)))
		}

		if err := (&controller.DefaultRBACStaticReconciler{
			Client:                 s.kubebuilderManager.GetClient(),
			CustomerAdminSubjects:  s.writeAllCustomerSubjects,
			CustomerReaderSubjects: s.readAllCustomerSubjects,
			GSAdminSubjects:        s.gsAdminSubjects,
			Provider:               s.provider,
		}).SetupWithManager(s.kubebuilderManager); err != nil {
			panic(microerror.JSON(microerror.Mask(err)))
		}

		if err := (&controller.DefaultRBACReconciler{
			Client:          s.kubebuilderManager.GetClient(),
			DiscoveryClient: s.discoveryClient,
		}).SetupWithManager(s.kubebuilderManager); err != nil {
			panic(microerror.JSON(microerror.Mask(err)))
		}

		for _, r := range controller.LegacyFinalizerReconcilers(s.kubebuilderManager.GetClient()) {
			if err := r.SetupWithManager(s.kubebuilderManager); err != nil {
				panic(microerror.JSON(microerror.Mask(err)))
			}
		}

		go func() {
			err := s.operatorCollector.Boot(ctx)
			if err != nil {
				panic(microerror.JSON(microerror.Mask(err)))
			}
		}()

		go s.clusterNamespaceController.Boot(ctx)

		go func() {
			err := s.kubebuilderManager.Start(ctx)
			if err != nil {
				panic(microerror.JSON(microerror.Mask(err)))
			}
		}()
	})
}
