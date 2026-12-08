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
	"github.com/giantswarm/rbac-operator/service/controller/crossplane"
	"github.com/giantswarm/rbac-operator/service/controller/rbac"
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
	rbacController             *rbac.RBAC
	clusterNamespaceController *clusternamespace.ClusterNamespace
	crossplaneController       *crossplane.Crossplane
	operatorCollector          *collector.Set

	kubebuilderManager     ctrl.Manager
	discoveryClient        discovery.DiscoveryInterface
	customerAdminSubjects  []rbacv1.Subject
	customerReaderSubjects []rbacv1.Subject
	gsAdminSubjects        []rbacv1.Subject
	provider               string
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
		err = config.Viper.UnmarshalKey(config.Flag.Service.AccessGroups, &accessGroups)
		if err != nil {
			// TODO: Log error
			accessGroups = accessgroup.AccessGroups{}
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

	var rbacController *rbac.RBAC
	{

		c := rbac.RBACConfig{
			K8sClient: k8sClient,
			Logger:    config.Logger,

			WriteAllCustomerGroups: accessGroups.WriteAllCustomerGroups,
			ReadAllCustomerGroups:  accessGroups.ReadAllCustomerGroups,
		}

		rbacController, err = rbac.NewRBAC(c)
		if err != nil {
			return nil, microerror.Mask(err)
		}
	}

	var crossplaneController *crossplane.Crossplane
	{
		c := crossplane.CrossplaneConfig{
			K8sClient: k8sClient,
			Logger:    config.Logger,

			CustomerAdminGroups:                 accessGroups.WriteAllCustomerGroups,
			CustomerReaderGroups:                accessGroups.ReadAllCustomerGroups,
			CrossplaneBindTriggeringClusterRole: config.Viper.GetString(config.Flag.Service.CrossplaneBindTriggeringClusterRoleName),
		}

		crossplaneController, err = crossplane.NewCrossplane(c)
		if err != nil {
			return nil, microerror.Mask(err)
		}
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
		rbacController:             rbacController,
		clusterNamespaceController: clusterNamespaceController,
		operatorCollector:          operatorCollector,
		crossplaneController:       crossplaneController,

		kubebuilderManager:     kubebuilderManager,
		discoveryClient:        discoveryClient,
		customerAdminSubjects:  accessgroup.GroupsToSubjects(accessGroups.WriteAllCustomerGroups),
		customerReaderSubjects: accessgroup.GroupsToSubjects(accessGroups.ReadAllCustomerGroups),
		gsAdminSubjects:        accessgroup.GroupsToSubjects(accessGroups.WriteAllGiantswarmGroups),
		provider:               provider,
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

		if err := (&controller.DefaultRBACReconciler{
			Client:                 s.kubebuilderManager.GetClient(),
			Scheme:                 s.kubebuilderManager.GetScheme(),
			CustomerAdminSubjects:  s.customerAdminSubjects,
			CustomerReaderSubjects: s.customerReaderSubjects,
			GSAdminSubjects:        s.gsAdminSubjects,
			Provider:               s.provider,
		}).SetupWithManager(s.kubebuilderManager); err != nil {
			panic(microerror.JSON(microerror.Mask(err)))
		}

		if err := (&controller.DefaultRBACDiscoveryReconciler{
			Client:          s.kubebuilderManager.GetClient(),
			DiscoveryClient: s.discoveryClient,
		}).SetupWithManager(s.kubebuilderManager); err != nil {
			panic(microerror.JSON(microerror.Mask(err)))
		}

		go func() {
			err := s.operatorCollector.Boot(ctx)
			if err != nil {
				panic(microerror.JSON(microerror.Mask(err)))
			}
		}()

		go s.rbacController.Boot(ctx)

		go s.clusterNamespaceController.Boot(ctx)

		go s.crossplaneController.Boot(ctx)

		go func() {
			err := s.kubebuilderManager.Start(ctx)
			if err != nil {
				panic(microerror.JSON(microerror.Mask(err)))
			}
		}()
	})
}
