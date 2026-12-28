# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Add the `--leader-elect` flag. It is off by default.
- Add the kubebuilder kustomize manifests in `config/`, so `make build-installer` renders a working `dist/install.yaml`. The Helm chart is still what we deploy.

### Changed

- Upgrade the kubebuilder scaffold to v4.15.0. The main package moves to `cmd/main.go`, the CRD to `config/crd/bases`, and `make manifests` also writes the ClusterRole generated from the RBAC markers to `config/rbac/role.yaml`.
- Run all controllers on controller-runtime instead of operatorkit and microkit. The Helm values are unchanged.
- Pass the configuration as command line flags instead of a config file. The chart no longer creates a ConfigMap. Every setting of the config file has a flag, see `docs/configuration.md`.
- Serve the health probes on port 8081. Metrics stay on port 8000 at `/metrics`, but are controller-runtime's metrics: the `operatorkit_*` metrics are gone.
- Remove the finalizers that the operatorkit controllers added to namespaces, ClusterRoles and RoleBindingTemplates.

### Removed

- Remove the cluster namespace controller. It managed RBAC in namespaces labelled with both an organization and a cluster, which are no longer created.
- Remove the `read-in-cluster-ns` and `write-in-cluster-ns` ClusterRoles, and the `cluster-ns-organization-<organization>-read` and `cluster-ns-organization-<organization>-write` RoleBindings in organization namespaces. They only granted access through the cluster namespace controller. Existing ones are deleted.

## [1.4.0] - 2026-11-27

### Added

- Add `ocirepositories` to the `write-flux-resources` ClusterRole, as cluster HelmReleases take their chart from an `OCIRepository`.
- Add `architecture`, `nodeSelector` and `tolerations` values so rbac-operator can run on arm64 node pools.
- RBAC: Grant Kyverno's background controller (ServiceAccount `kyverno-background-controller` in namespace `kyverno`) the permissions to generate External Secrets Operator `ExternalSecrets` and `SecretStores` in all organization namespaces (`org-<organization>`), and to read the Secrets that trigger them. For this, a `write-kyverno-generated-externalsecrets` ClusterRole is created, plus a RoleBinding of the same name in each organization namespace. Without these permissions, Kyverno refuses generate policies for these kinds.

### Fixed

- Grant `kustomizations` in the `write-flux-resources` ClusterRole under the `kustomize.toolkit.fluxcd.io` API group. It named `kustomizations.kustomize.toolkit.fluxcd.io`, which is no API group, so the role granted nothing on Flux `Kustomization` resources.

## [1.3.0] - 2026-11-12

### Fixed

- Remove the cluster-wide `write-all-customer-group` ClusterRoleBinding to `cluster-admin` for customer admin groups. They keep `read-all` cluster-wide and `cluster-admin` in the `default` and organization namespaces.
- Fix ARM64 images.
- The `helm.sh/chart` label is valid for long chart versions: the 63-character cut trims the whole trailing run of `-`, `.` and `_`.

## [1.2.0] - 2026-09-15

### Added

- RBAC: Grant the `automation` ServiceAccounts of all organization namespaces (`org-<organization>`) read-only access to cluster-scoped resources looked up at Helm render time by the `cluster-*` (`release-*`) charts. For this, a `cluster-app-chart-lookups` ClusterRole is created, plus a per-organization ClusterRoleBinding of the same name suffixed with the namespace.

## [1.1.0] - 2026-07-28

### Added

- RBAC: Grant the `automation` ServiceAccounts of all organization namespaces (`org-<organization>`) full access to Kyverno PolicyExceptions in the namespaces they are managed in. For this, a `write-policy-exceptions` Role granting all verbs on `policyexceptions.kyverno.io` resources, plus a RoleBinding of the same name, are created in each of the `kube-system`, `giantswarm` and `policy-exceptions` namespaces. Every organization's `automation` ServiceAccount is aggregated into the subjects of these RoleBindings, and removed again once its organization namespace is deleted. Namespaces which do not exist on the management cluster are skipped.

### Changed

- Go: Update dependencies.

## [1.0.0] - 2026-07-21

### Added

- Create a per-organization ClusterRoleBinding granting the org's `automation` ServiceAccount the `kamaji-datastore-manager` ClusterRole, so cluster apps using Kamaji can manage their `kamaji.clastix.io/datastores` CR. The referenced ClusterRole is provisioned by the global Kamaji app.
- RBAC: Create `patch-charts` Role for automation ServiceAccounts.

### Changed

- Go: Update dependencies.

## [0.44.0] - 2026-03-25

### Added

- Add cluster-wide permissions for Kyverno PolicyExceptions (`policyexceptions.kyverno.io`) to the automation service account.

## [0.43.0] - 2026-03-02

### Added

- Create AWS cluster role identity roles and bindings when the operator runs in capa.

## [0.42.4] - 2026-02-19

### Added

- Add AWS Cluster Role Identity resource with cluster roles, automation service accounts, and user groups for default namespace management.
- Add `io.giantswarm.application.audience` and `io.giantswarm.application.managed` chart annotations for Backstage visibility.

### Changed

- Migrate chart metadata annotations to OCI-compatible format.

## [0.42.3] - 2025-09-24

### Fixed

- Fix missing cluster-wide write permissions for customer admin groups by adding the missing `write-all-customer-group` ClusterRoleBinding.

## [0.42.2] - 2025-09-17

### Added

- Extended `crossplane-edit` ClusterRoleBinding to include automation ServiceAccounts from all organization namespaces.
- Added dynamic namespace watching to automatically add/remove org automation ServiceAccounts from the `crossplane-edit` ClusterRoleBinding when org namespaces are created or deleted.

## [0.42.1] - 2025-08-21

### Added

- Add empty values placeholder for customer `read-all` groups.

### Changed

- Resolve updated code linter findings.
- Update dependencies and clean up go.mod.
- Update to go 1.24.

## [0.42.0] - 2025-03-17

### Added

- Added support for `read-all-customer-groups` bindings.

### Changed

- Change ownership to Team Shield

## [0.41.1] - 2024-08-07

### Changed

- Bump architect-orb@5.3.1 to fix CVE-2024-24790.

## [0.41.0] - 2024-01-25

### Added

- Update CiliumNetworkPolicy and enable by default.

### Changed

- github.com/emicklei/go-restful updated to v3.11.0
- gomodules.xyz/jsonpatch/v2 updated to v2.4.0
- go.opentelemetry.io/contrib/instrumentation/google.golang.org/grpc/otelgrpc updated to v0.46.1
- Solve vulnerability error.

### Changed

- Configure `gsoci.azurecr.io` as the default container image registry.

## [0.40.0] - 2023-10-31

### Changed

- Restrict access to `org-giantswarm` namespace

## [0.39.0] - 2023-10-26

### Added

- Add `MatchExpressions` selector to organization scope for `RoleBindingTemplate`

## [0.38.0] - 2023-10-02

### Fixed

- Try to fix flaky tests by increasing retries.

### Changed

- Propagate `global.podSecurityStandards.enforced` value set to `false` for PSS migration

## [0.37.2] - 2023-09-01

### Fixed

- Fix applying RoleBindingTemplate to multiple namespaces

## [0.37.1] - 2023-08-30

### Added

- Add cr example
- Add namespace check to rolebindingtemplate controller

## [0.37.0] - 2023-08-30

### Changed

- Move flux auth out of org/cluster namespace controllers and reconcile it via RoleBindingTemplates instead.

## [0.36.0] - 2023-08-23

### Removed

- Remove `write-clusters` and `write-nodepools` cluster roles as it is unused.

## [0.35.0] - 2023-08-22

### Added

- Add RoleBindingTemplate controller and api

## [0.34.3] - 2023-07-04

### Added

- Add Service Monitor.

## [0.34.2] - 2023-07-04

- Update deployment to be PSS compliant.

## [0.34.1] - 2023-06-23

### Added

- Add cilium network policies (#429).

## [0.34.0] - 2023-06-15

### Removed

- Remove pull secret.

## [0.33.5] - 2023-06-07

### Fixed

- Ensured that Automation SA in the default namespace is only updated in case there are actual changes

## [0.33.4] - 2023-05-09

### Removed

- Stop pushing to `openstack-app-collection`.

## [0.33.3] - 2023-05-05

### Changed

- Update dependency `gin` to `v1.9.0`

### Fixed

- Fixed `read-all` clusterRole to append `pods/log` policy rule once
- Fixed reconciling subjects in existing organization namespace role bindings

## [0.33.2] - 2023-05-04

### Changed

- Remove shared app collection from circle CI
- Updated dependencies to the latest versions

## [0.33.1] - 2023-03-29

## [0.33.0] - 2023-03-17

### Added

- Added the use of the runtime/default seccomp profile.
- Added reconciliation of static resources like e.g. ClusterRoles, ClusterRoleBindings, ServiceAccounts in the default namespace, etc.

## [0.32.0] - 2023-01-17

### Added

- Added a new crossplane specific controller, `crossplaneauth`. It detects when a ClusterRole `crossplane-edit` is created
  (which means crossplane is installed with its `rbac-manager` and binds `default:automation` SA and customer's admin
  user group to this ClusterRole.

## [0.31.2] - 2023-01-16

### Changed

- Fix `pods/log` policy rule.

## [0.31.1] - 2022-12-12

### Changed

- Migrate build step to app-build-suite
- Add basic chart tests

## [0.31.0] - 2022-12-01

- Allow an array of write-all-groups.

## [0.30.3] - 2022-10-26

- Extend readonly ClusterRole to include pods/log so customers can debug failures on the management clusters.

## [0.30.2] - 2022-08-11

### Changed

- Adjusted detection of changes in roles and role bindings to prevent unnecessary updates during reconciliation

## [0.30.1] - 2022-08-03

### Changed

- In case an organization can not be fetched, try fetching it via the annotation `ui.giantswarm.io/original-organization-name`.

## [0.30.0] - 2022-08-02

### Added

- Reconcile individual clusterRoleBinding for each org namespace to grant and revoke automation access to silences.

## [0.29.0] - 2022-05-30

### Added

- Add write-silences for flux automation account in every org-namespace

## [0.28.1] - 2022-05-18

### Fixed

- Remove `app-operator-*-chart` ClusterRole and ClusterRoleBinding for old app-operator versions.

## [0.28.0] - 2022-05-16

### Added

- Add new roles and cluster roles to app-operators when a cluster namespace is created and clean them up when the cluster namespace is destroyed

### Removed

- Remove `app-operator-*` ClusterRole and ClusterRoleBinding for old app-operator versions.
- Remove `write-flux-resources-customer-sa` ClusterRoleBinding.

## [0.27.0] - 2022-04-28

### Added

- Create `flux-crd-controller` and `flux-namespace-reconciler` RoleBindings in cluster namespace.

### Changed

- Update CI (architext-orb)

## [0.26.0] - 2022-04-01

### Removed

- Remove `orgpermissions` controller as it is deprecated and all its resources have been cleaned up.

## [0.25.0] - 2022-03-31

### Changed

- Use `k8smetadata` for labels and annotations instead of `apiextensions`.
- Use `organization-operator` to import `Organization` CRD.
- Bump `giantswarm/k8sclient` to `v7.0.1`.
- Bump `giantswarm/operatorkit` to `v7.0.1`.
- Bump k8s dependencies to `v0.20.15`.
- Bump `controller-runtime` to `v0.8.3`.
- Selector moved from watcher to individual handlers for rbac controller.

## [0.24.0] - 2022-03-30

### Added

- Add `externalresources` resource that binds `organization-$org-read` role for any subject with org-namespace access.
- Deprecate `orgpermissions` controller as it is replaced by the above.

## [0.23.0] - 2022-03-02

### Added

- Prevent rbac-controller `fluxauth` and `externalresources` resources from reconciling cluster namespaces
- Dynamically bind `read-in-cluster-ns` clusterRole if `read-all` clusterRole is bound in an org-namespace
- Dynamically bind `write-in-cluster-ns` clusterRole if `cluster-admin` clusterRole is bound in an org-namespace


### Changed

- Renamed role `read-cluster-apps-in-cluster-ns` to `read-in-cluster-ns`
- Renamed role `write-cluster-apps-in-cluster-ns` to `write-in-cluster-ns`
- Renamed role binding `read-cluster-app` to `read-in-cluster-ns`
- Renamed role binding `write-cluster-apps` to `write-in-cluster-ns`

## [0.22.1] - 2022-02-21

- Update some role descriptions.
- Enhance log messages in the bootstrapping part, remove unneeded messages.

## [0.22.0] - 2022-02-18

### Added

- Add `externalresources` resource that binds `read-default-catalogs` and `read-releases` roles for any subject with org-namespace access.
- Add creation of `read-default-catalogs` Role.
- Add creation of `read-releases` ClusterRole.
- Improve logging for the `orgpermissions`, `clusternamespace`, and `rbac` controllers.

## [0.21.0] - 2022-02-16

### Added

- Add cluster-namespace controller which ensures that RBAC resources to access resources in cluster namespaces can be granted to those with access to the clusters organization
- Add bootstrapping for the `read-cluster-apps` and `write-cluster-apps` clusterRoles.
- Add update option for `orgReadClusterRoleBinding` resource.

### Changed

- The `write_all_group` configuration key is now optional.

## [0.20.0] - 2022-02-07

### Added

- Create RBAC for customer-facing Flux to access organization namespaces.
- Add `automation` ServiceAccount to organization namespaces with permissions to handle Flux resources in that namespace by default.

## [0.19.1] - 2022-02-02

### Fixed

- Add missing `imagePullSecret`.

## [0.19.0] - 2021-12-17

### Added

- Add user-friendly descriptions to created `ClusterRole` resources, via annotations using the `giantswarm.io/notes` key.

### Changed

- Change the CI build process to use architect-orb.
- Adapt code to mitigate warnings occurring for common code checks.
- Modify log messages for updating ClusterRoles.
- Require Go v1.16.

## [0.18.4] - 2021-12-10

### Fixed

- Fix missing selfLink issue by updating to operatorkit@v4.3.1.

## [0.18.3] - 2021-11-22

### Added

- Added missing bootstrap for Silence and ClientCert roles for automation SA

## [0.18.2] - 2021-11-22

### Added

- Provide access to the customer automation SA for managing workload cluster silences.

## [0.18.1] - 2021-11-17

## Added

- Set the `giantswarm.io/managed-by` label on the `cluster-admin` RBAC ClusterRole.

## [0.18.0] - 2021-11-11

### Added

- Provide access to the customer automation SA for managing workload cluster client certificates.

## [0.17.0] - 2021-11-04

### Added

- Provide access to the customer automation SA for managing flux resources.
- Provide access to the customer automation SA for managing cluster-specific resources.
- Provide access to the customer automation SA for managing node pool-specific resources.

## [0.16.0] - 2021-10-07

### Added

- Provide access for customer automation SA `Organization` CR management.

## [0.15.0] - 2021-05-25

### Changed

- Prepare Helm values to use config CR.
- Update architect-orb to v3.0.0.

## [0.14.0] - 2021-04-26

### Added

- Provide customer admin group access to manage `Organization` CRs.

## [0.13.0] - 2021-04-26

### Changed

- Update bootstrap resources on restart.

## [0.12.0] - 2021-03-30

### Changed

- Install all the `rbac-operator` resources by default.

## [0.11.0] - 2021-03-25

### Changed

- Label default ClusterRoles, which needs to be displayed in Happa.

### Deleted

- Remove selector in `orgpermissions` controller.

## [0.10.0] - 2021-03-23

### Changed

- Update `read-all` ClusterRole on every bootstrap.
- Extend `rbac-operator` service account ClusterRole permissions to namespaces.

## [0.9.0] - 2021-03-22

### Changed

- Move management of static resources from Helm into code.
- Remove `view-all` related roles/bindings.
- Bind customer admin group to `cluster-admin` cluster role in target organization namespace.

## [0.8.0] - 2020-11-19

### Added

- `clusterrolebinding` for GiantSwarm staff cluster-admin access.

## [0.7.0] - 2020-10-21

### Added

- Update Roles when their Rules are not up to date.

### Fixed

- Update `RoleBindings` only when necessary.

## [0.6.0] - 2020-09-24

### Changed

- Updated Kubernetes dependencies to v1.18.9 and operatorkit to v2.0.1.

### Added

- Add monitoring labels.

## [0.5.0] - 2020-08-14

### Changed

- Updated backward incompatible Kubernetes dependencies to v1.18.5.

## [0.4.6] - 2020-08-13

### Changed

- Update operatorkit to v1.2.0 and k8sclient to v3.1.2.

## [0.4.5] - 2020-07-30

### Fixed

- Fix `roleRef` in `RoleBinding`/`tenant-admin`.

## [0.4.4] - 2020-07-30

### Fixed

- Fix `roleRef` in `ClusterRoleBinding`/`tenant-admin-view-all`.

## [0.4.3] - 2020-07-29

### Added

- Add github actions for release automation.

### Changed

- Update helm chart to current standard
- Install `serviceaccount` in all installations.

## [0.4.2] - 2020-05-03

### Changed

- Change `rbac` controller label selector to match organization namespaces as well.

## [0.4.1]

- Fix `namespacelabeler` controller label selector.
- Fix `role` name reference in OIDC group and service accounts `rolebinding`.

## [0.4.0]

### Changed

- Push tags to *aliyun* repository.
- Move `rbac` controller code into `rbac` package.
- Add `namespacelabeler` controller, which labels legacy namespaces.
- Add `automation` service account in `global` namespace, which has admin access to all the tenant namespaces.

## [0.3.3] - 2020-05-13

### Changed

- Reconcile `rolebinding` subject group changes properly.
- Fix bug with binding role to the `view-all` read role instead of `tenant-admin` write role.

## [0.3.2]- 2020-04-23

### Changed

- Use Release.Revision in annotation for Helm 3 compatibility.

## [0.3.0]- 2020-04-06

### Added

- Tenant admin role *tenant-admin-manage-rbac* to manage `serviceaccounts`, `roles`, `clusterroles`, `rolebindings` and `clusterrolebindings`.
- Add tenant admin full access to `global` and `default` namespaces.

## [0.2.0]- 2020-03-13

### Changed

- Make rbac-operator optional for installation without OIDC.

## [0.1.0]- 2020-03-13

### Added

- Read-only role for customer access into Control Plane.

[Unreleased]: https://github.com/giantswarm/rbac-operator/compare/v1.4.0...HEAD
[1.4.0]: https://github.com/giantswarm/rbac-operator/compare/v1.3.0...v1.4.0
[1.3.0]: https://github.com/giantswarm/rbac-operator/compare/v1.2.0...v1.3.0
[1.2.0]: https://github.com/giantswarm/rbac-operator/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/giantswarm/rbac-operator/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/giantswarm/rbac-operator/compare/v0.44.0...v1.0.0
[0.44.0]: https://github.com/giantswarm/rbac-operator/compare/v0.43.0...v0.44.0
[0.43.0]: https://github.com/giantswarm/rbac-operator/compare/v0.42.4...v0.43.0
[0.42.4]: https://github.com/giantswarm/rbac-operator/compare/v0.42.3...v0.42.4
[0.42.3]: https://github.com/giantswarm/rbac-operator/compare/v0.42.2...v0.42.3
[0.42.2]: https://github.com/giantswarm/rbac-operator/compare/v0.42.1...v0.42.2
[0.42.1]: https://github.com/giantswarm/rbac-operator/compare/v0.42.0...v0.42.1
[0.42.0]: https://github.com/giantswarm/rbac-operator/compare/v0.41.1...v0.42.0
[0.41.1]: https://github.com/giantswarm/rbac-operator/compare/v0.41.0...v0.41.1
[0.41.0]: https://github.com/giantswarm/rbac-operator/compare/v0.40.0...v0.41.0
[0.40.0]: https://github.com/giantswarm/rbac-operator/compare/v0.39.0...v0.40.0
[0.39.0]: https://github.com/giantswarm/rbac-operator/compare/v0.38.0...v0.39.0
[0.38.0]: https://github.com/giantswarm/rbac-operator/compare/v0.37.2...v0.38.0
[0.37.2]: https://github.com/giantswarm/rbac-operator/compare/v0.37.1...v0.37.2
[0.37.1]: https://github.com/giantswarm/rbac-operator/compare/v0.37.0...v0.37.1
[0.37.0]: https://github.com/giantswarm/rbac-operator/compare/v0.36.0...v0.37.0
[0.36.0]: https://github.com/giantswarm/rbac-operator/compare/v0.35.0...v0.36.0
[0.35.0]: https://github.com/giantswarm/rbac-operator/compare/v0.34.3...v0.35.0
[0.34.3]: https://github.com/giantswarm/rbac-operator/compare/v0.34.2...v0.34.3
[0.34.2]: https://github.com/giantswarm/rbac-operator/compare/v0.34.1...v0.34.2
[0.34.1]: https://github.com/giantswarm/rbac-operator/compare/v0.34.0...v0.34.1
[0.34.0]: https://github.com/giantswarm/rbac-operator/compare/v0.33.5...v0.34.0
[0.33.5]: https://github.com/giantswarm/rbac-operator/compare/v0.33.4...v0.33.5
[0.33.4]: https://github.com/giantswarm/rbac-operator/compare/v0.33.3...v0.33.4
[0.33.3]: https://github.com/giantswarm/rbac-operator/compare/v0.33.2...v0.33.3
[0.33.2]: https://github.com/giantswarm/rbac-operator/compare/v0.33.1...v0.33.2
[0.33.1]: https://github.com/giantswarm/rbac-operator/compare/v0.33.0...v0.33.1
[0.33.0]: https://github.com/giantswarm/rbac-operator/compare/v0.32.0...v0.33.0
[0.32.0]: https://github.com/giantswarm/rbac-operator/compare/v0.31.2...v0.32.0
[0.31.2]: https://github.com/giantswarm/rbac-operator/compare/v0.31.1...v0.31.2
[0.31.1]: https://github.com/giantswarm/rbac-operator/compare/v0.31.0...v0.31.1
[0.31.0]: https://github.com/giantswarm/rbac-operator/compare/v0.30.3...v0.31.0
[0.30.3]: https://github.com/giantswarm/rbac-operator/compare/v0.30.2...v0.30.3
[0.30.2]: https://github.com/giantswarm/rbac-operator/compare/v0.30.1...v0.30.2
[0.30.1]: https://github.com/giantswarm/rbac-operator/compare/v0.30.0...v0.30.1
[0.30.0]: https://github.com/giantswarm/rbac-operator/compare/v0.29.0...v0.30.0
[0.29.0]: https://github.com/giantswarm/rbac-operator/compare/v0.28.1...v0.29.0
[0.28.1]: https://github.com/giantswarm/rbac-operator/compare/v0.28.0...v0.28.1
[0.28.0]: https://github.com/giantswarm/rbac-operator/compare/v0.27.0...v0.28.0
[0.27.0]: https://github.com/giantswarm/rbac-operator/compare/v0.26.0...v0.27.0
[0.26.0]: https://github.com/giantswarm/rbac-operator/compare/v0.25.0...v0.26.0
[0.25.0]: https://github.com/giantswarm/rbac-operator/compare/v0.24.0...v0.25.0
[0.24.0]: https://github.com/giantswarm/rbac-operator/compare/v0.23.0...v0.24.0
[0.23.0]: https://github.com/giantswarm/rbac-operator/compare/v0.22.1...v0.23.0
[0.22.1]: https://github.com/giantswarm/rbac-operator/compare/v0.22.0...v0.22.1
[0.22.0]: https://github.com/giantswarm/rbac-operator/compare/v0.21.0...v0.22.0
[0.21.0]: https://github.com/giantswarm/rbac-operator/compare/v0.20.0...v0.21.0
[0.20.0]: https://github.com/giantswarm/rbac-operator/compare/v0.19.1...v0.20.0
[0.19.1]: https://github.com/giantswarm/rbac-operator/compare/v0.19.0...v0.19.1
[0.19.0]: https://github.com/giantswarm/rbac-operator/compare/v0.18.4...v0.19.0
[0.18.4]: https://github.com/giantswarm/rbac-operator/compare/v0.18.3...v0.18.4
[0.18.3]: https://github.com/giantswarm/rbac-operator/compare/v0.18.2...v0.18.3
[0.18.2]: https://github.com/giantswarm/rbac-operator/compare/v0.18.1...v0.18.2
[0.18.1]: https://github.com/giantswarm/rbac-operator/compare/v0.18.0...v0.18.1
[0.18.0]: https://github.com/giantswarm/rbac-operator/compare/v0.17.0...v0.18.0
[0.17.0]: https://github.com/giantswarm/rbac-operator/compare/v0.16.0...v0.17.0
[0.16.0]: https://github.com/giantswarm/rbac-operator/compare/v0.15.0...v0.16.0
[0.15.0]: https://github.com/giantswarm/rbac-operator/compare/v0.14.0...v0.15.0
[0.14.0]: https://github.com/giantswarm/rbac-operator/compare/v0.13.0...v0.14.0
[0.13.0]: https://github.com/giantswarm/rbac-operator/compare/v0.12.0...v0.13.0
[0.12.0]: https://github.com/giantswarm/rbac-operator/compare/v0.11.0...v0.12.0
[0.11.0]: https://github.com/giantswarm/rbac-operator/compare/v0.10.0...v0.11.0
[0.10.0]: https://github.com/giantswarm/rbac-operator/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/giantswarm/rbac-operator/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/giantswarm/rbac-operator/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/giantswarm/rbac-operator/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/giantswarm/rbac-operator/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/giantswarm/rbac-operator/compare/v0.4.6...v0.5.0
[0.4.6]: https://github.com/giantswarm/rbac-operator/compare/v0.4.5...v0.4.6
[0.4.5]: https://github.com/giantswarm/rbac-operator/compare/v0.4.4...v0.4.5
[0.4.4]: https://github.com/giantswarm/rbac-operator/compare/v0.4.3...v0.4.4
[0.4.3]: https://github.com/giantswarm/rbac-operator/compare/v0.4.2...v0.4.3
[0.4.2]: https://github.com/giantswarm/rbac-operator/releases/tag/v0.4.2
[0.4.1]: https://github.com/giantswarm/rbac-operator/releases/tag/v0.4.1
[0.4.0]: https://github.com/giantswarm/rbac-operator/releases/tag/v0.4.0
[0.3.3]: https://github.com/giantswarm/rbac-operator/releases/tag/v0.3.3
[0.3.2]: https://github.com/giantswarm/rbac-operator/releases/tag/v0.3.2
[0.3.0]: https://github.com/giantswarm/rbac-operator/releases/tag/v0.3.0
[0.2.0]: https://github.com/giantswarm/rbac-operator/releases/tag/v0.2.0
[0.1.0]: https://github.com/giantswarm/rbac-operator/releases/tag/v0.1.0
