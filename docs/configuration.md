# Configuration

The operator takes its configuration as command line flags. The Helm chart
renders them from its values, so on a management cluster you set the values,
not the flags.

| Flag | Helm value | Default | Description |
|---|---|---|---|
| `--write-all-giantswarm-group` | `oidc.giantswarm.write_all_groups`, `oidc.giantswarm.write_all_group` | | Giant Swarm admin group. Repeatable, at least one is required. |
| `--write-all-customer-group` | `oidc.customer.write_all_groups`, `oidc.customer.write_all_group` | | Customer group with admin access. Repeatable. |
| `--read-all-customer-group` | `oidc.customer.read_all_groups` | | Customer group with read-only access. Repeatable. |
| `--provider` | `provider` | | Infrastructure provider, such as `capa`. `capa` adds AWS-specific RBAC. |
| `--crossplane-bind-triggering-cluster-role` | | `crossplane-edit` | ClusterRole, created by Crossplane's RBAC manager, whose presence makes the operator bind it to the customer admin groups and the organizations' automation ServiceAccounts. |
| `--metrics-bind-address` | | `:8000` | Address of the Prometheus metrics endpoint, `/metrics`. `0` disables it. |
| `--metrics-secure` | | `false` | Serve the metrics endpoint over HTTPS. Clients then need a token allowed to `get` the `/metrics` non-resource URL. |
| `--metrics-cert-path` | | | Directory with the metrics server certificate. When empty and `--metrics-secure` is set, a self-signed certificate is generated. |
| `--metrics-cert-name`, `--metrics-cert-key` | | `tls.crt`, `tls.key` | File names of the metrics server certificate and key in `--metrics-cert-path`. |
| `--health-probe-bind-address` | | `:8081` | Address of the `/healthz` and `/readyz` probes. |
| `--pprof-bind-address` | | | Address of the pprof debug endpoint, `/debug/pprof/`. Empty disables it. The chart sets `127.0.0.1:6060`. |
| `--leader-elect` | | `false` | Elect a leader, so that only one of several replicas reconciles. |
| `--kubeconfig` | | | Kubeconfig to connect to Kubernetes. Takes precedence over the other connection flags. |
| `--kubernetes-in-cluster` | | `false` | Use the in-cluster configuration. The chart sets it. |
| `--kubernetes-address` | | | Address of the Kubernetes API server, used when neither `--kubeconfig` nor `--kubernetes-in-cluster` is set. |
| `--kubernetes-tls-ca-file`, `--kubernetes-tls-crt-file`, `--kubernetes-tls-key-file` | | | CA, client certificate and client key for `--kubernetes-address`. |
| `--zap-log-level`, `--zap-devel`, … | | | Logging options of controller-runtime's zap logger. |

With no connection flag set, the operator looks for `$KUBECONFIG`, the
in-cluster configuration and `~/.kube/config`, in that order.

`rbac-operator version` prints the version and exits.

Empty group names are ignored and duplicates are dropped, so the chart can
pass its single-group values next to the group lists.

## Settings of the old config file

Before the move to controller-runtime, the operator read a config file. This
is where each of its settings went:

| Old setting | Flag |
|---|---|
| `service.provider` | `--provider` |
| `service.writeAllCustomerGroup`, `service.accessGroups.writeAllCustomerGroups` | `--write-all-customer-group` |
| `service.accessGroups.readAllCustomerGroups` | `--read-all-customer-group` |
| `service.writeAllGiantswarmGroup`, `service.accessGroups.writeAllGiantswarmGroups` | `--write-all-giantswarm-group` |
| `service.crossplaneBindTriggeringClusterRoleName` | `--crossplane-bind-triggering-cluster-role` |
| `service.kubernetes.kubeConfig` | `--kubeconfig` |
| `service.kubernetes.inCluster` | `--kubernetes-in-cluster` |
| `service.kubernetes.address` | `--kubernetes-address` |
| `service.kubernetes.tls.caFile`, `crtFile`, `keyFile` | `--kubernetes-tls-ca-file`, `--kubernetes-tls-crt-file`, `--kubernetes-tls-key-file` |
| `server.listen.address`, `server.listen.metricsAddress` | `--metrics-bind-address`; an `https://` address becomes `--metrics-secure` |
| `server.tls.crtFile`, `server.tls.keyFile` | `--metrics-cert-path`, `--metrics-cert-name`, `--metrics-cert-key` |
| `server.enable.debug.server` | `--pprof-bind-address=127.0.0.1:6060` |
| `config.dirs`, `config.files` | none, the flags replace the file |
| `server.tls.caFile` | none, the old server loaded it as a client CA, so it had no effect |
| `server.log.access` | none, controller-runtime doesn't log metrics requests |
