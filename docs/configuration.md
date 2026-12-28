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
| `--health-probe-bind-address` | | `:8081` | Address of the `/healthz` and `/readyz` probes. |
| `--kubeconfig` | | | Kubeconfig to use out of cluster. Without it, the in-cluster configuration is used. |
| `--zap-log-level`, `--zap-devel`, … | | | Logging options of controller-runtime's zap logger. |

Empty group names are ignored and duplicates are dropped, so the chart can
pass its single-group values next to the group lists.
