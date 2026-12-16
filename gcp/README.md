# Google Cloud

| File | What it is |
| --- | --- |
| `preflight.sh`, `preflight.py` | Read-only pre-flight: shows Kubespace your estate before you grant anything |
| `preflight.md` | Cloud Shell tutorial for the pre-flight |
| `apply.sh`, `apply.py` | Applies the keyless read-only access from the blueprint code on the setup card |
| `apply.md` | Cloud Shell tutorial for the apply script |
| `tests/` | Tests of both scripts against recorded `gcloud` output |

## Read-only pre-flight

The pre-flight runs under **your** `gcloud` identity and only reads. For the
scope you name (`organizations/<id>`, `folders/<id>` or `projects/<id>`) it
collects:

- the organization, folders and projects;
- GKE clusters: private or public, Autopilot or Standard, DNS endpoint and
  release channel;
- organization policies, including `iam.allowedPolicyMemberDomains` and
  `iam.managed.allowedPolicyMembers`;
- VPC Service Controls perimeters that hold a project in scope, naming only
  those projects;
- which of the APIs Kubespace reads are enabled in each project.

It prints the exact JSON it would send, then asks. Only `yes` sends it, with
your single-use pairing code, to the Kubespace address on your setup card. It
refuses any address outside `kubespace.ai`. It never sends credentials,
tokens, labels or anything outside the list above. Whatever you can't read is
reported as unknown with the reason (`permission_denied`, `vpc_sc_blocked`,
`api_not_enabled`, `not_found`), never as absent.

### Two ways to run it

**Cloud Shell.** Choose **Open the pre-flight in Cloud Shell** on the
Kubespace setup card, then follow the tutorial.

**A workstation or VM inside your VPC Service Controls perimeter.** VPC
Service Controls treats Cloud Shell as outside every perimeter. If your
projects sit in a perimeter, run the pre-flight from a host that meets the
perimeter's access level (for example a corporate workstation or a VM in the
perimeter). The host needs `gcloud`, `python3` (3.9 or later) and `git`:

```bash
gcloud auth login
git clone --depth 1 https://github.com/kubespaceai/cloud-onboarding.git kubespace-preflight
bash kubespace-preflight/gcp/preflight.sh --scope folders/123456789012 \
  --endpoint https://app.kubespace.ai/api/v1/cloud-org-scopes/gcp/preflight \
  --code ksp_XXXXXXXXXXXXXXXXXXXXXXXXXX
```

The command on the setup card does the same in one line. Add `--dry-run` to
print the summary and send nothing.

## Apply the read-only access

`apply.sh` creates the same objects as the Terraform module in
`terraform/gcp`, under **your** `gcloud` identity. Kubespace receives nothing
from it. It takes one argument, the blueprint code on the Kubespace setup card:

```text
kgb1.<p|f|o>.<scope id>.<quota project|->.<pool project|->.<pool project number>.<pool id>.<subject>.<checksum>
```

The code names the scope (project, folder or organization), the quota
project, project P that holds the pool, the pool and your Kubespace
organization's Google subject. `-` means "the same project as before". The
roles, the APIs and the VPC Service Controls rule are fixed by the code's
version (`kgb1`) and listed at the top of `apply.py`; a test pins them to the
Terraform module. A mistyped code fails its checksum and nothing runs.

If you left out optional feature groups on the setup card, the code starts
with `kgb2.` and adds the groups you kept before the checksum, one letter
each: `s` supply chain (Artifact Registry, Binary Authorization, Cloud Build,
Cloud Deploy), `f` fleet (GKE Hub), `g` governance (Org Policy), `i` secrets
inventory (Secret Manager names and metadata), or `-` for none. The opt-in
`a` audit log (Logging Viewer and the Cloud Logging API) comes last and is
granted only when the letter is there; a `kgb1` code never grants it. Three more
opt-in letters follow it: `n` the InfraSpace read group, which Kubespace's
setup card ticks by default, `v` guest inventory (VM Manager), and `m` metrics
(Monitoring Viewer and the Cloud Monitoring API), which the setup card also
ticks by default, and `l` logs, also ticked by default. Logs
creates the log view `kubespace-logs` on the project's `_Default` bucket and
grants Logs View Accessor on that view and on `_Required`'s `_AllLogs` view only,
each with an IAM condition on the view's name, never Logs Viewer on the project.
The view leaves out data access audit logs and load balancer request logs. When
the `_Default` bucket is not in `global`, its location follows the letters in
the code. On a folder or organization, the script finds every active project
under it, sub-folders included, and creates the same view and the same two
grants in each project's own IAM policy, at the location of that project's
`_Default` bucket. Nothing log-related is granted on the folder or organization
itself. The Terraform module does not look projects up: list them in
`log_projects`, each with its bucket location. The script
then grants the four core roles and only those groups' roles, and enables only
the APIs those roles use. The Terraform module takes the same choice as
`feature_groups`.

The read roles, by group. `core` is always granted, `scope` is added on a
folder or organization, and each other group is granted only when chosen.
None of them reads object contents, and none is `roles/viewer`.

| Role | Group | What Kubespace reads with it |
| --- | --- | --- |
| `roles/cloudasset.viewer` | core | The inventory of the scope's resources |
| `roles/compute.networkViewer` | core | VPC networks and firewall rules (replaced by `roles/compute.viewer` in the infraspace group) |
| `roles/container.viewer` | core | GKE clusters and their workloads, never Secret values |
| `roles/serviceusage.serviceUsageConsumer` | core | Bills Kubespace's read calls to your quota project |
| `roles/browser` | scope | The folder and project hierarchy |
| `roles/artifactregistry.reader` | supply_chain | Artifact Registry repositories and images |
| `roles/binaryauthorization.policyViewer` | supply_chain | The Binary Authorization policy |
| `roles/cloudbuild.builds.viewer` | supply_chain | Cloud Build history |
| `roles/clouddeploy.viewer` | supply_chain | Cloud Deploy pipelines |
| `roles/gkehub.viewer` | fleet | GKE Hub memberships |
| `roles/orgpolicy.policyViewer` | governance | Effective organization policies |
| `roles/secretmanager.viewer` | secrets_inventory | Secret names and metadata, never values |
| `roles/logging.viewer` | audit_log | The audit log, and every other non-private log in the project |
| `roles/compute.viewer` | infraspace | Every Compute Engine resource: VMs, disks, images, load balancers, networks |
| `roles/dns.reader` | infraspace | Cloud DNS zones, record sets and policies |
| `roles/browser` | infraspace | The project hierarchy, on a project connection too |
| `roles/osconfig.viewer` | guest_inventory | VM Manager's OS inventory, patch jobs and vulnerability reports |
| `roles/monitoring.viewer` | metrics | Cloud Monitoring metric time series, never log entries |
| `roles/logging.viewAccessor` | logs | Log entries in the `kubespace-logs` and `_AllLogs` views only, through a condition on each view's name |

A project connection reads that project only. To see a whole estate, connect
the folder or organization.

The script reads first, prints what is missing and asks. Only `yes` applies.
It only adds: it never removes a binding, a rule or an object. It prints each
change, and running it again prints `Nothing to change`.

```bash
gcloud auth login
git clone --depth 1 --branch v1.3.0 https://github.com/kubespaceai/cloud-onboarding.git kubespace-onboarding
bash kubespace-onboarding/gcp/apply.sh --code kgb1.f.123456789012.my-quota-project.-.222222222222.kubespace-0123456789.104712345678901234567.abc123
```

Options: `--vpc-sc-perimeter accessPolicies/<number>/servicePerimeters/<name>`
adds the ingress rule for `kubespace-reader` to that perimeter, keeping its
other rules. `--billing-account [ID]` grants `kubespace-reader`
`roles/billing.viewer` on the quota project's Cloud Billing account (or the
account `ID`) and enables the Cloud Billing API in the quota project, so
Kubespace prices planned clusters in your bill's currency; it needs a Billing
Account Administrator on that account (module 1.22's `billing_account_id`).
Without it, prices are list prices in US dollars. `--dry-run` prints the changes and the exact `gcloud` commands
and makes none. `--yes` applies without asking.

**Private GKE clusters in that perimeter.** The ingress rule covers Kubespace's
read calls only. Kubespace's in-cluster components need no other perimeter
rule, because they call a Kubespace host, not a Google API, and nothing
connects in to your network. They do need:

- Egress from the nodes: outbound HTTPS (TCP 443) to the Kubespace ingest host
  named in each cluster's install bundle, through Cloud NAT and, if your VPC
  denies egress by default, a firewall rule. Your own egress proxy
  (`HTTPS_PROXY`) works instead.
- An Artifact Registry mirror inside the perimeter. Each cluster's install
  bundle copies the charts and images there with their Cosign signatures, and
  lists the Workload Identity grants that let the controller read it, so
  in-cluster upgrades still verify every signature. Without a mirror,
  in-cluster upgrades are off and updates run from the bundle.
- No firewall rule for the admission webhook: it listens on pod port 10250,
  which a private control plane already reaches.

When you add each cluster to Fleet, mark it as inside the perimeter, so its
bundle includes these steps.

The roles you need: Service Usage Admin and Workload Identity Pool Admin and
Service Account Admin on P, the IAM admin role of the scope, and Access
Context Manager Editor for a perimeter.

### Tests

```bash
python3 -m unittest discover -s gcp/tests
```
