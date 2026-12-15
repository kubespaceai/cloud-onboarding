# The read roles of a single-project connection, granted on a project, or once on a folder or
# organization so every project under it, now or later, reads (plus roles/browser so Kubespace can
# list those projects). Grants are additive members: no existing binding changes. No key exists.
#
# The grantee is kubespace-reader, a service account in your organization that only your Kubespace
# org's Google subject may impersonate through a Workload Identity pool (customer pool), or, for
# connections made before module 1.2, your Kubespace org's own service account.

locals {
  read_roles = [
    "roles/artifactregistry.reader",
    "roles/binaryauthorization.policyViewer",
    "roles/cloudasset.viewer",
    "roles/cloudbuild.builds.viewer",
    "roles/clouddeploy.viewer",
    "roles/compute.networkViewer",
    "roles/container.viewer",
    "roles/gkehub.viewer",
    "roles/orgpolicy.policyViewer",
    "roles/secretmanager.viewer",
    "roles/serviceusage.serviceUsageConsumer",
  ]
  # ADR-045: four optional feature groups, each of them all its roles or none. The other four roles
  # (Cloud Asset, Compute network, Kubernetes Engine and Service Usage) are the core, always granted.
  feature_group_roles = {
    supply_chain = [
      "roles/artifactregistry.reader",
      "roles/binaryauthorization.policyViewer",
      "roles/cloudbuild.builds.viewer",
      "roles/clouddeploy.viewer",
    ]
    fleet             = ["roles/gkehub.viewer"]
    governance        = ["roles/orgpolicy.policyViewer"]
    secrets_inventory = ["roles/secretmanager.viewer"]
  }
  # The APIs only a group's roles probe: a group left out enables none of them.
  feature_group_apis = {
    supply_chain = [
      "artifactregistry.googleapis.com",
      "binaryauthorization.googleapis.com",
      "cloudbuild.googleapis.com",
      "clouddeploy.googleapis.com",
    ]
    fleet             = ["gkehub.googleapis.com"]
    governance        = ["orgpolicy.googleapis.com"]
    secrets_inventory = ["secretmanager.googleapis.com"]
  }
  # PRO-3577: the opt-in groups, off unless listed in feature_groups. Never in the default, and their
  # roles and APIs are not in read_roles or read_apis.
  # PRO-3892: infraspace is the InfraSpace read group, which Kubespace's setup ticks by default and always
  # lists. roles/compute.viewer replaces roles/compute.networkViewer, which it contains. guest_inventory reads
  # VM Manager's OS inventory, patch jobs and vulnerability reports.
  # SEC-956: metrics reads Cloud Monitoring metric time series, never log entries. Kubespace's setup ticks it by
  # default and always lists it.
  # SEC-965: logs grants no project-wide role. It creates the kubespace-logs view on _Default and binds
  # roles/logging.viewAccessor on that view and on _Required's _AllLogs only (google_project_iam_member.logs).
  opt_in_group_roles = {
    audit_log       = ["roles/logging.viewer"]
    infraspace      = ["roles/browser", "roles/compute.viewer", "roles/dns.reader"]
    guest_inventory = ["roles/osconfig.viewer"]
    metrics         = ["roles/monitoring.viewer"]
    logs            = []
  }
  opt_in_group_apis = {
    audit_log       = ["logging.googleapis.com"]
    infraspace      = ["dns.googleapis.com"]
    guest_inventory = ["osconfig.googleapis.com"]
    metrics         = ["monitoring.googleapis.com"]
    logs            = ["logging.googleapis.com"]
  }
  # A core role an opt-in group's role contains: the group grants that one in its place.
  replaced_group_roles = {
    infraspace = ["roles/compute.networkViewer"]
  }
  left_out       = [for group in keys(local.feature_group_roles) : group if !contains(var.feature_groups, group)]
  left_out_roles = flatten([for group in local.left_out : local.feature_group_roles[group]])
  left_out_apis  = flatten([for group in local.left_out : local.feature_group_apis[group]])
  opted_in       = [for group in keys(local.opt_in_group_roles) : group if contains(var.feature_groups, group)]
  opt_in_roles   = flatten([for group in local.opted_in : local.opt_in_group_roles[group]])
  opt_in_apis    = flatten([for group in local.opted_in : local.opt_in_group_apis[group]])
  replaced_roles = flatten([for group in local.opted_in : lookup(local.replaced_group_roles, group, [])])
  granted_roles = distinct(concat([for role in local.read_roles : role
  if !contains(local.left_out_roles, role) && !contains(local.replaced_roles, role)], local.opt_in_roles))

  roles = var.scope_type == "project" ? local.granted_roles : distinct(concat(local.granted_roles, ["roles/browser"]))

  # The APIs Kubespace's read calls use, enabled on the quota project. Cloud Resource Manager and
  # Org Policy have their own resources (module 1.0 and 1.1), so their addresses stay the same.
  read_apis = [
    "artifactregistry.googleapis.com",
    "binaryauthorization.googleapis.com",
    "cloudasset.googleapis.com",
    "cloudbuild.googleapis.com",
    "clouddeploy.googleapis.com",
    "compute.googleapis.com",
    "container.googleapis.com",
    "gkehub.googleapis.com",
    "secretmanager.googleapis.com",
    "serviceusage.googleapis.com",
  ]
  quota_project = coalesce(var.quota_project_id, var.scope_id)

  customer_pool = var.org_subject != null
  # What P needs for the token exchange and the impersonation.
  pool_apis = local.customer_pool && var.create_pool ? toset([
    "cloudresourcemanager.googleapis.com",
    "iam.googleapis.com",
    "iamcredentials.googleapis.com",
    "sts.googleapis.com",
  ]) : toset([])

  reader_email = local.customer_pool ? "kubespace-reader@${var.pool_project_id}.iam.gserviceaccount.com" : null
  # One subject, never principalSet://.../*.
  impersonation_member = local.customer_pool ? join("", [
    "principal://iam.googleapis.com/projects/${var.pool_project_number}/locations/global/",
    "workloadIdentityPools/${var.pool_id}/subject/${var.org_subject}",
  ]) : null

  member = local.customer_pool ? "serviceAccount:${local.reader_email}" : "serviceAccount:${var.org_service_account}"

  # SEC-965 (ADR-045 §2.5): the logs group, on a project scope. A view filter allows one level of AND/OR, so it is
  # a denylist: data access audit logs and load balancer request logs never reach the view. As in gcp/apply.py.
  logs        = contains(var.feature_groups, "logs") && var.scope_type == "project"
  log_view_id = "kubespace-logs"
  log_buckets = "projects/${var.scope_id}/locations/${var.log_bucket_location}/buckets"
  log_view_filter = join(" AND ", concat([
    "NOT LOG_ID(\"cloudaudit.googleapis.com/data_access\")",
    "NOT LOG_ID(\"requests\")",
    "NOT LOG_ID(\"loadbalancing.googleapis.com/external_regional_requests\")",
    ], [for t in ["http_load_balancer", "http_external_regional_lb_rule", "internal_http_lb_rule", "l4_proxy_rule",
  "tcp_ssl_proxy_rule", "internal_network_lb_rule"] : "resource.type != \"${t}\""]))
  log_grants = local.logs ? {
    kubespace-logs           = "${local.log_buckets}/_Default/views/${local.log_view_id}"
    kubespace-audit-activity = "${local.log_buckets}/_Required/views/_AllLogs"
  } : {}

  # SEC-977: on a folder or organization scope, the same view and the same two conditional grants in each project
  # of var.log_projects, each in that project's own IAM policy. Nothing log-related is bound on the folder or
  # organization: a condition there would also match the folder's and organization's own _Required/_AllLogs.
  scope_logs         = contains(var.feature_groups, "logs") && var.scope_type != "project"
  scope_log_projects = local.scope_logs ? var.log_projects : {}
  scope_log_grants = merge({}, [for project, location in local.scope_log_projects : {
    "${project}/kubespace-logs" = {
      project = project, title = "kubespace-logs"
      view    = "projects/${project}/locations/${location}/buckets/_Default/views/${local.log_view_id}"
    }
    "${project}/kubespace-audit-activity" = {
      project = project, title = "kubespace-audit-activity"
      view    = "projects/${project}/locations/${location}/buckets/_Required/views/_AllLogs"
    }
  }]...)

  # The services the VPC Service Controls ingress rule admits kubespace-reader to.
  vpc_sc_services = [
    "cloudasset.googleapis.com",
    "cloudresourcemanager.googleapis.com",
    "compute.googleapis.com",
    "container.googleapis.com",
    "iam.googleapis.com",
    "serviceusage.googleapis.com",
  ]
}

# --- Customer pool in project P -------------------------------------------------------------

resource "google_project_service" "pool" {
  for_each = local.pool_apis

  project            = var.pool_project_id
  service            = each.value
  disable_on_destroy = false
}

resource "google_iam_workload_identity_pool" "kubespace" {
  count = local.customer_pool && var.create_pool ? 1 : 0

  project                   = var.pool_project_id
  workload_identity_pool_id = var.pool_id
  display_name              = "Kubespace"

  depends_on = [google_project_service.pool]
}

resource "google_iam_workload_identity_pool_provider" "kubespace" {
  count = local.customer_pool && var.create_pool ? 1 : 0

  project                            = var.pool_project_id
  workload_identity_pool_id          = google_iam_workload_identity_pool.kubespace[0].workload_identity_pool_id
  workload_identity_pool_provider_id = "kubespace-org"
  display_name                       = "Kubespace org"
  attribute_mapping                  = { "google.subject" = "assertion.sub" }
  # Always set: without it the provider would accept any Google identity's token.
  attribute_condition = "assertion.sub == '${var.org_subject}'"

  oidc {
    issuer_uri = "https://accounts.google.com"
  }
}

resource "google_service_account" "reader" {
  count = local.customer_pool && var.create_pool ? 1 : 0

  project      = var.pool_project_id
  account_id   = "kubespace-reader"
  display_name = "Kubespace reader"
  description  = "Read-only access for Kubespace. Only your Kubespace org's subject may impersonate it."

  depends_on = [google_project_service.pool]
}

resource "google_service_account_iam_member" "impersonation" {
  count = local.customer_pool && var.create_pool ? 1 : 0

  service_account_id = "projects/${var.pool_project_id}/serviceAccounts/${local.reader_email}"
  role               = "roles/iam.workloadIdentityUser"
  member             = local.impersonation_member

  depends_on = [google_service_account.reader, google_iam_workload_identity_pool_provider.kubespace]
}

# --- Read roles on the scope ----------------------------------------------------------------

resource "google_project_iam_member" "kubespace" {
  for_each = var.scope_type == "project" ? toset(local.roles) : toset([])

  project = var.scope_id
  role    = each.value
  member  = local.member

  depends_on = [google_service_account.reader]
}

resource "google_folder_iam_member" "kubespace" {
  for_each = var.scope_type == "folder" ? toset(local.roles) : toset([])

  folder = "folders/${var.scope_id}"
  role   = each.value
  member = local.member

  depends_on = [google_service_account.reader]
}

resource "google_organization_iam_member" "kubespace" {
  for_each = var.scope_type == "organization" ? toset(local.roles) : toset([])

  org_id = var.scope_id
  role   = each.value
  member = local.member

  depends_on = [google_service_account.reader]
}

# --- Log views (SEC-965) -------------------------------------------------------------------

resource "google_project_service" "logging" {
  count = local.logs ? 1 : 0

  project            = var.scope_id
  service            = "logging.googleapis.com"
  disable_on_destroy = false
}

resource "google_logging_log_view" "kubespace" {
  count = local.logs ? 1 : 0

  parent      = "projects/${var.scope_id}"
  location    = var.log_bucket_location
  bucket      = "${local.log_buckets}/_Default"
  name        = local.log_view_id
  description = "Kubespace log read: no data access audit logs, no load balancer request logs"
  filter      = local.log_view_filter

  depends_on = [google_project_service.logging]
}

# roles/logging.viewAccessor on each view only: the condition names the view's resource name.
resource "google_project_iam_member" "logs" {
  for_each = local.log_grants

  project = var.scope_id
  role    = "roles/logging.viewAccessor"
  member  = local.member

  condition {
    title      = each.key
    expression = "resource.name == \"${each.value}\""
  }

  depends_on = [google_service_account.reader, google_logging_log_view.kubespace]
}

# SEC-977: a folder or organization scope's projects (var.log_projects): the same API, view and grants, per project.
resource "google_project_service" "scope_logging" {
  for_each = local.scope_log_projects

  project            = each.key
  service            = "logging.googleapis.com"
  disable_on_destroy = false
}

resource "google_logging_log_view" "scope" {
  for_each = local.scope_log_projects

  parent      = "projects/${each.key}"
  location    = each.value
  bucket      = "projects/${each.key}/locations/${each.value}/buckets/_Default"
  name        = local.log_view_id
  description = "Kubespace log read: no data access audit logs, no load balancer request logs"
  filter      = local.log_view_filter

  depends_on = [google_project_service.scope_logging]
}

resource "google_project_iam_member" "scope_logs" {
  for_each = local.scope_log_grants

  project = each.value.project
  role    = "roles/logging.viewAccessor"
  member  = local.member

  condition {
    title      = each.value.title
    expression = "resource.name == \"${each.value.view}\""
  }

  depends_on = [google_service_account.reader, google_logging_log_view.scope]
}

# --- APIs on the quota project --------------------------------------------------------------

resource "google_project_service" "resource_manager" {
  project            = local.quota_project
  service            = "cloudresourcemanager.googleapis.com"
  disable_on_destroy = false
}

# Discovery reads effective org policies (Domain Restricted Sharing and others) through this API.
# Only with the governance group: its one role is the only one that probes it.
resource "google_project_service" "org_policy" {
  count = contains(local.left_out_apis, "orgpolicy.googleapis.com") ? 0 : 1

  project            = local.quota_project
  service            = "orgpolicy.googleapis.com"
  disable_on_destroy = false
}

# Module 1.8 counts this resource; a call made before keeps its address and changes nothing.
moved {
  from = google_project_service.org_policy
  to   = google_project_service.org_policy[0]
}

resource "google_project_service" "read" {
  for_each = toset(concat([for api in local.read_apis : api if !contains(local.left_out_apis, api)], local.opt_in_apis))

  project            = local.quota_project
  service            = each.value
  disable_on_destroy = false
}

# --- Optional billing account currency (module 1.22) -----------------------------------------

# PRO-4533: roles/billing.viewer on the billing account lets Kubespace read its currency (billingAccounts.get), so a
# planned cluster's cost is in your currency. The role also shows the account's projects and billing data in the
# console's reports; Kubespace reads the account's currency only. Cloud Billing API calls bill the quota project.
resource "google_billing_account_iam_member" "currency" {
  count = var.billing_account_id == null ? 0 : 1

  billing_account_id = var.billing_account_id
  role               = "roles/billing.viewer"
  member             = local.member

  depends_on = [google_service_account.reader]
}

resource "google_project_service" "billing" {
  count = var.billing_account_id == null ? 0 : 1

  project            = local.quota_project
  service            = "cloudbilling.googleapis.com"
  disable_on_destroy = false
}

# --- Optional VPC Service Controls ingress rule ---------------------------------------------

# Admits kubespace-reader only, to the read services only. The token exchange and impersonation
# use STS and the Service Account Credentials API, which a perimeter does not restrict. The source
# is any access level: Kubespace's egress addresses are not fixed, so the identity alone admits.
# If your perimeter's ingress policies are managed inline elsewhere, add this rule there instead.
resource "google_access_context_manager_service_perimeter_ingress_policy" "kubespace" {
  count = var.vpc_sc_perimeter == null ? 0 : 1

  perimeter = var.vpc_sc_perimeter

  ingress_from {
    identities = [local.member]
    sources {
      access_level = "*"
    }
  }

  ingress_to {
    resources = ["*"]

    dynamic "operations" {
      for_each = local.vpc_sc_services
      content {
        service_name = operations.value
        method_selectors {
          method = "*"
        }
      }
    }
  }
}
