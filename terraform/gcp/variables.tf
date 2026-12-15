variable "org_service_account" {
  description = "Connections made before module 1.2: email of your organization's Kubespace Google service account, which gets the read roles. Leave it null and set org_subject, pool_project_id, pool_project_number and pool_id for a customer pool."
  type        = string
  default     = null

  validation {
    condition     = var.org_service_account == null || can(regex("^[a-z][a-z0-9-]{4,28}[a-z0-9]@[a-z][a-z0-9-]{4,28}[a-z0-9]\\.iam\\.gserviceaccount\\.com$", var.org_service_account))
    error_message = "org_service_account is the service account email Kubespace gives you."
  }

  validation {
    condition     = (var.org_service_account == null) != (var.org_subject == null)
    error_message = "Set exactly one of org_service_account (the org's own service account) or org_subject (a pool in your organization)."
  }
}

# A customer pool (ADR-041): a Workload Identity pool and provider in a project P of your
# organization, and a kubespace-reader service account in P that only your Kubespace org's Google
# subject may impersonate. The read roles go to that reader, a principal of your organization.

variable "org_subject" {
  description = "Your Kubespace org's Google subject (numeric), from GET /api/v1/cloud-org-scopes/gcp/identity. The provider accepts this subject only."
  type        = string
  default     = null

  validation {
    condition     = var.org_subject == null || can(regex("^[0-9]{6,32}$", var.org_subject))
    error_message = "org_subject is the numeric subject Kubespace gives you."
  }

  validation {
    condition     = var.org_subject == null || (var.pool_project_id != null && var.pool_project_number != null && var.pool_id != null)
    error_message = "A customer pool needs pool_project_id, pool_project_number and pool_id."
  }
}

variable "pool_project_id" {
  description = "Project P in your organization that holds the pool, the provider and kubespace-reader."
  type        = string
  default     = null

  validation {
    condition     = var.pool_project_id == null || can(regex("^[a-z][a-z0-9-]{4,28}[a-z0-9]$", var.pool_project_id))
    error_message = "pool_project_id is a project ID."
  }
}

variable "pool_project_number" {
  description = "Project number of pool_project_id."
  type        = string
  default     = null

  validation {
    condition     = var.pool_project_number == null || can(regex("^[0-9]{6,19}$", var.pool_project_number))
    error_message = "pool_project_number is the numeric project number."
  }
}

variable "pool_id" {
  description = "Workload Identity pool ID Kubespace gives you (kubespace-<10 hex>). One pool serves every scope of your Kubespace org."
  type        = string
  default     = null

  validation {
    condition     = var.pool_id == null || can(regex("^[a-z0-9-]{4,32}$", var.pool_id))
    error_message = "pool_id is the pool ID Kubespace gives you."
  }
}

variable "create_pool" {
  description = "Create the pool, provider and kubespace-reader in P. Set false in every module call but one when several scopes share the pool."
  type        = bool
  default     = true
}

variable "scope_type" {
  description = "project, folder or organization."
  type        = string

  validation {
    condition     = contains(["project", "folder", "organization"], var.scope_type)
    error_message = "scope_type is project, folder or organization."
  }

  validation {
    condition     = var.scope_type != "project" || var.org_subject != null
    error_message = "Project scope needs a customer pool (org_subject)."
  }
}

variable "scope_id" {
  description = "Project ID for a project scope; numeric folder or organization ID otherwise."
  type        = string

  validation {
    condition = (var.scope_type == "project"
      ? can(regex("^[a-z][a-z0-9-]{4,28}[a-z0-9]$", var.scope_id))
    : can(regex("^[0-9]{1,20}$", var.scope_id)))
    error_message = "scope_id is the project ID for a project scope, or the numeric folder or organization ID."
  }
}

variable "quota_project_id" {
  description = "A project under the scope that Kubespace's read calls bill; its read APIs are enabled. Defaults to the project for a project scope."
  type        = string
  default     = null

  validation {
    condition     = var.quota_project_id == null || can(regex("^[a-z][a-z0-9-]{4,28}[a-z0-9]$", var.quota_project_id))
    error_message = "quota_project_id is a project ID."
  }

  validation {
    condition     = var.quota_project_id != null || var.scope_type == "project"
    error_message = "A folder or organization scope needs quota_project_id."
  }
}

variable "feature_groups" {
  description = "The optional feature groups Kubespace reads, besides the core roles it always needs: supply_chain (Artifact Registry, Binary Authorization, Cloud Build, Cloud Deploy), fleet (GKE Hub), governance (Org Policy), secrets_inventory (Secret Manager names and metadata). All four by default. A group left out grants none of its roles and enables none of its APIs. Opt-in, never in the default, granted only when listed: audit_log (roles/logging.viewer and the Cloud Logging API); infraspace (roles/compute.viewer in place of roles/compute.networkViewer, roles/dns.reader and roles/browser, and the Cloud DNS API); guest_inventory (roles/osconfig.viewer and the OS Config API); metrics (roles/monitoring.viewer and the Cloud Monitoring API); logs (the kubespace-logs view on _Default, which leaves out data access audit logs and load balancer request logs, and roles/logging.viewAccessor on that view and on _Required's _AllLogs only, never roles/logging.viewer; on a project scope in that project, on a folder or organization scope in each project of log_projects)."
  type        = list(string)
  default     = ["supply_chain", "fleet", "governance", "secrets_inventory"]
  nullable    = false

  validation {
    condition     = alltrue([for group in var.feature_groups : contains(["supply_chain", "fleet", "governance", "secrets_inventory", "audit_log", "infraspace", "guest_inventory", "metrics", "logs"], group)])
    error_message = "feature_groups lists some of supply_chain, fleet, governance, secrets_inventory, audit_log, infraspace, guest_inventory, metrics and logs."
  }
}

variable "log_bucket_location" {
  description = "With the logs group: the location of the project's _Default log bucket (gcloud logging buckets list shows it). global unless your organisation stores logs in a region."
  type        = string
  default     = "global"
  nullable    = false

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{1,30}$", var.log_bucket_location))
    error_message = "log_bucket_location is a Google Cloud location, such as global or europe-west1."
  }
}

variable "display_name" {
  description = "Name Kubespace shows for the connection."
  type        = string
  default     = "Google Cloud folder"
}

variable "vpc_sc_perimeter" {
  description = "Optional. accessPolicies/<policy>/servicePerimeters/<name> of the perimeter around the scope. Adds an ingress rule that admits kubespace-reader only, to the read services only."
  type        = string
  default     = null

  validation {
    condition     = var.vpc_sc_perimeter == null || can(regex("^accessPolicies/[0-9]+/servicePerimeters/[A-Za-z0-9_]+$", var.vpc_sc_perimeter))
    error_message = "vpc_sc_perimeter is accessPolicies/<number>/servicePerimeters/<name>."
  }

  validation {
    condition     = var.vpc_sc_perimeter == null || var.org_subject != null
    error_message = "The ingress rule names kubespace-reader, so it needs a customer pool (org_subject)."
  }
}

variable "log_projects" {
  description = "SEC-977: with the logs group on a folder or organization scope, every project under it that Kubespace reads logs in, each with the location of its _Default log bucket (global unless your organisation stores logs in a region). Each gets the kubespace-logs view and the two view grants, in that project only; nothing log-related is granted on the folder or organization. List sub-folders' projects too: the module does not look them up. A project added later is added here (or through its Kubespace turn-on card). Empty on a project scope."
  type        = map(string)
  default     = {}
  nullable    = false

  validation {
    condition     = alltrue([for project, location in var.log_projects : can(regex("^[a-z][a-z0-9-]{4,28}[a-z0-9]$", project)) && can(regex("^[a-z][a-z0-9-]{1,30}$", location))])
    error_message = "log_projects maps a project ID to its _Default bucket's location, such as { \"acme-prod-1\" = \"global\" }."
  }

  validation {
    condition     = !contains(var.feature_groups, "logs") || var.scope_type == "project" || length(var.log_projects) > 0
    error_message = "The logs group on a folder or organization scope needs log_projects: the projects under it to create the log view in."
  }

  validation {
    condition     = length(var.log_projects) == 0 || (var.scope_type != "project" && contains(var.feature_groups, "logs"))
    error_message = "log_projects is for the logs group on a folder or organization scope; a project scope uses log_bucket_location."
  }
}

variable "billing_account_id" {
  description = "Optional (module 1.22): the Cloud Billing account the scope's projects bill to. Kubespace's reader then holds roles/billing.viewer on it, to read the account's currency, so a planned cluster's cost is in your currency. Needs a billing account administrator. Leave null and costs are list prices in US dollars."
  type        = string
  default     = null

  validation {
    condition     = var.billing_account_id == null || can(regex("^[0-9A-F]{6}-[0-9A-F]{6}-[0-9A-F]{6}$", var.billing_account_id))
    error_message = "billing_account_id is a billing account ID, such as 012345-6789AB-CDEF01."
  }
}
