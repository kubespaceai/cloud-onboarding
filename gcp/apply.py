#!/usr/bin/env python3
"""Kubespace keyless read-only access for Google Cloud: apply the blueprint from your setup code.

Runs under your own gcloud identity. Kubespace receives nothing from it: no key, no token, no
summary. The blueprint code from the Kubespace setup card names your scope and the Workload
Identity pool; the roles, the APIs and the VPC Service Controls rule are the ones below, the same
objects as the Terraform module in ``terraform/gcp`` (a test pins the two together):

- the APIs the token exchange needs, enabled in project P that holds the pool;
- a Workload Identity pool in P and a provider that accepts only your Kubespace org's Google subject;
- a ``kubespace-reader`` service account in P, which only that subject may impersonate;
- Kubespace's read roles for the reader on the scope (project, folder or organization);
- the APIs Kubespace's read calls use, enabled in the quota project;
- optionally, with ``--vpc-sc-perimeter``, an ingress rule that admits the reader only, to the read
  services only;
- optionally, with ``--billing-account`` (module 1.22's ``billing_account_id``), ``roles/billing.viewer`` for the
  reader on the Cloud Billing account, and the Cloud Billing API in the quota project, so Kubespace prices a
  planned cluster in your bill's currency. It needs a Billing Account Administrator on that account.

It reads first and prints what is missing, asks, then creates only that and prints each change.
Nothing is ever removed or replaced (a pool or provider you revoked is undeleted), and running it again
changes nothing.

Standard library only. Needs python3 (3.9 or later) and gcloud on PATH.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

BLUEPRINT = "kgb1"
# SEC-887 (ADR-045): a kgb2 code adds the optional feature groups chosen on the setup card, as letters.
# A kgb1 code is all four groups. An opt-in group (PRO-3577) is granted only by its letter in a kgb2 code.
BLUEPRINT_GROUPS = "kgb2"
# The read roles, as in terraform/gcp/main.tf: a folder or organization also gets roles/browser so
# Kubespace can list the projects under it.
READ_ROLES = (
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
)
SCOPE_ROLES = ("roles/browser",)
# The optional feature groups, as in terraform/gcp/main.tf: each one's roles and the APIs only they probe.
# The other roles are the core, always granted. The letter is the group's in a kgb2 code.
FEATURE_GROUPS = {
    "supply_chain": ("s", ("roles/artifactregistry.reader", "roles/binaryauthorization.policyViewer",
                           "roles/cloudbuild.builds.viewer", "roles/clouddeploy.viewer"),
                     ("artifactregistry.googleapis.com", "binaryauthorization.googleapis.com",
                      "cloudbuild.googleapis.com", "clouddeploy.googleapis.com")),
    "fleet": ("f", ("roles/gkehub.viewer",), ("gkehub.googleapis.com",)),
    "governance": ("g", ("roles/orgpolicy.policyViewer",), ("orgpolicy.googleapis.com",)),
    "secrets_inventory": ("i", ("roles/secretmanager.viewer",), ("secretmanager.googleapis.com",)),
}
# PRO-3577: the opt-in groups, as in terraform/gcp/main.tf. Off unless chosen: never in a kgb1 code, never in
# "all groups", and their roles and APIs are not in READ_ROLES or READ_APIS. Their letters follow the four.
OPT_IN_GROUPS = {
    "audit_log": ("a", ("roles/logging.viewer",), ("logging.googleapis.com",)),
    # PRO-3892: the InfraSpace read group. Kubespace's setup card ticks it by default and always names it.
    # roles/compute.viewer replaces roles/compute.networkViewer, which it contains.
    "infraspace": ("n", ("roles/browser", "roles/compute.viewer", "roles/dns.reader"), ("dns.googleapis.com",)),
    # PRO-3892: VM Manager's OS inventory, patch jobs and vulnerability reports.
    "guest_inventory": ("v", ("roles/osconfig.viewer",), ("osconfig.googleapis.com",)),
    # SEC-956 (ADR-045 amendment): Cloud Monitoring metric time series. Kubespace's setup card ticks it by default
    # and always names it. roles/monitoring.viewer reads metrics, never log entries.
    "metrics": ("m", ("roles/monitoring.viewer",), ("monitoring.googleapis.com",)),
    # SEC-965 (ADR-045 §2.5): platform and application logs, read only through two log views of a project scope.
    # Kubespace's setup card ticks it by default. It grants no project-wide role: roles/logging.viewAccessor is
    # bound with a condition on each view's resource name (LOG_VIEW_*), never roles/logging.viewer.
    "logs": ("l", (), ("logging.googleapis.com",)),
}
# PRO-3892: a core role an opt-in group's role contains, so the group grants that one in its place.
REPLACED_ROLES = {"infraspace": ("roles/compute.networkViewer",)}
# Enabled in the quota project, which Kubespace's read calls bill.
READ_APIS = (
    "artifactregistry.googleapis.com",
    "binaryauthorization.googleapis.com",
    "cloudasset.googleapis.com",
    "cloudbuild.googleapis.com",
    "clouddeploy.googleapis.com",
    "cloudresourcemanager.googleapis.com",
    "compute.googleapis.com",
    "container.googleapis.com",
    "gkehub.googleapis.com",
    "orgpolicy.googleapis.com",
    "secretmanager.googleapis.com",
    "serviceusage.googleapis.com",
)
# Enabled in P for the token exchange and the impersonation.
POOL_APIS = (
    "cloudresourcemanager.googleapis.com",
    "iam.googleapis.com",
    "iamcredentials.googleapis.com",
    "sts.googleapis.com",
)
# What the VPC Service Controls ingress rule admits the reader to.
VPC_SC_SERVICES = (
    "cloudasset.googleapis.com",
    "cloudresourcemanager.googleapis.com",
    "compute.googleapis.com",
    "container.googleapis.com",
    "iam.googleapis.com",
    "serviceusage.googleapis.com",
)
# SEC-965: the logs group's view on _Default, and the grant on it and on _Required's _AllLogs (admin activity audit
# logs). A view filter allows one level of AND/OR, so it is a denylist: data access audit logs and load balancer
# request logs never reach the view (ADR-045 §2.5 D1). As in terraform/gcp/main.tf (a test pins the two).
LOG_VIEW_ID = "kubespace-logs"
LOG_VIEW_FILTER = " AND ".join((
    'NOT LOG_ID("cloudaudit.googleapis.com/data_access")',
    'NOT LOG_ID("requests")',
    'NOT LOG_ID("loadbalancing.googleapis.com/external_regional_requests")',
    *(f'resource.type != "{t}"' for t in ("http_load_balancer", "http_external_regional_lb_rule",
                                          "internal_http_lb_rule", "l4_proxy_rule", "tcp_ssl_proxy_rule",
                                          "internal_network_lb_rule")),
))
LOG_VIEW_DESCRIPTION = "Kubespace log read: no data access audit logs, no load balancer request logs"
LOG_VIEW_ROLE = "roles/logging.viewAccessor"
LOG_DEFAULT_LOCATION = "global"
PROVIDER_ID = "kubespace-org"
READER_ACCOUNT_ID = "kubespace-reader"
ISSUER = "https://accounts.google.com"
MAPPING = {"google.subject": "assertion.sub"}
IMPERSONATION_ROLE = "roles/iam.workloadIdentityUser"
# PRO-4536: the optional billing step, as module 1.22's billing_account_id in terraform/gcp/main.tf (a test pins the
# two). The reader reads the account's currency (billingAccounts.get); the API is enabled in the quota project.
BILLING_ROLE = "roles/billing.viewer"
BILLING_API = "cloudbilling.googleapis.com"
# --billing-account with no ID: the quota project's billing account.
BILLING_OF_QUOTA_PROJECT = "quota-project"

_PROJECT = r"[a-z][a-z0-9-]{4,28}[a-z0-9]"
_CODE = re.compile(rf"({BLUEPRINT}|{BLUEPRINT_GROUPS})\.([pfo])\.([a-z0-9-]{{1,30}})\.(-|{_PROJECT})\."
                   rf"(-|{_PROJECT})\.([0-9]{{6,19}})\.([a-z0-9-]{{4,32}})\.([0-9]{{6,32}})(?:\.(-|s?f?g?i?a?n?v?m?l?))?"
                   r"(?:\.([a-z][a-z0-9-]{1,30}))?\.([0-9a-f]{6})\Z")
_PROJECT_ID = re.compile(_PROJECT + r"\Z")
_NUMERIC = re.compile(r"[0-9]{1,20}\Z")
_PERIMETER = re.compile(r"accessPolicies/([0-9]{1,20})/servicePerimeters/([A-Za-z0-9_]{1,50})\Z")
_BILLING_ACCOUNT = re.compile(r"[0-9A-F]{6}-[0-9A-F]{6}-[0-9A-F]{6}\Z")
_KIND = {"p": "project", "f": "folder", "o": "organization"}

Runner = Callable[[list[str]], tuple[int, str, str]]


# --- The blueprint code ---------------------------------------------------------------------

def checksum(body: str) -> str:
    return hashlib.sha256(body.encode()).hexdigest()[:6]


def decode(code: str) -> dict[str, Any]:
    """The blueprint the code names. Raises ValueError for anything that is not a well-formed code.

    ``kgb1.<p|f|o>.<scope id>.<quota project|->.<pool project|->.<pool project number>.<pool id>.<subject>.<check>``:
    ``-`` for the quota project means the scope's project; for the pool project, the quota project.
    A ``kgb2`` code adds ``.<groups>`` before the check: the letters of the feature groups chosen, in
    the order of :data:`FEATURE_GROUPS` then :data:`OPT_IN_GROUPS`, or ``-`` for the core roles only.
    Only a kgb2 code grants an opt-in group. SEC-965: with ``l`` (logs), a ``.<location>`` part may follow the
    letters: the location of the project's ``_Default`` bucket, when it is not ``global``.
    """
    match = _CODE.fullmatch(code.strip())
    if match is None:
        raise ValueError("this is not a Kubespace blueprint code: copy it again from the setup card")
    body, check = code.strip().rsplit(".", 1)
    if checksum(body) != check:
        raise ValueError("the blueprint code's checksum does not match: copy it again from the setup card")
    version, kind_letter, scope_id, quota, pool_project, number, pool_id, subject, letters, location, _ = \
        match.groups()
    if (version == BLUEPRINT_GROUPS) != (letters is not None) or letters == "":
        raise ValueError("this is not a Kubespace blueprint code: copy it again from the setup card")
    if location is not None and "l" not in letters:
        raise ValueError("this is not a Kubespace blueprint code: copy it again from the setup card")
    groups = [g for g, (letter, _, _) in FEATURE_GROUPS.items() if letters is None or letter in letters]
    left_out = [g for g in FEATURE_GROUPS if g not in groups]
    left_out_roles = {r for g in left_out for r in FEATURE_GROUPS[g][1]}
    left_out_apis = {a for g in left_out for a in FEATURE_GROUPS[g][2]}
    opt_in = [g for g, (letter, _, _) in OPT_IN_GROUPS.items() if letters is not None and letter in letters]
    groups += opt_in
    replaced = {r for g in opt_in for r in REPLACED_ROLES.get(g, ())}
    roles = [r for r in READ_ROLES if r not in left_out_roles | replaced]
    roles += [r for g in opt_in for r in OPT_IN_GROUPS[g][1] if r not in roles]
    opt_in_apis = [a for g in opt_in for a in OPT_IN_GROUPS[g][2]]
    kind = _KIND[kind_letter]
    if kind == "project":
        if not _PROJECT_ID.fullmatch(scope_id):
            raise ValueError("the code's project scope is not a project ID")
        quota = scope_id if quota == "-" else quota
    else:
        if not _NUMERIC.fullmatch(scope_id):
            raise ValueError(f"the code's {kind} scope is not a numeric ID")
        if quota == "-":
            raise ValueError("a folder or organization code names its quota project")
    pool_project = quota if pool_project == "-" else pool_project
    reader = f"{READER_ACCOUNT_ID}@{pool_project}.iam.gserviceaccount.com"
    logs = None
    if "logs" in opt_in:
        # SEC-977: on a folder or organization, the plan finds the projects under it (sub-folders too) and gives
        # each the same view and grants as a project scope. The code's location is the fallback for a project
        # whose buckets cannot be listed yet (its Cloud Logging API is off).
        logs = log_views(scope_id, location or LOG_DEFAULT_LOCATION) if kind == "project" else \
            {"scope": True, "location": location or LOG_DEFAULT_LOCATION}
    member = (f"principal://iam.googleapis.com/projects/{number}/locations/global/"
              f"workloadIdentityPools/{pool_id}/subject/{subject}")
    return {
        "blueprint": version,
        "feature_groups": groups,
        "scope": {"type": kind, "id": scope_id},
        "quota_project": quota,
        "pool": {"project_id": pool_project, "project_number": number, "pool_id": pool_id,
                 "provider_id": PROVIDER_ID, "issuer": ISSUER, "attribute_mapping": dict(MAPPING),
                 "attribute_condition": f"assertion.sub == '{subject}'"},
        "reader": reader,
        "impersonation_member": member,
        "roles": roles if kind == "project" else roles + [r for r in SCOPE_ROLES if r not in roles],
        "apis": {"pool_project": list(POOL_APIS),
                 "quota_project": [a for a in READ_APIS if a not in left_out_apis] + opt_in_apis},
        "vpc_sc": {"identity": f"serviceAccount:{reader}", "services": list(VPC_SC_SERVICES)},
        "logs": logs,
    }


def log_views(project: str, location: str) -> dict[str, Any]:
    """SEC-965: the logs group's view, and the two views the reader may read, each with its grant condition."""
    default = f"projects/{project}/locations/{location}/buckets/_Default"
    return {
        "project": project, "location": location, "bucket": default, "view_id": LOG_VIEW_ID,
        "filter": LOG_VIEW_FILTER,
        "grants": [
            {"view": f"{default}/views/{LOG_VIEW_ID}", "title": "kubespace-logs"},
            {"view": f"projects/{project}/locations/{location}/buckets/_Required/views/_AllLogs",
             "title": "kubespace-audit-activity"},
        ],
    }


def log_condition(view: str) -> str:
    return f'resource.name == "{view}"'


def encode(scope_type: str, scope_id: str, quota: str, pool_project: str, number: str, pool_id: str,
           subject: str, feature_groups: list[str] | None = None, log_location: str | None = None) -> str:
    """The code for a blueprint; Kubespace builds the same string (tests pin both sides).

    ``feature_groups`` None or all four is a kgb1 code, as before; any other choice, including an
    opt-in group, is a kgb2 code.
    """
    letter = {v: k for k, v in _KIND.items()}[scope_type]
    quota_part = "-" if scope_type == "project" and quota == scope_id else quota
    pool_part = "-" if pool_project == quota else pool_project
    parts = [BLUEPRINT, letter, scope_id, quota_part, pool_part, number, pool_id, subject]
    if feature_groups is not None and set(feature_groups) != set(FEATURE_GROUPS):
        every = {**FEATURE_GROUPS, **OPT_IN_GROUPS}
        unknown = set(feature_groups) - set(every)
        if unknown:
            raise ValueError(f"unknown feature groups: {', '.join(sorted(unknown))}")
        parts[0] = BLUEPRINT_GROUPS
        parts.append("".join(every[g][0] for g in every if g in feature_groups) or "-")
        if "logs" in feature_groups and log_location not in (None, LOG_DEFAULT_LOCATION):
            parts.append(log_location)
    body = ".".join(parts)
    return f"{body}.{checksum(body)}"


# --- gcloud ---------------------------------------------------------------------------------

class GcloudError(Exception):
    def __init__(self, args: list[str], reason: str, stderr: str, retried: bool = False) -> None:
        super().__init__(reason)
        self.args_ = args
        self.reason = reason
        self.stderr = stderr
        self.retried = retried  # The step was retried while IAM caught up, and still failed.


def classify(stderr: str) -> str:
    text = stderr.lower()
    if "already_exists" in text or "already exists" in text:
        return "already_exists"
    if "vpc_service_controls" in text or "vpc service controls" in text:
        return "vpc_sc_blocked"
    if "service_disabled" in text or "has not been used in project" in text or "it is disabled" in text:
        return "api_not_enabled"
    if "permission_denied" in text or "does not have" in text or "forbidden" in text or "403" in text:
        return "permission_denied"
    if "not_found" in text or "not found" in text or "does not exist" in text or "404" in text:
        return "not_found"
    return "error"


def gcloud(args: list[str]) -> tuple[int, str, str]:
    done = subprocess.run(["gcloud", *args, "--format=json", "--quiet"], capture_output=True, text=True, check=False)
    return done.returncode, done.stdout, done.stderr


class Cloud:
    def __init__(self, run: Runner) -> None:
        self.run = run

    def read(self, *args: str) -> Any:
        """The JSON gcloud prints, or None when the object does not exist (or its API is still off)."""
        code, out, err = self.run(list(args))
        if code != 0:
            reason = classify(err)
            if reason in ("not_found", "api_not_enabled"):
                return None
            raise GcloudError(list(args), reason, err)
        try:
            return json.loads(out or "null")
        except ValueError:
            raise GcloudError(list(args), "error", "gcloud printed something that is not JSON") from None


# --- The plan -------------------------------------------------------------------------------

@dataclass
class Change:
    what: str
    args: list[str]
    file: str | None = None  # Content for the one argument that names a file ({file}).
    after_account_create: bool = False  # Follows creating the service account: IAM takes a while to see it.
    # A deleted pool or provider is kept for 30 days and still owns its id, so a create answers ALREADY_EXISTS
    # (and a describe may answer NOT_FOUND). ``undelete`` is tried when the create says it exists; ``then`` runs
    # once it is back, to set it to the blueprint. ``undeleted`` names the object a restore brought back.
    undelete: list[str] | None = None
    then: list[list[str]] = field(default_factory=list)
    undeleted: str | None = None

    def command(self, path: str = "FILE") -> list[str]:
        return [a.replace("{file}", path) for a in self.args]


# Waits between tries of a step that follows creating the service account: a minute in all.
CATCH_UP_DELAYS = (5, 10, 15, 15, 15)
CATCH_UP_REASONS = ("not_found", "permission_denied")


@dataclass
class Plan:
    changes: list[Change] = field(default_factory=list)
    unchanged: list[str] = field(default_factory=list)


def _enabled(cloud: Cloud, project: str) -> set[str] | None:
    listed = cloud.read("services", "list", "--enabled", f"--project={project}")
    if listed is None:
        return None
    return {s.get("config", {}).get("name", "") for s in listed if isinstance(s, dict)}


def _plan_apis(cloud: Cloud, plan: Plan, project: str, apis: list[str], planned: set[tuple[str, str]]) -> None:
    """Each API once per project: P and the quota project are often the same project."""
    apis = [a for a in apis if (project, a) not in planned]
    if not apis:
        return
    planned.update((project, a) for a in apis)
    enabled = _enabled(cloud, project) or set()
    missing = [a for a in apis if a not in enabled]
    plan.unchanged.extend(f"API {a} in {project}" for a in apis if a in enabled)
    if missing:
        plan.changes.append(Change(f"enable {', '.join(missing)} in {project}",
                                   ["services", "enable", *missing, f"--project={project}"]))


def _has(policy: Any, role: str, member: str) -> bool:
    """An unconditional binding of *role* that names *member*. A conditional one does not count."""
    for binding in (policy or {}).get("bindings", []) or []:
        if binding.get("role") == role and not binding.get("condition") and member in binding.get("members", []):
            return True
    return False


def _scope_group(kind: str) -> list[str]:
    return {"project": ["projects"], "folder": ["resource-manager", "folders"],
            "organization": ["organizations"]}[kind]


def _ingress_rule(bp: dict[str, Any]) -> dict[str, Any]:
    return {
        "title": "kubespace-read",
        "ingressFrom": {"identities": [bp["vpc_sc"]["identity"]], "sources": [{"accessLevel": "*"}]},
        "ingressTo": {"resources": ["*"], "operations": [
            {"serviceName": s, "methodSelectors": [{"method": "*"}]} for s in bp["vpc_sc"]["services"]]},
    }


def _admits(rule: dict[str, Any], identity: str, services: list[str]) -> bool:
    source = rule.get("ingressFrom", {})
    target = rule.get("ingressTo", {})
    named = {op.get("serviceName") for op in target.get("operations", []) or []}
    return identity in (source.get("identities") or []) and set(services) <= named \
        and "*" in (target.get("resources") or [])


def _read_account(cloud: Cloud, reader: str, project: str) -> Any:
    """The reader's description, or None when it does not exist.

    Google answers a describe of a service account that does not exist with PERMISSION_DENIED "(or it may not
    exist)", the same words as a real denial. Listing the project's accounts tells them apart: a list that works
    and omits the reader means it does not exist yet; one that names it, or that is denied too, is a real denial.
    """
    try:
        return cloud.read("iam", "service-accounts", "describe", reader, f"--project={project}")
    except GcloudError as failed:
        if failed.reason != "permission_denied" or "may not exist" not in failed.stderr.lower():
            raise
        listed = cloud.read("iam", "service-accounts", "list", f"--project={project}")  # A denial raises as before.
        if any(isinstance(a, dict) and a.get("email") == reader for a in listed or []):
            raise failed from None
        return None


def plan(bp: dict[str, Any], cloud: Cloud, perimeter: str | None = None, billing_account: str | None = None) -> Plan:
    """What already matches and what is missing. Reads only."""
    result = Plan()
    pool, reader = bp["pool"], bp["reader"]
    p, pool_id = pool["project_id"], pool["pool_id"]
    seen: set[tuple[str, str]] = set()
    _plan_apis(cloud, result, p, bp["apis"]["pool_project"], seen)
    where = [f"--project={p}", "--location=global"]

    found = cloud.read("iam", "workload-identity-pools", "describe", pool_id, *where)
    if found is None:
        result.changes.append(Change(f"create Workload Identity pool {pool_id} in {p}",
                                     ["iam", "workload-identity-pools", "create", pool_id, *where,
                                      "--display-name=Kubespace"],
                                     undelete=["iam", "workload-identity-pools", "undelete", pool_id, *where],
                                     undeleted=f"Workload Identity pool {pool_id} in {p}"))
    elif found.get("state") == "DELETED":
        result.changes.append(Change(f"restore deleted Workload Identity pool {pool_id} in {p}",
                                     ["iam", "workload-identity-pools", "undelete", pool_id, *where],
                                     undeleted=f"Workload Identity pool {pool_id} in {p}"))
    else:
        result.unchanged.append(f"Workload Identity pool {pool_id} in {p}")

    trust = [f"--issuer-uri={pool['issuer']}", "--attribute-mapping=google.subject=assertion.sub",
             f"--attribute-condition={pool['attribute_condition']}"]
    provider_args = [pool["provider_id"], *where, f"--workload-identity-pool={pool_id}"]
    found_provider = None if found is None else \
        cloud.read("iam", "workload-identity-pools", "providers", "describe", *provider_args)
    update = ["iam", "workload-identity-pools", "providers", "update-oidc", *provider_args, *trust]
    if found_provider is None:
        # Not found may be a provider deleted with its pool: its id is still taken, so the create says it exists.
        # Restore it, then set it to the trust the blueprint names.
        result.changes.append(Change(f"create provider {pool['provider_id']} that accepts only your Kubespace org",
                                     ["iam", "workload-identity-pools", "providers", "create-oidc", *provider_args,
                                      "--display-name=Kubespace org", *trust],
                                     undelete=["iam", "workload-identity-pools", "providers", "undelete",
                                               *provider_args],
                                     then=[update], undeleted=f"provider {pool['provider_id']}"))
    else:
        deleted = found_provider.get("state") == "DELETED"
        if deleted:
            result.changes.append(Change(f"restore deleted provider {pool['provider_id']}",
                                         ["iam", "workload-identity-pools", "providers", "undelete",
                                          *provider_args], undeleted=f"provider {pool['provider_id']}"))
        matches = (found_provider.get("attributeCondition") == pool["attribute_condition"]
                   and found_provider.get("attributeMapping") == pool["attribute_mapping"]
                   and (found_provider.get("oidc") or {}).get("issuerUri") == pool["issuer"])
        if matches and not deleted:
            result.unchanged.append(f"provider {pool['provider_id']} (accepts only your Kubespace org)")
        elif not matches:
            result.changes.append(Change(f"set provider {pool['provider_id']} to accept only your Kubespace org",
                                         update))

    account = _read_account(cloud, reader, p)
    if account is None:
        result.changes.append(Change(f"create service account {reader}",
                                     ["iam", "service-accounts", "create", READER_ACCOUNT_ID, f"--project={p}",
                                      "--display-name=Kubespace reader",
                                      "--description=Read-only access for Kubespace. Only your Kubespace org's "
                                      "subject may impersonate it."]))
    else:
        result.unchanged.append(f"service account {reader}")
        if account.get("disabled"):
            result.changes.append(Change(f"enable service account {reader}",
                                         ["iam", "service-accounts", "enable", reader, f"--project={p}"]))
    sa_policy = None if account is None else cloud.read("iam", "service-accounts", "get-iam-policy", reader,
                                                        f"--project={p}")
    if _has(sa_policy, IMPERSONATION_ROLE, bp["impersonation_member"]):
        result.unchanged.append(f"{IMPERSONATION_ROLE} on {reader} for your Kubespace org only")
    else:
        result.changes.append(Change(f"let only your Kubespace org impersonate {reader}",
                                     ["iam", "service-accounts", "add-iam-policy-binding", reader, f"--project={p}",
                                      f"--role={IMPERSONATION_ROLE}", f"--member={bp['impersonation_member']}"],
                                     after_account_create=account is None))

    kind, scope_id = bp["scope"]["type"], bp["scope"]["id"]
    group = _scope_group(kind)
    member = f"serviceAccount:{reader}"
    policy = cloud.read(*group, "get-iam-policy", scope_id)
    if policy is None:
        raise GcloudError([*group, "get-iam-policy", scope_id], "not_found", f"{kind} {scope_id} was not found")
    for role in bp["roles"]:
        if _has(policy, role, member):
            result.unchanged.append(f"{role} on {kind} {scope_id}")
        else:
            result.changes.append(Change(f"grant {role} on {kind} {scope_id} to {reader}",
                                         [*group, "add-iam-policy-binding", scope_id, f"--member={member}",
                                          f"--role={role}", "--condition=None"],
                                         after_account_create=account is None))

    _plan_apis(cloud, result, bp["quota_project"], bp["apis"]["quota_project"], seen)
    if bp.get("logs") and kind == "project":
        _plan_logs(bp, bp["logs"], cloud, result, policy, member, seen, account is None)
    elif bp.get("logs"):
        for project in scope_projects(cloud, kind, scope_id):
            project_policy = cloud.read("projects", "get-iam-policy", project)
            logs = log_views(project, _log_location(cloud, project, bp["logs"]["location"]))
            _plan_logs(bp, logs, cloud, result, project_policy, member, seen, account is None)

    if perimeter:
        _plan_perimeter(bp, cloud, result, perimeter)
    if billing_account:
        _plan_billing(bp, cloud, result, billing_account, seen, account is None)
    return result


def billing_account_of(cloud: Cloud, project: str) -> str:
    """The ID of the Cloud Billing account *project* bills to. Raises when it has none."""
    found = cloud.read("billing", "projects", "describe", project) or {}
    name = str(found.get("billingAccountName") or "")
    account = name.removeprefix("billingAccounts/")
    if not found.get("billingEnabled") or not _BILLING_ACCOUNT.fullmatch(account):
        raise GcloudError(["billing", "projects", "describe", project], "no_billing_account",
                          f"project {project} has no billing account")
    return account


def _plan_billing(bp: dict[str, Any], cloud: Cloud, result: Plan, billing_account: str,
                  planned: set[tuple[str, str]], new_account: bool) -> None:
    """PRO-4536: roles/billing.viewer for the reader on the billing account, and the Cloud Billing API in the quota
    project, so Kubespace reads the account's currency. Nothing else on the account changes."""
    account = billing_account_of(cloud, bp["quota_project"]) if billing_account == BILLING_OF_QUOTA_PROJECT \
        else billing_account
    _plan_apis(cloud, result, bp["quota_project"], [BILLING_API], planned)
    member = f"serviceAccount:{bp['reader']}"
    policy = cloud.read("billing", "accounts", "get-iam-policy", account)
    if _has(policy, BILLING_ROLE, member):
        result.unchanged.append(f"{BILLING_ROLE} on billing account {account}")
        return
    result.changes.append(Change(f"grant {BILLING_ROLE} on billing account {account} to {bp['reader']}",
                                 ["billing", "accounts", "add-iam-policy-binding", account, f"--member={member}",
                                  f"--role={BILLING_ROLE}"], after_account_create=new_account))


def _has_conditional(policy: Any, role: str, member: str, expression: str) -> bool:
    """A binding of *role* for *member* whose condition is exactly *expression*."""
    for binding in (policy or {}).get("bindings", []) or []:
        condition = binding.get("condition") or {}
        if binding.get("role") == role and condition.get("expression") == expression \
                and member in binding.get("members", []):
            return True
    return False


def scope_projects(cloud: Cloud, kind: str, scope_id: str) -> list[str]:
    """SEC-977: the active projects under a folder or organization, sub-folders included, sorted."""
    projects: set[str] = set()
    parents, walked = [(kind, scope_id)], set()
    while parents:
        parent = parents.pop(0)
        if parent in walked:
            continue
        walked.add(parent)
        parent_type, parent_id = parent
        listed = cloud.read("projects", "list",
                            f"--filter=parent.type={parent_type} AND parent.id={parent_id} AND lifecycleState=ACTIVE")
        projects.update(p["projectId"] for p in listed or [] if isinstance(p, dict) and p.get("projectId"))
        folders = cloud.read("resource-manager", "folders", "list", f"--{parent_type}={parent_id}")
        for folder in folders or []:
            if not isinstance(folder, dict):
                continue
            state = folder.get("lifecycleState") or folder.get("state") or "ACTIVE"
            if state == "ACTIVE" and str(folder.get("name", "")).startswith("folders/"):
                parents.append(("folder", folder["name"].split("/", 1)[1]))
    return sorted(projects)


_DEFAULT_BUCKET = re.compile(r"/locations/([a-z][a-z0-9-]{1,30})/buckets/_Default\Z")


def _log_location(cloud: Cloud, project: str, fallback: str) -> str:
    """SEC-977: where *project*'s _Default bucket is; *fallback* when its buckets cannot be listed yet."""
    for bucket in cloud.read("logging", "buckets", "list", f"--project={project}") or []:
        found = _DEFAULT_BUCKET.search(str(bucket.get("name", ""))) if isinstance(bucket, dict) else None
        if found:
            return found.group(1)
    return fallback


def _plan_logs(bp: dict[str, Any], logs: dict[str, Any], cloud: Cloud, result: Plan, policy: Any, member: str,
               seen: set[tuple[str, str]], new_account: bool) -> None:
    """SEC-965: the kubespace-logs view on _Default, then roles/logging.viewAccessor on it and on _AllLogs only.

    SEC-977: *logs* is one project's (:func:`log_views`), and *policy* that project's IAM policy.
    """
    project, location = logs["project"], logs["location"]
    _plan_apis(cloud, result, project, ["logging.googleapis.com"], seen)
    where = ["--bucket=_Default", f"--location={location}", f"--project={project}"]
    view = cloud.read("logging", "views", "describe", logs["view_id"], *where)
    if view is None:
        if any("logging.googleapis.com" in c.args and f"--project={project}" in c.args for c in result.changes):
            bucket = {}  # The API is off: the bucket cannot be read yet, and Google always creates _Default.
        else:
            bucket = cloud.read("logging", "buckets", "describe", "_Default", f"--location={location}",
                                f"--project={project}")
        if bucket is None:
            raise GcloudError(["logging", "buckets", "describe", "_Default", f"--location={location}"],
                              "log_bucket_location",
                              f"the _Default log bucket of {project} is not in {location}")
        result.changes.append(Change(f"create log view {logs['view_id']} on _Default in {project} (no data access "
                                     "audit logs, no load balancer request logs)",
                                     ["logging", "views", "create", logs["view_id"], *where,
                                      f"--log-filter={logs['filter']}", f"--description={LOG_VIEW_DESCRIPTION}"]))
    elif view.get("filter") != logs["filter"]:
        result.changes.append(Change(f"set log view {logs['view_id']} to the Kubespace filter",
                                     ["logging", "views", "update", logs["view_id"], *where,
                                      f"--log-filter={logs['filter']}"]))
    else:
        result.unchanged.append(f"log view {logs['view_id']} on _Default in {project}")
    for grant in logs["grants"]:
        expression = log_condition(grant["view"])
        name = grant["view"].split("/buckets/", 1)[1]
        if _has_conditional(policy, LOG_VIEW_ROLE, member, expression):
            result.unchanged.append(f"{LOG_VIEW_ROLE} on log view {name}")
        else:
            result.changes.append(Change(f"grant {LOG_VIEW_ROLE} on log view {name} only to {bp['reader']}",
                                         ["projects", "add-iam-policy-binding", project, f"--member={member}",
                                          f"--role={LOG_VIEW_ROLE}",
                                          f"--condition=expression={expression},title={grant['title']}"],
                                         after_account_create=new_account))


def _plan_perimeter(bp: dict[str, Any], cloud: Cloud, result: Plan, perimeter: str) -> None:
    """Add the ingress rule to the perimeter's enforced config, keeping every rule it already has."""
    match = _PERIMETER.fullmatch(perimeter)
    if match is None:
        raise ValueError("--vpc-sc-perimeter is accessPolicies/<number>/servicePerimeters/<name>")
    policy_id, name = match.groups()
    found = cloud.read("access-context-manager", "perimeters", "describe", name, f"--policy={policy_id}")
    if found is None:
        raise GcloudError(["access-context-manager", "perimeters", "describe", name], "not_found",
                          f"perimeter {perimeter} was not found")
    existing = list((found.get("status") or {}).get("ingressPolicies") or [])
    identity, services = bp["vpc_sc"]["identity"], bp["vpc_sc"]["services"]
    if any(_admits(rule, identity, services) for rule in existing):
        result.unchanged.append(f"VPC Service Controls ingress rule for {bp['reader']} in {name}")
        return
    rules = json.dumps([*existing, _ingress_rule(bp)], indent=2)
    result.changes.append(Change(
        f"add ingress rule kubespace-read for {bp['reader']} to perimeter {name} "
        f"(keeps its {len(existing)} existing rule{'s' if len(existing) != 1 else ''})",
        ["access-context-manager", "perimeters", "update", name, f"--policy={policy_id}",
         "--set-ingress-policies={file}"], file=rules))


# --- Applying -------------------------------------------------------------------------------

def apply(changes: list[Change], run: Runner, out: Any, sleep: Callable[[float], None] = time.sleep) -> int:
    """Make each change in order and print it. Returns how many changed; raises on the first failure."""
    made = 0
    for change in changes:
        path = None
        try:
            if change.file is not None:
                handle, path = tempfile.mkstemp(prefix="kubespace-", suffix=".json")
                with os.fdopen(handle, "w") as written:
                    written.write(change.file)
            args = change.command(path or "")
            delays = iter(CATCH_UP_DELAYS if change.after_account_create else ())
            retried = False
            while True:
                code, _, err = run(args)
                reason = classify(err) if code else None
                delay = next(delays, None) if reason in CATCH_UP_REASONS else None
                if delay is None:
                    break
                retried = True
                sleep(delay)  # IAM takes a while to see a service account created seconds ago.
        finally:
            if path:
                os.unlink(path)
        if reason == "already_exists" and change.undelete and _restore(change, run, out):
            made += 1
            continue
        if reason == "already_exists":
            print(f"  exists     {change.what}", file=out)
            continue
        if code != 0:
            raise GcloudError(args, reason or "error", err, retried)
        made += 1
        if "undelete" in args and change.undeleted:
            print(f"  undeleted  {change.undeleted}", file=out)
        else:
            print(f"  done       {change.what}", file=out)
    return made


def _restore(change: Change, run: Runner, out: Any) -> bool:
    """The create found the id taken: undelete the object, then run ``then``. False when it is not deleted."""
    assert change.undelete is not None
    code, _, err = run(change.undelete)
    if code != 0:
        reason = classify(err)
        if reason in ("permission_denied", "vpc_sc_blocked", "api_not_enabled"):
            raise GcloudError(change.undelete, reason, err)
        return False  # It is not deleted: it exists, as the create said.
    print(f"  undeleted  {change.undeleted}", file=out)
    for args in change.then:
        code, _, err = run(args)
        if code != 0:
            raise GcloudError(args, classify(err), err)
    return True


TTY = "/dev/tty"


def ask(prompt: str) -> str | None:
    """The answer typed at the terminal, or None when there is no terminal to ask."""
    try:
        with open(TTY, "rb+", buffering=0) as tty:
            tty.write(prompt.encode("utf-8"))
            return tty.readline().decode("utf-8", "replace").strip()
    except OSError:
        return None


_HELP = {
    "permission_denied": "Your account may not do this. You need, on the scope and on project P: Service Usage "
                         "Admin, Workload Identity Pool Admin, Service Account Admin and the IAM admin role of "
                         "the scope (Project IAM Admin, Folder IAM Admin or Organization Administrator); for a "
                         "perimeter, Access Context Manager Editor; for --billing-account, Billing Account "
                         "Administrator on that account. Without --billing-account, Kubespace still connects and "
                         "prices planned clusters at list prices in US dollars.",
    "no_billing_account": "The quota project bills to no Cloud Billing account. Pass the account's ID: "
                          "--billing-account 012345-6789AB-CDEF01, or leave the option out.",
    "vpc_sc_blocked": "A VPC Service Controls perimeter refused Cloud Shell, which is outside every perimeter. "
                      "Run this from a host inside the perimeter's access level, or use the Terraform route.",
    "not_found": "Check the scope and project on the Kubespace setup card.",
    "log_bucket_location": "Your project's _Default log bucket is in another location. Set its location on the "
                           "Kubespace setup card (gcloud logging buckets list shows it), copy the new code and run "
                           "this again.",
}


def _describe(bp: dict[str, Any], perimeter: str | None, out: Any, billing_account: str | None = None) -> None:
    pool = bp["pool"]
    print("Blueprint from your Kubespace setup code:", file=out)
    print(f"  scope              {bp['scope']['type']} {bp['scope']['id']}", file=out)
    print(f"  pool project (P)   {pool['project_id']} ({pool['project_number']})", file=out)
    print(f"  pool / provider    {pool['pool_id']} / {pool['provider_id']}", file=out)
    print(f"  accepts only       {pool['attribute_condition']}", file=out)
    print(f"  reader             {bp['reader']}", file=out)
    print(f"  read roles         {len(bp['roles'])} on the scope", file=out)
    left_out = [g for g in FEATURE_GROUPS if g not in bp["feature_groups"]]
    print(f"  feature groups     {', '.join(bp['feature_groups']) or 'none, core roles only'}"
          + (f" (left out: {', '.join(left_out)})" if left_out else ""), file=out)
    if (bp.get("logs") or {}).get("scope"):
        print(f"  log views          {LOG_VIEW_ID} on _Default and _AllLogs on _Required, in each project under the "
              f"{bp['scope']['type']}", file=out)
    elif bp.get("logs"):
        print(f"  log views          {LOG_VIEW_ID} on _Default and _AllLogs on _Required ({bp['logs']['location']})",
              file=out)
    print(f"  quota project      {bp['quota_project']}", file=out)
    print(f"  VPC-SC perimeter   {perimeter or 'none (add --vpc-sc-perimeter if one surrounds the scope)'}", file=out)
    billing = ("the quota project's" if billing_account == BILLING_OF_QUOTA_PROJECT else billing_account) \
        if billing_account else None
    print(f"  billing account    {billing} ({BILLING_ROLE}: costs in your bill's currency)" if billing else
          "  billing account    none: costs are list prices in US dollars (a Billing Account Administrator adds "
          "--billing-account for your currency)", file=out)
    print("", file=out)


def main(argv: list[str] | None = None, run: Runner = gcloud, answer: Callable[[str], str | None] = ask,
         out: Any = None, sleep: Callable[[float], None] = time.sleep) -> int:
    out = out or sys.stdout
    parser = argparse.ArgumentParser(description="Apply Kubespace's keyless read-only access from a blueprint code.")
    parser.add_argument("--code", required=True, help="the blueprint code on your Kubespace setup card (kgb1....)")
    parser.add_argument("--vpc-sc-perimeter", help="accessPolicies/<number>/servicePerimeters/<name> around the scope")
    parser.add_argument("--billing-account", nargs="?", const=BILLING_OF_QUOTA_PROJECT, metavar="ID",
                        help="grant the reader roles/billing.viewer on this Cloud Billing account (alone: the quota "
                             "project's), so costs are in your bill's currency; needs Billing Account Administrator")
    parser.add_argument("--dry-run", action="store_true", help="print what would change, with the commands; change nothing")
    parser.add_argument("--yes", action="store_true", help="apply without asking")
    args = parser.parse_args(argv)
    try:
        bp = decode(args.code)
        if args.vpc_sc_perimeter and not _PERIMETER.fullmatch(args.vpc_sc_perimeter):
            raise ValueError("--vpc-sc-perimeter is accessPolicies/<number>/servicePerimeters/<name>")
        if args.billing_account not in (None, BILLING_OF_QUOTA_PROJECT) \
                and not _BILLING_ACCOUNT.fullmatch(args.billing_account):
            raise ValueError("--billing-account is a billing account ID, such as 012345-6789AB-CDEF01")
    except ValueError as bad:
        print(f"Refusing: {bad}. Nothing was changed.", file=out)
        return 2
    _describe(bp, args.vpc_sc_perimeter, out, args.billing_account)
    cloud = Cloud(run)
    print("Checking what already exists (read-only)...", file=out)
    try:
        result = plan(bp, cloud, args.vpc_sc_perimeter, args.billing_account)
    except GcloudError as failed:
        print(f"Could not read: gcloud {shlex.join(failed.args_)} ({failed.reason}).", file=out)
        print(_HELP.get(failed.reason, failed.stderr.strip()[:300]), file=out)
        print("Nothing was changed.", file=out)
        return 4
    for line in result.unchanged:
        print(f"  unchanged  {line}", file=out)
    if not result.changes:
        print(f"\nNothing to change: all {len(result.unchanged)} objects already match the blueprint.", file=out)
        print("Back in Kubespace, verify the connection.", file=out)
        return 0
    for change in result.changes:
        print(f"  to do      {change.what}", file=out)
    if args.dry_run:
        print("\nDry run: nothing was changed. These are the commands it would run:", file=out)
        for change in result.changes:
            print("  gcloud " + shlex.join(change.command()), file=out)
            if change.file is not None:
                print("  # FILE holds the perimeter's ingress rules with kubespace-read added:", file=out)
                print("\n".join("  # " + line for line in change.file.splitlines()), file=out)
        return 0
    if not args.yes:
        reply = answer(f"\nMake these {len(result.changes)} changes? Type yes to apply: ")
        if reply is None:
            print("\nNo terminal to ask on, so nothing was changed. Run it again in an interactive shell, "
                  "or add --yes.", file=out)
            return 3
        if reply.lower() != "yes":
            print("Nothing was changed.", file=out)
            return 1
    print("Applying...", file=out)
    try:
        made = apply(result.changes, run, out, sleep)
    except GcloudError as failed:
        print(f"Stopped: gcloud {shlex.join(failed.args_)} failed ({failed.reason}).", file=out)
        if failed.retried and failed.reason == "permission_denied":
            print("It was retried for a minute: IAM may not have caught up yet with the service account created "
                  "just before. Wait a few minutes and run it again. If it still stops, the cause is a missing role:",
                  file=out)
        print(_HELP.get(failed.reason, failed.stderr.strip()[:300]), file=out)
        print("The changes printed above as done stay. Fix the cause and run it again: it picks up from here.",
              file=out)
        return 4
    print(f"\nMade {made} change{'s' if made != 1 else ''}; {len(result.unchanged)} already matched. "
          "Running it again changes nothing.", file=out)
    print("Back in Kubespace, verify the connection.", file=out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
