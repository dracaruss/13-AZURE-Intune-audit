#!/usr/bin/env python3
"""intune_audit.py — Intune device and policy audit for cloud security assessments.

Sections
  1  Intune Role Assignments
  2  Device Inventory and Health
  3  Compliance Policy Coverage
  4  Compliance and Conditional Access Integration
  5  Script and Remediation Deployment
  6  Application Deployment Scope

Requires: az login (Global Reader or Intune Reader + CA read access).
If az rest cannot reach Intune endpoints (common — its token lacks Intune
scopes), the tool automatically switches to device-code auth so you log in
via browser and get a token with full Graph scopes.  Your existing az login
session is not affected.
"""

VERSION = "1.1.0"

import argparse, csv, json, os, subprocess, sys, time
import urllib.request, urllib.parse, urllib.error
from collections import namedtuple
from datetime import datetime, timezone, timedelta

# ── colours ──────────────────────────────────────────────────────────────
RST = "\033[0m"; BLD = "\033[1m"; RED = "\033[91m"; GRN = "\033[92m"
YEL = "\033[93m"; BLU = "\033[94m"; CYN = "\033[96m"; WHT = "\033[97m"
ORG = "\033[38;5;208m"

Finding = namedtuple("Finding",
    "section severity title description evidence remediation affected")

verbose = False
STALE_DAYS = 30

# ── device-code auth ────────────────────────────────────────────────────
_GRAPH_CLIENT = "14d82eec-204b-4c2f-b7e8-296a70dab67e"   # MS Graph PowerShell
_GRAPH_SCOPES = ("DeviceManagementConfiguration.Read.All "
                 "DeviceManagementApps.Read.All "
                 "DeviceManagementRBAC.Read.All "
                 "DeviceManagementManagedDevices.Read.All "
                 "DeviceManagementServiceConfig.Read.All "
                 "Policy.Read.All Directory.Read.All")
_access_token = None

FINDING_TITLES = {
    (1,"CRITICAL"): "Unrestricted Intune Administrator Assignment",
    (1,"HIGH"):     "Overly Broad Intune Role Assignment",
    (1,"MEDIUM"):   "Intune Role Assignments Without Scope Restrictions",
    (1,"LOW"):      "Intune RBAC Role Inventory",
    (1,"INFO"):     "Intune Role Configuration Reviewed",
    (2,"CRITICAL"): "End-of-Life Systems With Active Enrollment",
    (2,"HIGH"):     "Unsupported Operating Systems on Managed Devices",
    (2,"MEDIUM"):   "Stale or Noncompliant Managed Devices",
    (2,"LOW"):      "Device Inventory Summary",
    (2,"INFO"):     "Device Inventory Reviewed",
    (3,"CRITICAL"): "No Compliance Policies Deployed",
    (3,"HIGH"):     "Devices Without Compliance Policy Marked Compliant",
    (3,"MEDIUM"):   "Compliance Policy Coverage Gaps",
    (3,"LOW"):      "Compliance Policy Configuration Summary",
    (3,"INFO"):     "Compliance Configuration Reviewed",
    (4,"CRITICAL"): "Conditional Access Compliance Bypass via Unmanaged Devices",
    (4,"HIGH"):     "Conditional Access Compliance Enforcement Gap",
    (4,"MEDIUM"):   "Limited Conditional Access Device Compliance Coverage",
    (4,"LOW"):      "CA and Compliance Integration Summary",
    (4,"INFO"):     "CA Compliance Integration Reviewed",
    (5,"CRITICAL"): "Script Deployment Targeting All Managed Devices",
    (5,"HIGH"):     "Broad Script or Remediation Deployment",
    (5,"MEDIUM"):   "Unsigned Script Deployment to Endpoints",
    (5,"LOW"):      "Script and Remediation Deployment Inventory",
    (5,"INFO"):     "Script Deployment Reviewed",
    (6,"CRITICAL"): "Required Application Install Across All Devices",
    (6,"HIGH"):     "Broad Win32 Application Deployment",
    (6,"MEDIUM"):   "Application Deployment Scope Review",
    (6,"LOW"):      "Application Deployment Inventory",
    (6,"INFO"):     "Application Deployment Reviewed",
}

def _ft(section, severity):
    return FINDING_TITLES.get((section, severity), f"Section {section} {severity} Finding")

# ── helpers ──────────────────────────────────────────────────────────────

def run(cmd):
    try:
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=120)
        return r.stdout.strip(), r.stderr.strip(), r.returncode
    except subprocess.TimeoutExpired:
        return "", "timeout", 1

def graph(url, label=""):
    full = url if url.startswith("http") else f"https://graph.microsoft.com/v1.0/{url}"
    if verbose:
        print(f"  {WHT}API: {full}{RST}")
    if _access_token:
        return _graph_http(full, label)
    return _graph_azrest(full, label)

def _graph_http(full, label):
    req = urllib.request.Request(full)
    req.add_header("Authorization", f"Bearer {_access_token}")
    try:
        resp = urllib.request.urlopen(req, timeout=120)
        return json.loads(resp.read())
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", errors="replace")
        if e.code in (401, 403):
            print(f"  {WHT}Access denied: {label or full}{RST}")
        elif e.code == 400:
            if verbose:
                print(f"  {WHT}Bad request: {label or full}: {body[:120]}{RST}")
        else:
            print(f"  {WHT}API error ({e.code}): {label or full}: {body[:120]}{RST}")
        return None
    except Exception as exc:
        print(f"  {WHT}Request error: {label or full}: {exc}{RST}")
        return None

def _graph_azrest(full, label):
    out, err, rc = run(f'az rest --method GET --url "{full}"')
    if rc != 0 or not out:
        msg = err or "(no response)"
        if "Forbidden" in msg or "Authorization_RequestDenied" in msg:
            print(f"  {WHT}Access denied: {label or full}{RST}")
        elif "Request_BadRequest" in msg or "BadRequest" in msg:
            if verbose:
                print(f"  {WHT}Bad request: {label or full}: {msg[:120]}{RST}")
        else:
            print(f"  {WHT}API error: {label or full}: {msg[:120]}{RST}")
        return None
    try:
        return json.loads(out)
    except json.JSONDecodeError:
        print(f"  {WHT}JSON parse error: {label or full}{RST}")
        return None

def graph_all(url, label="", top=100):
    items = []
    sep = "&" if "?" in url else "?"
    page = f"{url}{sep}$top={top}"
    while page:
        data = graph(page, label)
        if data is None:
            return None if not items else items
        items.extend(data.get("value", []))
        page = data.get("@odata.nextLink")
        if verbose and page:
            print(f"  {WHT}  paging {label} ({len(items)} so far){RST}")
    return items

def resolve_name(oid, cache):
    if oid in cache:
        return cache[oid]
    obj = graph(f"directoryObjects/{oid}?$select=displayName,userPrincipalName",
                f"resolve {oid[:8]}")
    name = oid[:8]
    if obj:
        name = obj.get("displayName") or obj.get("userPrincipalName") or oid[:8]
    cache[oid] = name
    return name

def days_since(iso_str):
    if not iso_str:
        return 9999
    try:
        dt = datetime.fromisoformat(iso_str.replace("Z", "+00:00"))
        return (datetime.now(timezone.utc) - dt).days
    except (ValueError, TypeError):
        return 9999

def is_broad_target(assignment):
    target = assignment.get("target", {})
    tt = target.get("@odata.type", "")
    return "allDevices" in tt or "allLicensedUsers" in tt

# ── device-code authentication ──────────────────────────────────────────

def _get_tenant_id():
    out, _, rc = run("az account show --query tenantId -o tsv")
    return out.strip() if rc == 0 and out.strip() else None

def _device_code_auth(tenant_id):
    global _access_token
    body = urllib.parse.urlencode({
        "client_id": _GRAPH_CLIENT,
        "scope": _GRAPH_SCOPES,
    }).encode()
    try:
        resp = urllib.request.urlopen(
            urllib.request.Request(
                f"https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/devicecode",
                data=body),
            timeout=30)
        dc = json.loads(resp.read())
    except Exception as exc:
        print(f"  {RED}Could not start device code flow: {exc}{RST}")
        return False

    print(f"\n  {YEL}Open a browser and go to:{RST} {BLD}{dc['verification_uri']}{RST}")
    print(f"  {YEL}Enter code:{RST}              {BLD}{dc['user_code']}{RST}")
    print(f"  {WHT}Waiting for authentication ...{RST}\n")

    token_url = f"https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token"
    interval = dc.get("interval", 5)
    deadline = time.time() + dc.get("expires_in", 900)
    while time.time() < deadline:
        time.sleep(interval)
        body = urllib.parse.urlencode({
            "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
            "client_id": _GRAPH_CLIENT,
            "device_code": dc["device_code"],
        }).encode()
        try:
            resp = urllib.request.urlopen(
                urllib.request.Request(token_url, data=body), timeout=30)
            _access_token = json.loads(resp.read())["access_token"]
            print(f"  {GRN}Authenticated successfully.{RST}\n")
            return True
        except urllib.error.HTTPError as e:
            err_body = e.read().decode("utf-8", errors="replace")
            try:
                err_json = json.loads(err_body)
            except json.JSONDecodeError:
                err_json = {}
            err = err_json.get("error", "")
            if err == "authorization_pending":
                continue
            if err == "slow_down":
                interval += 5
                continue
            print(f"  {RED}Auth error: {err_json.get('error_description', err)[:200]}{RST}")
            return False
    print(f"  {RED}Authentication timed out.{RST}")
    return False

# ── data collection ──────────────────────────────────────────────────────

def fetch_all():
    data = {"_name_cache": {}, "_denied": set()}
    denied = data["_denied"]
    print(f"\n{BLD}Collecting Intune data via Graph API ...{RST}\n")

    # Probe Intune access — if az rest fails, switch to device-code auth
    print(f"  {WHT}Testing Intune API access ...{RST}")
    probe_out, _, probe_rc = run(
        'az rest --method GET --url '
        '"https://graph.microsoft.com/v1.0/deviceManagement/roleDefinitions'
        '?$top=1&$select=id"')
    if probe_rc != 0 or not probe_out:
        print(f"  {WHT}az rest cannot reach Intune endpoints "
              f"— switching to device code auth.{RST}")
        tid = _get_tenant_id()
        if not tid:
            print(f"  {RED}Cannot determine tenant ID. "
                  f"Verify 'az account show' works.{RST}")
            sys.exit(1)
        if not _device_code_auth(tid):
            print(f"  {RED}Authentication failed. Cannot proceed.{RST}")
            sys.exit(1)
    else:
        if verbose:
            print(f"  {GRN}Intune API accessible via az rest.{RST}")

    # Role definitions
    print(f"  {WHT}Fetching Intune role definitions ...{RST}")
    rd = graph_all(
        "deviceManagement/roleDefinitions?$select=id,displayName,isBuiltIn",
        "role definitions")
    if rd is None:
        denied.add("role_defs")
    data["role_defs"] = rd or []

    # Role assignments (try expand, fallback without)
    print(f"  {WHT}Fetching Intune role assignments ...{RST}")
    ra = graph_all(
        "deviceManagement/roleAssignments"
        "?$expand=roleDefinition($select=displayName)",
        "role assignments")
    if ra is None:
        ra = graph_all("deviceManagement/roleAssignments",
                       "role assignments (no expand)")
    if ra is None:
        denied.add("role_assignments")
    data["role_assignments"] = ra or []

    # Scope tags (beta)
    print(f"  {WHT}Fetching scope tags ...{RST}")
    st = graph_all(
        "https://graph.microsoft.com/beta/deviceManagement/roleScopeTags"
        "?$select=id,displayName", "scope tags")
    if st is None:
        denied.add("scope_tags")
    data["scope_tags"] = st or []

    # Managed devices
    print(f"  {WHT}Fetching managed devices ...{RST}")
    dev = graph_all(
        "deviceManagement/managedDevices"
        "?$select=id,deviceName,operatingSystem,osVersion,complianceState,"
        "lastSyncDateTime,managementAgent,ownerType,userPrincipalName",
        "managed devices")
    if dev is None:
        denied.add("devices")
    data["devices"] = dev or []

    # Compliance policies + per-policy assignments
    print(f"  {WHT}Fetching compliance policies ...{RST}")
    policies = graph_all(
        "deviceManagement/deviceCompliancePolicies"
        "?$select=id,displayName,createdDateTime",
        "compliance policies")
    if policies is None:
        denied.add("compliance_policies")
    policies = policies or []
    if policies:
        print(f"  {WHT}Fetching policy assignments ({len(policies)} policies) ...{RST}")
        for p in policies:
            a = graph(f"deviceManagement/deviceCompliancePolicies/{p['id']}/assignments",
                      f"policy: {p.get('displayName','')[:30]}")
            p["_assignments"] = a.get("value", []) if a else []
    data["compliance_policies"] = policies

    # Tenant compliance settings (secureByDefault)
    print(f"  {WHT}Fetching tenant compliance settings ...{RST}")
    settings = {}
    dm2 = None
    dm = graph("deviceManagement", "device management")
    if dm and isinstance(dm.get("settings"), dict):
        settings = dm["settings"]
    if "secureByDefault" not in settings:
        dm2 = graph("https://graph.microsoft.com/beta/deviceManagement",
                    "device management (beta)")
        if dm2 and isinstance(dm2.get("settings"), dict):
            settings = dm2["settings"]
    if dm is None and dm2 is None:
        denied.add("compliance_settings")
    data["compliance_settings"] = settings

    # Conditional Access policies (v1.0 then beta fallback)
    print(f"  {WHT}Fetching Conditional Access policies ...{RST}")
    ca = graph_all("identity/conditionalAccess/policies", "CA policies")
    if ca is None:
        ca = graph_all("https://graph.microsoft.com/beta/"
                       "identity/conditionalAccess/policies", "CA policies (beta)")
    data["ca_policies"] = ca

    # PowerShell scripts (beta only)
    print(f"  {WHT}Fetching PowerShell scripts ...{RST}")
    ps = graph_all(
        "https://graph.microsoft.com/beta/"
        "deviceManagement/deviceManagementScripts"
        "?$select=id,displayName,runAsAccount,enforceSignatureCheck,fileName",
        "PowerShell scripts")
    if ps is None:
        denied.add("ps_scripts")
    ps = ps or []
    if ps:
        print(f"  {WHT}Fetching script assignments ({len(ps)} scripts) ...{RST}")
        for s in ps:
            a = graph(f"https://graph.microsoft.com/beta/"
                      f"deviceManagement/deviceManagementScripts/{s['id']}/assignments",
                      f"script: {s.get('displayName','')[:30]}")
            s["_assignments"] = a.get("value", []) if a else []
    data["ps_scripts"] = ps

    # Shell scripts (beta)
    print(f"  {WHT}Fetching shell scripts ...{RST}")
    sh = graph_all(
        "https://graph.microsoft.com/beta/"
        "deviceManagement/deviceShellScripts"
        "?$select=id,displayName,runAsAccount,fileName",
        "shell scripts")
    if sh is None:
        denied.add("sh_scripts")
    sh = sh or []
    if sh:
        for s in sh:
            a = graph(f"https://graph.microsoft.com/beta/"
                      f"deviceManagement/deviceShellScripts/{s['id']}/assignments",
                      f"shell: {s.get('displayName','')[:30]}")
            s["_assignments"] = a.get("value", []) if a else []
    data["sh_scripts"] = sh

    # Proactive remediations (beta)
    print(f"  {WHT}Fetching proactive remediations ...{RST}")
    rem = graph_all(
        "https://graph.microsoft.com/beta/"
        "deviceManagement/deviceHealthScripts"
        "?$select=id,displayName,publisher,runAsAccount,"
        "enforceSignatureCheck,isGlobalScript",
        "remediations")
    if rem is None:
        denied.add("remediations")
    rem = rem or []
    custom_rem = [r for r in rem if not r.get("isGlobalScript", False)]
    if custom_rem:
        print(f"  {WHT}Fetching remediation assignments ({len(custom_rem)} custom) ...{RST}")
        for r in custom_rem:
            a = graph(f"https://graph.microsoft.com/beta/"
                      f"deviceManagement/deviceHealthScripts/{r['id']}/assignments",
                      f"remediation: {r.get('displayName','')[:30]}")
            r["_assignments"] = a.get("value", []) if a else []
    data["remediations"] = rem

    # Mobile apps + selective assignment fetch
    print(f"  {WHT}Fetching applications ...{RST}")
    apps = graph_all("deviceAppManagement/mobileApps?$select=id,displayName,publisher",
                     "mobile apps")
    if apps is None:
        denied.add("apps")
    apps = apps or []
    code_kw = {"win32lob", "lob", "dmg", "appx", "universal"}
    audit_apps = []
    for a in apps:
        otype = a.get("@odata.type", "").lower()
        pub = (a.get("publisher") or "").lower()
        if any(k in otype for k in code_kw) or pub not in ("microsoft corporation", "microsoft", ""):
            audit_apps.append(a)
    if audit_apps:
        print(f"  {WHT}Fetching app assignments ({len(audit_apps)} custom/LOB apps) ...{RST}")
        for a in audit_apps:
            asn = graph(f"deviceAppManagement/mobileApps/{a['id']}/assignments",
                        f"app: {a.get('displayName','')[:30]}")
            a["_assignments"] = asn.get("value", []) if asn else []
    data["apps"] = apps
    data["_audit_apps"] = audit_apps

    print(f"\n{BLD}Data collection complete.{RST}\n")
    return data

# ── analysis ─────────────────────────────────────────────────────────────

def a01(data):
    """Section 1: Intune Role Assignments"""
    print(f"{BLD}SECTION 1: Intune Role Assignments{RST}")
    print(f"  {BLU}Identifies who holds Intune administrative roles and whether "
          f"those assignments are scoped or unrestricted.{RST}\n")
    findings = []
    denied = data.get("_denied", set())
    assignments = data.get("role_assignments", [])
    cache = data["_name_cache"]

    if "role_assignments" in denied:
        print(f"  {WHT}Access denied: could not read Intune role assignments.{RST}\n")
        data["_broad_admins"] = []
        findings.append(Finding(1, "INFO", _ft(1, "INFO"),
            "Could not audit Intune role assignments due to insufficient API permissions.",
            "deviceManagement/roleAssignments returned access denied.",
            "Verify manually: search 'Roles' in the Intune admin center (intune.microsoft.com). "
            "CLI: az rest --method GET --url \"https://graph.microsoft.com/v1.0/deviceManagement/roleAssignments\"",
            "N/A"))
        return findings

    if not assignments:
        print(f"  {WHT}No Intune role assignments found.{RST}\n")
        findings.append(Finding(1, "INFO", _ft(1, "INFO"),
            "No custom Intune role assignments exist. Only default built-in roles are active.",
            "deviceManagement/roleAssignments returned an empty list.",
            "No action required.",
            "N/A"))
        return findings

    broad = []
    data["_broad_admins"] = []

    for a in assignments:
        rd = a.get("roleDefinition") or {}
        role_name = rd.get("displayName") or a.get("displayName") or "Unknown Role"
        members = a.get("members") or a.get("scopeMembers") or []
        member_names = [resolve_name(m, cache) for m in members[:30]]
        scope_type = a.get("scopeType", "")
        res_scopes = a.get("resourceScopes", [])

        is_broad = (scope_type in ("allDevices", "allLicensedUsers") or
                    res_scopes == ["0"] or
                    (not res_scopes and scope_type != "resourceScope"))

        if is_broad and member_names:
            broad.append((role_name, member_names))
            data["_broad_admins"].append((role_name, member_names))
            for mn in member_names:
                print(f"  {ORG}{role_name}: {mn} (unrestricted scope){RST}")
        elif member_names and verbose:
            for mn in member_names:
                print(f"  {WHT}{role_name}: {mn} (scoped){RST}")

    if broad:
        intune_admin = any("Intune Administrator" in b[0] for b in broad)
        sev = "HIGH" if intune_admin else "MEDIUM"
        affected = []
        ev_parts = []
        for role, mems in broad:
            for m in mems:
                affected.append(f"{m} ({role})")
            ev_parts.append(f"{role} assigned to {', '.join(mems)} with no scope restriction")

        desc = ("Intune role assignments grant administrative control over managed "
                "devices without scope tag restrictions, giving those principals "
                "visibility and control across all managed endpoints.")
        if intune_admin:
            desc = ("The Intune Administrator role is assigned with unrestricted scope, "
                    "granting full control over all managed devices including the ability "
                    "to deploy scripts, applications, and configuration changes.")

        findings.append(Finding(1, sev, _ft(1, sev), desc,
            ". ".join(ev_parts) + ". "
            "Verify: az rest --method GET --url "
            "\"https://graph.microsoft.com/v1.0/deviceManagement/roleAssignments"
            "?$expand=roleDefinition($select=displayName)\"",
            "Search 'Roles' in the Intune admin center and review each assignment. "
            "Apply scope tags to restrict visibility to appropriate device populations. "
            "Verify scope tags: az rest --method GET --url "
            "\"https://graph.microsoft.com/beta/deviceManagement/roleScopeTags\"",
            affected))
    else:
        findings.append(Finding(1, "LOW", _ft(1, "LOW"),
            "Intune role assignments are scoped with scope tags.",
            f"{len(assignments)} role assignments found, all with scope restrictions.",
            "No action required. Periodically review scope tag assignments.",
            [f"{len(assignments)} scoped assignments"]))

    print()
    return findings


def a02(data):
    """Section 2: Device Inventory and Health"""
    print(f"{BLD}SECTION 2: Device Inventory and Health{RST}")
    print(f"  {BLU}Reviews managed device platforms, compliance state, and identifies "
          f"stale devices that have not checked in recently.{RST}\n")
    findings = []
    denied = data.get("_denied", set())
    devices = data.get("devices", [])

    if "devices" in denied:
        print(f"  {WHT}Access denied: could not read managed devices.{RST}\n")
        findings.append(Finding(2, "INFO", _ft(2, "INFO"),
            "Could not audit device inventory due to insufficient API permissions.",
            "deviceManagement/managedDevices returned access denied.",
            "Verify manually: search 'All devices' in the Intune admin center (intune.microsoft.com). "
            "CLI: az rest --method GET --url \"https://graph.microsoft.com/v1.0/deviceManagement/managedDevices\"",
            "N/A"))
        return findings

    if not devices:
        print(f"  {WHT}No managed devices found.{RST}\n")
        findings.append(Finding(2, "INFO", _ft(2, "INFO"),
            "No Intune-managed devices exist in the tenant.",
            "deviceManagement/managedDevices returned an empty list.",
            "If devices should be enrolled, verify Intune enrollment configuration.",
            "N/A"))
        return findings

    by_os = {}
    noncompliant = []
    stale = []
    for d in devices:
        os_name = d.get("operatingSystem", "Unknown")
        by_os[os_name] = by_os.get(os_name, 0) + 1
        name = d.get("deviceName", "Unknown")
        upn = d.get("userPrincipalName", "")
        label = f"{name} ({upn})" if upn else name

        if d.get("complianceState") == "noncompliant":
            noncompliant.append(label)

        ds = days_since(d.get("lastSyncDateTime", ""))
        if ds >= STALE_DAYS:
            stale.append(f"{name} ({ds} days" + (f", {upn})" if upn else ")"))

    print(f"  {WHT}Total managed devices: {len(devices)}{RST}")
    for os_name, count in sorted(by_os.items(), key=lambda x: -x[1]):
        print(f"  {WHT}  {os_name}: {count}{RST}")
    for nc in noncompliant:
        print(f"  {ORG}Noncompliant: {nc}{RST}")
    for s in stale:
        print(f"  {ORG}Stale: {s}{RST}")

    if noncompliant or stale:
        affected = []
        ev_parts = []
        if noncompliant:
            affected.extend(noncompliant)
            show = ", ".join(noncompliant[:10])
            more = f" and {len(noncompliant)-10} more" if len(noncompliant) > 10 else ""
            ev_parts.append(f"{len(noncompliant)} noncompliant devices: {show}{more}")
        if stale:
            affected.extend(stale)
            show = ", ".join(stale[:10])
            more = f" and {len(stale)-10} more" if len(stale) > 10 else ""
            ev_parts.append(f"{len(stale)} devices have not checked in for {STALE_DAYS}+ days: {show}{more}")

        findings.append(Finding(2, "MEDIUM", _ft(2, "MEDIUM"),
            "Managed devices are noncompliant or have not checked in recently, "
            "indicating they may be outside the security baseline while retaining "
            "organizational access.",
            ". ".join(ev_parts) + ". "
            "Verify: az rest --method GET --url "
            "\"https://graph.microsoft.com/v1.0/deviceManagement/managedDevices"
            "?$select=deviceName,complianceState,lastSyncDateTime\"",
            "Search 'All devices' in the Intune admin center and filter by compliance "
            "state or last check-in date. Investigate noncompliant devices and consider "
            "retiring stale devices that no longer require access.",
            affected))

    os_summary = ", ".join(f"{k}: {v}" for k, v in sorted(by_os.items(), key=lambda x: -x[1]))
    findings.append(Finding(2, "LOW", _ft(2, "LOW"),
        "Device inventory and health summary for the managed endpoint fleet.",
        f"{len(devices)} managed devices: {os_summary}. "
        f"{len(noncompliant)} noncompliant, {len(stale)} stale ({STALE_DAYS}+ days).",
        "Review device inventory periodically in the Intune admin center.",
        [f"{len(devices)} total devices"]))

    print()
    return findings


def a03(data):
    """Section 3: Compliance Policy Coverage"""
    print(f"{BLD}SECTION 3: Compliance Policy Coverage{RST}")
    print(f"  {BLU}Checks whether compliance policies cover all device platforms and "
          f"whether the tenant default marks unmanaged devices as compliant.{RST}\n")
    findings = []
    denied = data.get("_denied", set())
    policies = data.get("compliance_policies", [])
    settings = data.get("compliance_settings", {})
    devices = data.get("devices", [])

    if "compliance_policies" in denied and "compliance_settings" in denied:
        print(f"  {WHT}Access denied: could not read compliance policies or settings.{RST}\n")
        findings.append(Finding(3, "INFO", _ft(3, "INFO"),
            "Could not audit compliance policies due to insufficient API permissions.",
            "deviceManagement/deviceCompliancePolicies and deviceManagement settings "
            "both returned access denied.",
            "Verify manually: search 'Compliance' in the Intune admin center (intune.microsoft.com). "
            "CLI: az rest --method GET --url \"https://graph.microsoft.com/v1.0/deviceManagement/deviceCompliancePolicies\"",
            "N/A"))
        return findings

    sbd = settings.get("secureByDefault")
    data["_secure_by_default"] = sbd

    if sbd is not None:
        label = "Not compliant (secure)" if sbd else "Compliant (insecure default)"
        color = GRN if sbd else ORG
        print(f"  {color}Devices with no compliance policy: {label}{RST}")
    else:
        print(f"  {WHT}Could not determine secureByDefault setting.{RST}")

    # Map policies to platforms by @odata.type
    platform_map = {}
    for p in policies:
        otype = p.get("@odata.type", "").lower()
        plat = "Other"
        if "windows" in otype:
            plat = "Windows"
        elif "ios" in otype:
            plat = "iOS"
        elif "android" in otype:
            plat = "Android"
        elif "macos" in otype or "mac" in otype:
            plat = "macOS"
        platform_map.setdefault(plat, []).append(p.get("displayName", ""))

    # Find device platforms without policy
    device_platforms = set(d.get("operatingSystem", "Unknown") for d in devices)
    uncovered = []
    for dp in device_platforms:
        matched = any(k.lower() in dp.lower() or dp.lower() in k.lower()
                      for k in platform_map)
        if not matched and dp != "Unknown":
            uncovered.append(dp)

    print(f"  {WHT}{len(policies)} compliance policies found{RST}")
    for plat, names in sorted(platform_map.items()):
        print(f"  {WHT}  {plat}: {', '.join(names)}{RST}")
    for u in uncovered:
        print(f"  {ORG}No compliance policy for platform: {u}{RST}")

    if not policies and "compliance_policies" not in denied:
        findings.append(Finding(3, "CRITICAL", _ft(3, "CRITICAL"),
            "No compliance policies are deployed in the tenant. Device compliance "
            "is determined solely by the tenant default setting.",
            "deviceManagement/deviceCompliancePolicies returned an empty list, "
            "confirming no policies are deployed.",
            "Create compliance policies for each managed platform. "
            "Search 'Compliance' in the Intune admin center.",
            ["No compliance policies deployed"]))
    elif not policies and "compliance_policies" in denied:
        findings.append(Finding(3, "INFO", _ft(3, "INFO"),
            "Could not read compliance policies due to access denied.",
            "deviceManagement/deviceCompliancePolicies returned access denied.",
            "Verify manually: search 'Compliance' in the Intune admin center.",
            "N/A"))
    elif sbd is False:
        covered = ", ".join(platform_map.keys()) or "no platforms"
        findings.append(Finding(3, "HIGH", _ft(3, "HIGH"),
            "The tenant marks devices with no compliance policy assigned as compliant. "
            "Any device that enrolls without a targeted compliance policy automatically "
            "passes compliance checks, potentially satisfying Conditional Access policies "
            "that require compliant devices.",
            f"secureByDefault is false. {len(policies)} compliance policies exist "
            f"covering {covered}. Devices on uncovered platforms or not targeted "
            f"by any policy are treated as compliant. "
            "Verify: az rest --method GET --url "
            "\"https://graph.microsoft.com/beta/deviceManagement\" and check "
            "settings.secureByDefault value.",
            "Search 'Compliance policy settings' in the Intune admin center and change "
            "'Mark devices with no compliance policy assigned as' to 'Not compliant'. "
            "Before changing, confirm every production device population has an assigned "
            "compliance policy to avoid blocking legitimate users.",
            ["Tenant default: devices without policy marked compliant"]))
    elif sbd is True:
        findings.append(Finding(3, "LOW", _ft(3, "LOW"),
            "The tenant marks devices without compliance policies as not compliant.",
            f"secureByDefault is true. {len(policies)} policies deployed. "
            "Devices without an assigned policy are treated as noncompliant.",
            "No action required. Periodically verify this setting remains enabled.",
            ["secureByDefault: true"]))

    if uncovered:
        findings.append(Finding(3, "MEDIUM", _ft(3, "MEDIUM"),
            f"Managed devices exist on platforms with no compliance policy: "
            f"{', '.join(uncovered)}. Without a policy, these devices are evaluated "
            f"only by the tenant default setting.",
            f"Devices on {', '.join(uncovered)} but no compliance policy targets "
            f"those platforms. Policies exist for: "
            f"{', '.join(platform_map.keys()) or 'none'}.",
            "Create compliance policies for each platform with managed devices. "
            "Search 'Compliance' in the Intune admin center.",
            [f"Uncovered platform: {u}" for u in uncovered]))

    print()
    return findings


def a04(data):
    """Section 4: Compliance and Conditional Access Integration"""
    print(f"{BLD}SECTION 4: Compliance and Conditional Access Integration{RST}")
    print(f"  {BLU}Checks whether Conditional Access policies require device compliance "
          f"and whether that requirement is effective.{RST}\n")
    findings = []
    ca = data.get("ca_policies")
    sbd = data.get("_secure_by_default")

    if ca is None:
        print(f"  {WHT}Could not read Conditional Access policies.{RST}\n")
        findings.append(Finding(4, "INFO", _ft(4, "INFO"),
            "Conditional Access policies could not be read.",
            "identity/conditionalAccess/policies returned access denied.",
            "Verify manually: search 'Conditional Access' in the Entra admin center.",
            "N/A"))
        data["_ca_requires_compliance"] = None
        data["_ca_compliance_names"] = []
        return findings

    enabled_ca = [p for p in ca if p.get("state") == "enabled"]
    compliance_ca = []
    for p in enabled_ca:
        gc = p.get("grantControls") or {}
        if "compliantDevice" in gc.get("builtInControls", []):
            compliance_ca.append(p)

    data["_ca_requires_compliance"] = len(compliance_ca) > 0
    data["_ca_compliance_names"] = [p.get("displayName", "") for p in compliance_ca]

    if compliance_ca:
        ca_names = [p.get("displayName", "") for p in compliance_ca]
        for cn in ca_names:
            print(f"  {WHT}CA requires compliance: {cn}{RST}")

        if sbd is False:
            findings.append(Finding(4, "HIGH", _ft(4, "HIGH"),
                "Conditional Access policies require device compliance, but the tenant "
                "marks devices without compliance policies as compliant. Devices that "
                "enroll without a targeted compliance policy automatically satisfy "
                "these CA requirements, bypassing the intended device trust control.",
                f"{len(compliance_ca)} enabled CA policies require compliant devices: "
                f"{', '.join(ca_names)}. The tenant secureByDefault setting is false, "
                f"meaning unpoliced devices pass the compliance check. "
                "Verify: search 'Conditional Access' in the Entra admin center.",
                "Change the tenant compliance default to 'Not compliant' (see Section 3 "
                "finding). Ensure every device platform has a compliance policy assigned. "
                "Search 'Compliance policy settings' in the Intune admin center.",
                ca_names + ["secureByDefault: false"]))
        else:
            findings.append(Finding(4, "LOW", _ft(4, "LOW"),
                "Conditional Access policies require compliance and the tenant "
                "default treats unpoliced devices as noncompliant.",
                f"{len(compliance_ca)} CA policies require compliant devices. "
                f"secureByDefault is {'true' if sbd else 'unknown'}.",
                "No action required. Periodically review CA and compliance alignment.",
                [f"{len(compliance_ca)} CA policies with compliance requirement"]))
    else:
        if enabled_ca:
            findings.append(Finding(4, "MEDIUM", _ft(4, "MEDIUM"),
                "No enabled Conditional Access policies require device compliance. "
                "Without this grant control, any authenticated device can access "
                "protected resources regardless of management or compliance state.",
                f"{len(enabled_ca)} enabled CA policies found, none require compliant "
                f"or hybrid-joined devices as a grant control.",
                "Consider adding a device compliance requirement to CA policies "
                "protecting sensitive resources. Search 'Conditional Access' in the "
                "Entra admin center and add 'Require device to be marked as compliant'.",
                [f"{len(enabled_ca)} CA policies without compliance requirement"]))
        else:
            findings.append(Finding(4, "INFO", _ft(4, "INFO"),
                "No enabled Conditional Access policies found.",
                "No enabled CA policies to evaluate.",
                "Review CA configuration in the Entra admin center.",
                "N/A"))

    print()
    return findings


def a05(data):
    """Section 5: Script and Remediation Deployment"""
    print(f"{BLD}SECTION 5: Script and Remediation Deployment{RST}")
    print(f"  {BLU}Identifies scripts and proactive remediations deployed to managed "
          f"devices, their targeting scope, and execution context.{RST}\n")
    findings = []
    denied = data.get("_denied", set())

    # Check if ALL script endpoints were denied
    scripts_denied = all(k in denied for k in ("ps_scripts", "sh_scripts", "remediations"))

    all_scripts = []
    for s in data.get("ps_scripts", []):
        s["_type"] = "PowerShell"
        all_scripts.append(s)
    for s in data.get("sh_scripts", []):
        s["_type"] = "Shell"
        all_scripts.append(s)
    for r in data.get("remediations", []):
        if not r.get("isGlobalScript", False):
            r["_type"] = "Remediation"
            all_scripts.append(r)

    data["_broad_scripts"] = []

    if not all_scripts and scripts_denied:
        print(f"  {WHT}Access denied: could not read scripts or remediations.{RST}\n")
        findings.append(Finding(5, "INFO", _ft(5, "INFO"),
            "Could not audit scripts and remediations due to insufficient API permissions.",
            "deviceManagementScripts, deviceShellScripts, and deviceHealthScripts "
            "all returned access denied.",
            "Verify manually: search 'Scripts' and 'Remediations' in the Intune admin center. "
            "CLI: az rest --method GET --url \"https://graph.microsoft.com/beta/deviceManagement/deviceManagementScripts\"",
            "N/A"))
        return findings

    if not all_scripts:
        print(f"  {WHT}No custom scripts or remediations deployed.{RST}\n")
        findings.append(Finding(5, "INFO", _ft(5, "INFO"),
            "No custom scripts or proactive remediations are deployed.",
            "No PowerShell scripts, shell scripts, or custom remediations found.",
            "No action required.", "N/A"))
        return findings

    broad_scripts = []
    unsigned_scripts = []

    for s in all_scripts:
        name = s.get("displayName", "Unknown")
        stype = s.get("_type", "Script")
        run_as = s.get("runAsAccount", "system")
        signed = s.get("enforceSignatureCheck", False)
        assigns = s.get("_assignments", [])
        is_broad = any(is_broad_target(a) for a in assigns)

        if is_broad:
            label = f"{name} ({stype}, runs as {run_as})"
            broad_scripts.append(label)
            data["_broad_scripts"].append(name)
            print(f"  {ORG}Broad deployment: {name} ({stype}, {run_as}, all devices/users){RST}")
        elif verbose and assigns:
            print(f"  {WHT}{name} ({stype}, {run_as}, {len(assigns)} assignments){RST}")

        if not signed and stype == "PowerShell":
            unsigned_scripts.append(f"{name} ({stype})")

    if broad_scripts:
        findings.append(Finding(5, "HIGH", _ft(5, "HIGH"),
            "Scripts or remediations are deployed to all managed devices or all users, "
            "giving any principal who can modify these scripts effective SYSTEM-level "
            "code execution across the managed endpoint fleet.",
            f"{len(broad_scripts)} scripts target all devices or all users: "
            f"{', '.join(broad_scripts)}. "
            "Verify: az rest --method GET --url "
            "\"https://graph.microsoft.com/beta/deviceManagement/deviceManagementScripts\"",
            "Search 'Scripts and remediations' in the Intune admin center and narrow "
            "assignments to specific device groups. Apply scope tags to limit which "
            "administrators can modify these scripts.",
            broad_scripts))

    if unsigned_scripts:
        findings.append(Finding(5, "MEDIUM", _ft(5, "MEDIUM"),
            "PowerShell scripts are deployed without signature enforcement, allowing "
            "modified or unauthorized scripts to execute if the deployment is compromised.",
            f"{len(unsigned_scripts)} scripts have enforceSignatureCheck disabled: "
            f"{', '.join(unsigned_scripts)}.",
            "Enable signature enforcement on PowerShell scripts where possible. "
            "Search 'Scripts and remediations' in the Intune admin center.",
            unsigned_scripts))

    if not broad_scripts and not unsigned_scripts:
        findings.append(Finding(5, "LOW", _ft(5, "LOW"),
            "Scripts and remediations are deployed with targeted assignments.",
            f"{len(all_scripts)} custom scripts/remediations, all with scoped assignments.",
            "Periodically review script assignments and execution context.",
            [f"{len(all_scripts)} scripts/remediations"]))

    print()
    return findings


def a06(data):
    """Section 6: Application Deployment Scope"""
    print(f"{BLD}SECTION 6: Application Deployment Scope{RST}")
    print(f"  {BLU}Reviews application deployments for broad required installs that "
          f"could serve as code execution paths across managed endpoints.{RST}\n")
    findings = []
    denied = data.get("_denied", set())
    apps = data.get("apps", [])
    audit_apps = data.get("_audit_apps", [])

    if "apps" in denied:
        print(f"  {WHT}Access denied: could not read applications.{RST}\n")
        findings.append(Finding(6, "INFO", _ft(6, "INFO"),
            "Could not audit application deployments due to insufficient API permissions.",
            "deviceAppManagement/mobileApps returned access denied.",
            "Verify manually: search 'All apps' in the Intune admin center (intune.microsoft.com). "
            "CLI: az rest --method GET --url \"https://graph.microsoft.com/v1.0/deviceAppManagement/mobileApps\"",
            "N/A"))
        return findings

    if not apps:
        print(f"  {WHT}No applications found.{RST}\n")
        findings.append(Finding(6, "INFO", _ft(6, "INFO"),
            "No applications exist in the tenant.",
            "deviceAppManagement/mobileApps returned an empty list.",
            "No action required.",
            "N/A"))
        return findings

    print(f"  {WHT}Total applications: {len(apps)} ({len(audit_apps)} custom/LOB reviewed){RST}")

    broad_required = []
    broad_available = []

    for a in audit_apps:
        name = a.get("displayName", "Unknown")
        otype = a.get("@odata.type", "").split(".")[-1]
        for asn in a.get("_assignments", []):
            intent = asn.get("intent", "")
            if is_broad_target(asn):
                label = f"{name} ({otype})"
                if intent == "required":
                    broad_required.append(label)
                    print(f"  {ORG}Required install to all: {label}{RST}")
                elif intent == "available":
                    broad_available.append(label)
                    if verbose:
                        print(f"  {WHT}Available to all: {label}{RST}")

    if broad_required:
        findings.append(Finding(6, "HIGH", _ft(6, "HIGH"),
            "Win32 or LOB applications are configured as required installs targeting "
            "all devices or all users. Required installs execute automatically, making "
            "the deployment pipeline a code execution path if the app or its source "
            "is compromised.",
            f"{len(broad_required)} applications have required install to all: "
            f"{', '.join(broad_required)}. "
            "Verify: search 'All apps' in the Intune admin center and review assignments.",
            "Review whether each application requires deployment to all devices. "
            "Narrow assignments to specific device groups where possible.",
            broad_required))
    elif broad_available:
        findings.append(Finding(6, "LOW", _ft(6, "LOW"),
            "Some applications are available to all users but not required, "
            "limiting the automatic code execution surface.",
            f"{len(broad_available)} apps available to all: "
            + ", ".join(broad_available[:5])
            + (f" and {len(broad_available)-5} more" if len(broad_available) > 5 else "") + ".",
            "Review whether broad availability is necessary.",
            broad_available))
    else:
        findings.append(Finding(6, "LOW", _ft(6, "LOW"),
            "Application deployments use targeted group assignments.",
            f"{len(audit_apps)} custom/LOB applications reviewed, "
            f"none have broad required deployments.",
            "Periodically review application assignments.",
            [f"{len(apps)} total apps, {len(audit_apps)} reviewed"]))

    print()
    return findings

# ── cross-section conclusions ────────────────────────────────────────────

def compile_conclusions(data, findings):
    print(f"{BLD}CROSS-SECTION CONCLUSIONS{RST}\n")
    conclusions = []

    sbd = data.get("_secure_by_default")
    ca_comp = data.get("_ca_requires_compliance")
    ca_names = data.get("_ca_compliance_names", [])

    if sbd is False and ca_comp is True:
        print(f"  {RED}COMPLIANCE BYPASS: CA requires compliance but unpoliced "
              f"devices are marked compliant{RST}")
        conclusions.append(Finding(0, "HIGH",
            "Compliance Enforcement Bypass Path",
            "Conditional Access policies require device compliance, but the tenant "
            "marks devices without a compliance policy as compliant. Any device that "
            "enrolls without a targeted compliance policy automatically satisfies "
            "the CA compliance requirement, bypassing the intended device trust control.",
            f"secureByDefault is false and {len(ca_names)} CA policies require compliant "
            f"devices ({', '.join(ca_names[:3])}). Together these create a bypass where "
            f"enrollment alone satisfies the compliance gate.",
            "Change the tenant compliance default to 'Not compliant' in the Intune "
            "admin center under Compliance policy settings. Ensure every managed "
            "device platform has an assigned compliance policy before making this change.",
            ca_names[:3] + ["Tenant compliance default: compliant"]))

    broad_admins = data.get("_broad_admins", [])
    broad_scripts = data.get("_broad_scripts", [])
    if broad_admins and broad_scripts:
        admin_names = []
        for role, mems in broad_admins:
            for m in mems:
                admin_names.append(f"{m} ({role})")
        print(f"  {RED}CODE EXECUTION: Broad admin roles + broad script deployment{RST}")
        conclusions.append(Finding(0, "HIGH",
            "Broad Endpoint Code Execution Surface",
            "Principals hold unrestricted Intune administrative roles and scripts "
            "are deployed to all managed devices. These principals can modify or "
            "replace broadly deployed scripts, achieving SYSTEM-level code execution "
            "across the managed endpoint fleet.",
            f"Unrestricted Intune admins: {', '.join(admin_names[:5])}. "
            f"Scripts targeting all devices: {', '.join(broad_scripts[:5])}. "
            f"Compromising any of these admin accounts enables mass code execution.",
            "Restrict Intune role assignments with scope tags and narrow script "
            "deployment to specific device groups.",
            admin_names[:5] + broad_scripts[:5]))

    if not conclusions:
        print(f"  {GRN}No cross-section escalation paths identified.{RST}")

    print()
    return conclusions

# ── output ───────────────────────────────────────────────────────────────

def write_csv(findings, path):
    with open(path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["Section", "Severity", "Finding", "Description",
                     "Evidence", "Remediation", "Affected Assets"])
        for fi in findings:
            aff = "; ".join(fi.affected) if isinstance(fi.affected, list) else str(fi.affected)
            w.writerow([fi.section, fi.severity, fi.title,
                       fi.description, fi.evidence, fi.remediation, aff])

def write_txt(findings, path):
    sec_labels = {0: "Cross-Section Conclusions",
                  1: "Intune Role Assignments",
                  2: "Device Inventory and Health",
                  3: "Compliance Policy Coverage",
                  4: "Compliance and CA Integration",
                  5: "Script and Remediation Deployment",
                  6: "Application Deployment Scope"}
    with open(path, "w") as f:
        cur = None
        for fi in findings:
            if fi.section != cur:
                cur = fi.section
                f.write(f"\n{'='*60}\n{sec_labels.get(cur, f'Section {cur}')}\n{'='*60}\n\n")
            f.write(f"[{fi.severity}] {fi.title}\n")
            f.write(f"  {fi.description}\n")
            f.write(f"  Evidence: {fi.evidence}\n")
            f.write(f"  Remediation: {fi.remediation}\n")
            aff = "; ".join(fi.affected) if isinstance(fi.affected, list) else str(fi.affected)
            f.write(f"  Affected: {aff}\n\n")

def write_findings(findings, path):
    with open(path, "w") as f:
        f.write("INTUNE DEVICE AND POLICY AUDIT FINDINGS\n")
        f.write(f"Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}\n")
        f.write("=" * 60 + "\n\n")
        reportable = [fi for fi in findings
                      if fi.severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW")]
        if not reportable:
            f.write("No reportable findings.\n")
            return
        for i, fi in enumerate(reportable, 1):
            f.write(f"Finding {i}\n")
            f.write("-" * 40 + "\n")
            f.write(f"Finding name: {fi.title}\n")
            f.write(f"Severity: {fi.severity}\n")
            f.write(f"Description: {fi.description}\n")
            f.write(f"Evidence: {fi.evidence}\n")
            f.write(f"Remediation: {fi.remediation}\n")
            if isinstance(fi.affected, list):
                f.write("Affected assets:\n")
                for a in fi.affected:
                    f.write(f"  - {a}\n")
            else:
                f.write(f"Affected assets: {fi.affected}\n")
            f.write("\n")

# ── main ─────────────────────────────────────────────────────────────────

def main():
    global verbose
    ap = argparse.ArgumentParser(
        description=f"intune_audit.py v{VERSION} — Intune device and policy audit")
    ap.add_argument("-v", "--verbose", action="store_true",
                    help="Show API call details")
    ap.add_argument("-o", "--output", default=".",
                    help="Output directory (default: current directory)")
    args = ap.parse_args()
    verbose = args.verbose

    out = args.output
    os.makedirs(out, exist_ok=True)

    print(f"\n{BLD}intune_audit.py v{VERSION}{RST}")
    print(f"{'='*60}")

    data = fetch_all()
    findings = []
    for fn in [a01, a02, a03, a04, a05, a06]:
        findings.extend(fn(data))
    findings.extend(compile_conclusions(data, findings))

    csv_path = os.path.join(out, "intune_audit_results.csv")
    txt_path = os.path.join(out, "intune_audit_results.txt")
    find_path = os.path.join(out, "intune_findings.txt")
    write_csv(findings, csv_path)
    write_txt(findings, txt_path)
    write_findings(findings, find_path)

    sev_counts = {}
    for f in findings:
        sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1

    print(f"{'='*60}")
    print(f"{BLD}AUDIT COMPLETE{RST}")
    for s in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
        c = sev_counts.get(s, 0)
        if c:
            clr = RED if s in ("CRITICAL", "HIGH") else YEL if s == "MEDIUM" else WHT
            print(f"  {clr}{s}: {c}{RST}")
    print(f"\n  Results:  {csv_path}")
    print(f"  Report:   {txt_path}")
    print(f"  Findings: {find_path}")
    print(f"{'='*60}\n")

if __name__ == "__main__":
    main()
