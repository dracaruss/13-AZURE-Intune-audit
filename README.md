# intune_audit.py

Intune device and policy audit tool for cloud security assessments (Section 13 of the runbook). Queries Microsoft Graph API to analyze Intune RBAC roles, managed device health, compliance policy coverage, Conditional Access integration, script/remediation deployments, and application deployment scope.

**v1.1.0 - Device Code Authentication.** The `az rest` CLI token does not carry Intune-specific Graph scopes, so most `deviceManagement/*` endpoints return access denied even when the account can see everything in the Intune admin center. The tool now detects this automatically at startup. When `az rest` fails the first Intune probe, it switches to OAuth2 device code flow: you get a one-time code and a URL, authenticate in any browser, and the tool gets a token with the full Graph scopes your account has. Your existing `az login` session is not touched, and all other tools keep using `az rest` as before.

## Sections

1. **Intune Role Assignments** - who holds Intune admin roles, whether assignments are scoped or unrestricted
2. **Device Inventory and Health** - managed devices by platform, compliance state, stale check-in detection (30+ days)
3. **Compliance Policy Coverage** - compliance policies per platform, tenant secureByDefault setting (devices with no policy marked compliant vs not compliant)
4. **Compliance and CA Integration** - whether CA policies require device compliance, cross-referenced with the secureByDefault setting to identify bypass paths
5. **Script and Remediation Deployment** - PowerShell scripts, shell scripts, proactive remediations targeting scope and execution context (SYSTEM vs user)
6. **Application Deployment Scope** - Win32/LOB app deployments, broad required installs to all devices/users

### Cross-Section Conclusions

- **Compliance Enforcement Bypass Path** (Sections 3+4): secureByDefault=false + CA requires compliant device = unpoliced devices bypass CA
- **Broad Endpoint Code Execution Surface** (Sections 1+5): unrestricted Intune admins + scripts targeting all devices = mass code execution path

## Requirements

- `az login` with Global Reader or Intune Reader role (plus CA read access)
- Python 3.8+ (no pip dependencies - uses only stdlib)
- Some endpoints use the Graph API beta channel (scripts, remediations, scope tags)
- If `az rest` cannot reach Intune endpoints, the tool uses the **Microsoft Graph PowerShell** app registration (`14d82eec-...`) for device code auth. This app is pre-consented in most M365 tenants. If your tenant blocks it, an admin can consent via Entra admin center under Enterprise Applications.

## Usage

```bash
# Standard run
python3 intune_audit.py

# Verbose (shows API call details)
python3 intune_audit.py -v

# Output to specific directory
python3 intune_audit.py -o ./results
```

## Output Files

| File | Purpose |
|------|---------|
| `intune_audit_results.csv` | Machine-readable results with all sections |
| `intune_audit_results.txt` | Formatted section-by-section report |
| `intune_findings.txt` | Copy-ready findings (CRITICAL/HIGH/MEDIUM/LOW) with evidence, remediation, affected assets |

## Notes

- Read-only tool. Never deploys scripts, changes policies, or modifies device state.
- App assignment checks focus on custom/LOB and Win32 apps (skips built-in Microsoft apps to limit API calls).
- Script endpoints (`deviceManagementScripts`, `deviceShellScripts`, `deviceHealthScripts`) are beta-only in Graph API.
- Global remediation scripts (Microsoft-published) are inventoried but not flagged as custom deployments.
- The tool resolves role assignment member names via directory object lookups (cached to minimize API calls).
