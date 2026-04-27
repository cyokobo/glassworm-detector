# Security Policy

## Supported Versions

| Version | Supported |
|---------|-----------|
| v4.2.x  | ✅ Yes     |
| < v4.2  | ❌ No      |

## Reporting a Vulnerability

If you discover a security vulnerability in Glassworm Detector, please **do not** open a public GitHub issue.

Contact: cyokobo@gmail.com

Please include:
- A description of the vulnerability
- Steps to reproduce
- Potential impact
- Suggested fix (if any)

You will receive a response within 7 days. If the vulnerability is confirmed, a patched release will be prepared as soon as possible.

---

## Security History

### CVE / Advisory: GWSEC-2026-001

**Fixed in:** v4.2.1  
**Severity:** Medium  
**Type:** Command Injection (CWE-78)

**Summary:**  
The `_check_has_valid_signature` method in versions prior to v4.2.1 constructed a
PowerShell `-Command` string by directly interpolating an unsanitized file path.
A file path containing a single quote (`'`) and arbitrary PowerShell syntax could
result in unintended command execution during a directory scan that includes such a
specially named file.

**Affected versions:** v4.0.6 – v4.2.0  
**Fixed in:** v4.2.1  

**Patch:**
```python
# Before (v4.2.0)
f"(Get-AuthenticodeSignature -FilePath '{filepath}').Status"

# After (v4.2.1)
safe_path = filepath.replace("'", "''")
f"(Get-AuthenticodeSignature -LiteralPath '{safe_path}').Status"
```

**Attack surface:**  
An attacker would need to place a specially crafted file name containing PowerShell
syntax in a directory that the victim subsequently scans. Exploitation requires
local file system access to the scanned directory. Remote exploitation is not possible
in the default usage model.
