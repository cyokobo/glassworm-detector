# Glassworm Detector v4.2.1 — Security Patch Release

> **This is a security patch release. Upgrading from v4.2.0 is strongly recommended.**

---

## What's changed

### 🔒 Security fix: PowerShell command injection (GWSEC-2026-001)

**Severity:** Medium | **Type:** Command Injection (CWE-78)

In v4.2.0 and earlier, the Authenticode signature check built a PowerShell command
string by directly inserting the file path without escaping:

```python
# Vulnerable (v4.2.0)
f"(Get-AuthenticodeSignature -FilePath '{filepath}').Status"
```

A file with a specially crafted name containing a single quote and PowerShell code —
for example `evil'; Start-Process calc #.exe` — could cause that code to run when
the file is scanned.

**Fix applied in v4.2.1:**
- Single quotes in the path are now escaped (`'` → `''`)
- Switched to `-LiteralPath` to prevent wildcard expansion

```python
# Fixed (v4.2.1)
safe_path = filepath.replace("'", "''")
f"(Get-AuthenticodeSignature -LiteralPath '{safe_path}').Status"
```

### 🗑️ Temp file cleanup on exit

When the scan target directory was inaccessible, the result CSV was saved to
`%TEMP%` and never deleted. The app now removes it automatically on close.

---

## Who is affected?

Users of v4.0.6 through v4.2.0 who scan directories that may contain files with
single quotes in their names (e.g., files downloaded from the internet, files with
apostrophes in their names).

---

## Upgrade

Download `glassworm_detector_v4_2_1.exe` below and replace your existing installation.
No settings migration is required — `glassworm_settings.json` is fully compatible.

---

## File hashes

| File | SHA-256 |
|------|---------|
| `glassworm_detector_v4_2_1.exe` | `B02A524D141DE1713EEC6B16B874B99102FC3E2FC1E8EEEE6D14BC85FE1DE7EB` |

ダウンロード後に PowerShell で確認できます:
```powershell
Get-FileHash glassworm_detector_v4_2_1.exe -Algorithm SHA256
```

---

## Full changelog

See [CHANGELOG.md](../CHANGELOG.md) for the complete history.
