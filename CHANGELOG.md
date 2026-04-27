# Changelog

All notable changes to Glassworm Detector are documented in this file.  
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).  
This project uses [Semantic Versioning](https://semver.org/).

---

## [v4.2.1] - 2026-04-27

### Security

- **Fix: PowerShell command injection in Authenticode signature check**  
  The `_check_has_valid_signature` method was building a PowerShell `-Command` string
  by directly interpolating `filepath` without escaping.  
  A file path containing a single quote (`'`) followed by arbitrary PowerShell syntax
  could cause unintended command execution.  
  - Single quotes in the file path are now escaped by doubling (`'` → `''`).  
  - Switched from `-FilePath` to `-LiteralPath` to also prevent wildcard expansion.

### Fixed

- **Temporary CSV file is now deleted on app exit**  
  When the scan target directory was unavailable, the result CSV was written to the
  system temp folder (`%TEMP%`) and was never cleaned up.  
  A `WM_DELETE_WINDOW` handler now removes the temp CSV automatically when the
  application closes.

---

## [v4.2.0] - 2026-04-07

### Added

- Source code + Windows binary (exe/dll) combined scan support.
- Memory-efficient chunked reading (8 MB chunks) with GC integration.
- File size limit guard (default 512 MB) to prevent excessive memory use.
- PE section analysis: severity is now adjusted per section (`.text` → demoted to Info).
- Embedded framework detection (PyInstaller, Electron) with overlay skip.
- MD5 / SHA256 hash display for binary scan results.
- Authenticode digital signature check — findings for signed files are downgraded.
- Predicted display string column (best-effort encoding detection for binary context).
- i18n CSV support for UI language switching.

### Changed

- UTF-16LE boundary validity check added to reduce false positives in binary scan.
- UTF-8 control character boundary check (`_is_valid_utf8_control`) added.

---

## [v4.1.0] - 2026-03

### Added

- Binary scan: UTF-16LE string extraction and control character detection.
- Overlap buffer across chunk boundaries to catch split multi-byte sequences.

---

## [v4.0.9] - 2026-02

### Added

- Homoglyph detection (Cyrillic, Greek, full-width ASCII) in source and binary files.

---

## [v4.0.8] - 2026-02

### Fixed

- False positive reduction for `.text` section binary findings.

---

## [v4.0.7] - 2026-01

### Added

- Directory recursive scan with per-file progress callback.
- CSV export with UTF-8 BOM encoding for Excel compatibility.

---

## [v4.0.6] - 2026-01

### Added

- Initial release: source code BiDi control character and zero-width character detection.
- GUI built with tkinter/ttk.
