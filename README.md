# Glassworm Detector / グラスワーム検出ツール

<p align="center">
  <img src="splash.png" width="480" alt="Glassworm Detector splash screen"/>
</p>

A Windows security scanning tool that detects Unicode control characters (BiDi, zero-width, homoglyphs) embedded in executables and source code files.

Windows向けセキュリティスキャンツールです。実行ファイル（exe/dll）およびソースコードに埋め込まれたUnicode制御文字（BiDi制御文字・ゼロ幅文字・同形異字）を検出します。

---

## Features / 機能

- **BiDi control character detection** — Detects Trojan Source attacks (CVE-2021-42574)  
  **双方向制御文字の検出** — Trojan Source攻撃（CVE-2021-42574）を検出
- **Zero-width character detection** — Invisible characters in identifiers and strings  
  **ゼロ幅文字の検出** — 識別子や文字列に含まれる不可視文字
- **Homoglyph detection** — Cyrillic/Greek characters disguised as Latin  
  **同形異字の検出** — キリル・ギリシャ文字によるラテン文字偽装
- **Binary support** — Scans PE section structure of `.exe` / `.dll` files  
  **バイナリ対応** — `.exe` / `.dll` のPEセクション構造を解析
- **Multilingual UI** — Japanese / English / Español / 中文(简体)  
  **多言語UI** — 日本語 / English / Español / 中文(简体)
- **Section-aware filtering** — Reduces false positives for `.rdata` / `.rsrc` sections  
  **セクション別フィルタ** — `.rdata` / `.rsrc` の誤検知を軽減
- **Digital signature check** — Downgrade threat level for validly signed files  
  **デジタル署名チェック** — 署名済みファイルの脅威レベルを自動格下げ

---

## Download / ダウンロード

**→ [Latest Release](https://github.com/cyokobo/glassworm-detector/releases/latest)**

ダウンロードしたZIPを展開して `glassworm_detector_vX.X.X.exe` を実行するだけです。  
インストール不要のスタンドアロンEXEです。

---

## Requirements / 動作環境

| | |
|---|---|
| OS | Windows 10 / 11 (64-bit) |
| Installation | Not required — standalone EXE / インストール不要 |
| PowerShell | Required for digital signature feature / 署名確認機能に使用（Windows標準） |

---

## Package Contents / 同梱ファイル

```
glassworm_detector_vX.X.X.exe   Main executable / 本体
glassworm_i18n.csv              Language file — place in same folder as EXE
                                多言語ファイル — EXEと同じフォルダに置いてください
Test_files_set/                 Sample files for testing / 動作確認用サンプル
LICENSE                         MIT License
readme.txt                      Manual (Japanese & English) / 説明書
```

---

## Quick Start / 使い方

1. Launch `glassworm_detector_vX.X.X.exe`
2. Set **Scan Target** (folder or file) / スキャン対象を指定
3. Optionally set **CSV Output** folder / CSV出力先を指定（省略可）
4. Click **Start Scan** / スキャン開始をクリック
5. Review results — double-click any row for help / 行をダブルクリックでヘルプ表示

### Language Switching / 言語切替
Click the **Language** button (top-right) → select `glassworm_i18n.csv` → choose language → Apply.

---

## Scan Options / スキャン設定オプション

| Option | Description |
|--------|-------------|
| **Max File Size** | Skip files larger than N MB (default: 512 MB) |
| **Downgrade .rdata/.rsrc to Info** | Reduces false positives for multilingual apps (e.g. MS Office) |
| **Downgrade Signed Files** | Lowers threat level by one for validly signed files (uses PowerShell) |

---

## Severity Levels / 深刻度

| Level | Meaning |
|-------|---------|
| 🔴 **Danger / 危険** | Control characters that may affect execution (BiDi chars in string constants) |
| 🟡 **Warning / 注意** | Limited impact but unexpected characters present (zero-width chars) |
| 🔵 **Info / 情報** | Reference information (homoglyph candidates, machine-code false positives) |

---

## Building from Source / ソースからビルド

```bash
# Install dependencies
pip install pillow pyinstaller

# Generate splash image
python make_splash_png.py

# Build EXE
pyinstaller glassworm_detector.spec
```

Or build without spec file:
```bash
pyinstaller --onefile --noconsole --splash splash.png glassworm_detector.py
```

---

## Test Files / サンプルファイル

The `Test_files_set/` folder contains pre-made samples to verify the tool works correctly.

| File | Injected Content | Expected |
|------|-----------------|----------|
| `test_infected.exe` | BiDi + Zero-Width + Homoglyph | 🔴🟡🔵 |
| `test_infected2.exe` | Zero-Width + Homoglyph | 🟡🔵 |
| `test_clean.exe` | None | 0 detections |
| `test_infected.dll` | BiDi control chars | 🔴 |
| `test_infected2.dll` | Zero-width chars | 🟡 |
| `test_infected3.dll` | Homoglyph (Cyrillic) | 🔵 |
| `test_infected_full.dll` | All techniques | 🔴🟡🔵 |
| `test_clean.dll` | None | 0 detections |
| `sample_bidi.py` | BiDi chars | 🔴 |
| `sample_zwc.js` | Zero-width chars | 🟡 |
| `sample_homoglyph.py` | Cyrillic disguise | 🔵 |
| `sample_combined.java` | All techniques | 🔴🟡🔵 |
| `sample_clean.py` | None | 0 detections |

---

## License / ライセンス

Copyright (c) 2026 cyokobo  
Released under the [MIT License](LICENSE).

---

## Changelog / 更新履歴

### v4.2.0
- Added section filter option: downgrade `.rdata`/`.rsrc` detections to Info
- Added digital signature check: auto-downgrade validly signed files
- Fixed CSV export (was producing empty files)

### v4.1.0
- Fixed CSV export button (now saves directly to configured folder)

### v4.0.9
- Internationalized help window (Japanese / English)

### v4.0.8
- Fixed language switching persistence across restarts
- Language button always displays in English

### v4.0.7
- Fixed UI string refresh after language switch
- Added `make_splash_png.py` for auto-versioned splash image
