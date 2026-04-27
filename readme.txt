================================================================================
  グラスワーム検出ツール v4.2.0
  Glassworm Detector v4.2.0
================================================================================

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  【日本語】
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

■ ツール概要
  Unicode 制御文字（BiDi 制御文字・ゼロ幅文字・同形異字）を検出するセキュリティ
  スキャンツールです。Windows 実行ファイル（exe/dll）およびソースコードファイル
  を対象に、いわゆる「Trojan Source（トロイの木馬ソース）」攻撃に用いられる
  不正な文字の埋め込みを検出します。

■ 動作環境
  - OS      : Windows 10 / 11（64bit）
  - 必要ソフト : なし（インストール不要のスタンドアロン EXE）
  - 署名確認機能を使用する場合は PowerShell が必要です（Windows 標準搭載）

■ 同梱ファイル
  glassworm_detector_v4_2_0.exe  ... 本ツール本体
  glassworm_i18n.csv             ... 多言語表示用ファイル（英語・スペイン語・
                                     中国語(簡体字)での表示に必要）
  Test_files_set\                ... 動作確認用サンプルファイル一式
  readme.txt                     ... このファイル

  ※ glassworm_i18n.csv は EXE と同じフォルダに置いてください。
    別のフォルダに移動すると多言語切替機能が使えなくなります。

■ 基本的な使い方
  1. glassworm_detector_v4_2_0.exe をダブルクリックで起動します。
  2. 「スキャン対象」欄にスキャンしたいフォルダまたはファイルのパスを入力するか、
     「フォルダ」「ファイル」ボタンで選択します。
  3. 必要に応じて「CSV出力先」フォルダを指定します（省略時はスキャン対象と
     同じフォルダに自動保存されます）。
  4. 「スキャン開始」ボタンをクリックします。
  5. スキャン完了後、結果一覧が表示されます。
     行をダブルクリックすると、その検出タイプのヘルプが表示されます。

■ 言語切替
  1. 右上の「Language」ボタンをクリックします。
  2. ファイル選択ダイアログで glassworm_i18n.csv を選択します。
  3. リストから使用言語（English / Español / 中文(简体) など）を選択します。
  4. 「適用」ボタンを押すと切り替わります。
  対応言語：日本語 / English / Español / 中文(简体)

■ スキャン設定オプション
  [1ファイルの上限サイズ]
    この MB 数を超えるファイルはスキャンをスキップします（デフォルト: 512MB）。
    大きなバイナリによるメモリ不足を防ぐための設定です。

  [.rdata/.rsrc を情報に格下げ]
    チェックすると、バイナリの読み取り専用データ・リソースセクション内の検出を
    「危険」「注意」から「情報」に格下げします。
    Microsoft Office など多言語対応アプリのスキャン時に誤検知を減らせます。

  [署名済みファイルを格下げ]
    チェックすると、有効な Windows デジタル署名（Authenticode）を持つファイルの
    検出を 1 段階格下げします（危険→注意、注意→情報）。
    PowerShell の Get-AuthenticodeSignature を使用します。

■ CSV エクスポート
  スキャン完了後、「CSV出力先」フォルダに自動で結果ファイルが作成されます。
  追加で「CSVエクスポート」ボタンを押すと、同フォルダに
  glassworm_report_YYYYMMDDHHMMSS.csv という名前で保存されます。

■ 検出の深刻度
  危険  ... 実行に影響する可能性のある制御文字（BiDi 制御文字など）
  注意  ... 影響は限定的だが意図しない文字が存在（ゼロ幅文字など）
  情報  ... 参考情報（同形異字候補など）

■ 動作確認用サンプルファイルについて（Test_files_set フォルダ）
  ファイル名                  混入内容                検出の目安
  test_infected.exe       BiDi + ゼロ幅 + 同形異字  危険・注意・情報
  test_infected2.exe      ゼロ幅 + 同形異字          注意・情報
  test_clean.exe          汚染なし                   検出 0 件
  test_infected.dll       BiDi 制御文字複数          危険
  test_infected2.dll      ゼロ幅文字複数             注意
  test_infected3.dll      同形異字                   情報
  test_infected_full.dll  全手法複合                 危険・注意・情報
  test_clean.dll          汚染なし                   検出 0 件
  sample_bidi.py          BiDi 制御文字              危険
  sample_zwc.js           ゼロ幅文字                 注意
  sample_homoglyph.py     キリル文字偽装             情報
  sample_combined.java    全手法複合                 危険・注意・情報
  sample_clean.py         汚染なし                   検出 0 件

■ ライセンス（MIT License）
  Copyright (c) 2026 cyokobo

  本ソフトウェアは MIT ライセンスのもとで配布されます。
  個人利用・商用利用・再配布・改変・サブライセンスをすべて無償で許可します。
  ただし、ソースコードおよびバイナリを配布する際は上記の著作権表示と
  本ライセンス文（LICENSE ファイル）を必ず含めてください。

  本ソフトウェアは「現状のまま」提供されます。著作者は本ソフトウェアの
  使用により生じた損害について一切の責任を負いません。

  詳細は同梱の LICENSE ファイルをご参照ください。
  GitHub: https://github.com/cyokobo

■ 免責事項
  本ツールは検出を目的としており、ファイルを変更・削除する機能はありません。
  検出結果はセキュリティ専門家による確認を推奨します。
  特に多言語対応アプリ（Microsoft Office 等）では誤検知が発生することがあります。

■ バージョン
  v4.2.0  対応形式：exe / dll / sys + py / js / ts / go / c / cpp 他


━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
  [English]
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

■ Overview
  A security scanning tool that detects Unicode control characters (BiDi control
  characters, zero-width characters, and homoglyph candidates) embedded in files.
  It scans Windows executables (exe/dll) and source code files for suspicious
  character injections used in "Trojan Source" (CVE-2021-42574) attacks.

■ System Requirements
  - OS       : Windows 10 / 11 (64-bit)
  - Required : None (standalone EXE, no installation needed)
  - PowerShell is required for the digital signature checking feature
    (built into Windows by default)

■ Package Contents
  glassworm_detector_v4_2_0.exe  ... Main executable
  glassworm_i18n.csv             ... Multilingual display file (required for
                                     English / Spanish / Chinese display)
  Test_files_set\                ... Sample files for testing
  readme.txt                     ... This file

  NOTE: Keep glassworm_i18n.csv in the same folder as the EXE.
        Moving it to a different folder will disable language switching.

■ Basic Usage
  1. Double-click glassworm_detector_v4_2_0.exe to launch.
  2. Enter the path to a folder or file in the "Scan Target" field, or use the
     "Folder" / "File" buttons to browse.
  3. Optionally set a "CSV Output" folder (if left blank, results are saved to
     the same location as the scan target).
  4. Click the "Start Scan" button.
  5. Results appear when the scan completes.
     Double-click any row to open its help page.

■ Language Switching
  1. Click the "Language" button in the top-right corner.
  2. In the file dialog, select glassworm_i18n.csv.
  3. Choose a language from the list (English / Espanol / Chinese, etc.).
  4. Click "Apply" to switch.
  Supported languages: Japanese / English / Espanol / Chinese Simplified

■ Scan Options
  [Max File Size]
    Files larger than this value (MB) are skipped (default: 512 MB).
    Prevents out-of-memory errors when scanning large binaries.

  [Downgrade .rdata/.rsrc to Info]
    When checked, detections in the binary's read-only data and resource
    sections are downgraded from Danger/Warning to Info.
    Reduces false positives when scanning multilingual apps such as
    Microsoft Office.

  [Downgrade Signed Files]
    When checked, detections in files with a valid Windows digital signature
    (Authenticode) are downgraded one level (Danger to Warning, Warning to
    Info). Uses PowerShell Get-AuthenticodeSignature.

■ CSV Export
  After scanning, a result CSV file is automatically created in the configured
  CSV output folder. Clicking "Export CSV" saves an additional copy named
  glassworm_report_YYYYMMDDHHMMSS.csv to the same folder.

■ Severity Levels
  Danger  ... Control characters that may affect execution (BiDi chars, etc.)
  Warning ... Limited impact but unexpected characters present (zero-width, etc.)
  Info    ... Reference information (homoglyph candidates, etc.)

■ Test Files (Test_files_set folder)
  File                        Injected Content          Expected Result
  test_infected.exe       BiDi + Zero-Width + Homoglyph  Danger/Warning/Info
  test_infected2.exe      Zero-Width + Homoglyph         Warning/Info
  test_clean.exe          None                           0 detections
  test_infected.dll       Multiple BiDi chars            Danger
  test_infected2.dll      Multiple zero-width chars      Warning
  test_infected3.dll      Homoglyph (Cyrillic)           Info
  test_infected_full.dll  All techniques combined        Danger/Warning/Info
  test_clean.dll          None                           0 detections
  sample_bidi.py          BiDi control chars             Danger
  sample_zwc.js           Zero-width chars               Warning
  sample_homoglyph.py     Cyrillic disguise              Info
  sample_combined.java    All techniques combined        Danger/Warning/Info
  sample_clean.py         None                           0 detections

■ License (MIT License)
  Copyright (c) 2026 cyokobo

  This software is distributed under the MIT License.
  You are free to use, copy, modify, merge, publish, distribute, sublicense,
  and/or sell copies of the Software, including for commercial purposes,
  at no charge.
  When distributing source code or binaries, you must include the above
  copyright notice and this license (the LICENSE file).

  THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND.
  The author shall not be liable for any damages arising from the use of
  this software.

  See the LICENSE file included in this package for full license text.
  GitHub: https://github.com/cyokobo

■ Disclaimer
  This tool is for detection purposes only and does not modify or delete files.
  Detection results should be reviewed by a qualified security professional.
  False positives may occur, especially with legitimate multilingual applications
  (Microsoft Office, etc.).

■ Version
  v4.2.0  Supported formats: exe / dll / sys + py / js / ts / go / c / cpp etc.


================================================================================
