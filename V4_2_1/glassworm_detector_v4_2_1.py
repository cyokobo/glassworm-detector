"""
グラスワーム検出ツール v4.2.1
Glassworm Detector v4.2.1

Copyright (c) 2026 cyokobo
Released under the MIT License.
https://github.com/cyokobo

ソースコード + Windows バイナリ (exe/dll) 対応版
メモリ効率改善版 - チャンク読み込み・ファイルサイズ制限・gc対応
"""

APP_VERSION = "v4.2.1"  # バージョン番号 (ここだけ変更すれば全体に反映)
APP_NAME    = "グラスワーム検出ツール"

import tkinter as tk
from tkinter import ttk, filedialog, messagebox
import os
import gc
import csv
import struct
import subprocess
import unicodedata
from pathlib import Path
from datetime import datetime
from threading import Thread


# ===== 設定 =====

# 1ファイルあたりの最大読み込みサイズ (デフォルト: 512MB)
MAX_FILE_SIZE_MB = 512
MAX_FILE_SIZE    = MAX_FILE_SIZE_MB * 1024 * 1024

# バイナリ読み込みチャンクサイズ (8MB単位で処理)
CHUNK_SIZE = 8 * 1024 * 1024

# オーバーラップサイズ (チャンク境界をまたぐ文字列を検出するため)
OVERLAP_SIZE = 64

# 画面表示の上限件数 (CSVには全件書き出す)
MAX_DISPLAY = 10000


# ===== 検出対象定義 =====

BIDI_CONTROLS = {
    0x202A: "LEFT-TO-RIGHT EMBEDDING",
    0x202B: "RIGHT-TO-LEFT EMBEDDING",
    0x202C: "POP DIRECTIONAL FORMATTING",
    0x202D: "LEFT-TO-RIGHT OVERRIDE",
    0x202E: "RIGHT-TO-LEFT OVERRIDE",
    0x2066: "LEFT-TO-RIGHT ISOLATE",
    0x2067: "RIGHT-TO-LEFT ISOLATE",
    0x2068: "FIRST STRONG ISOLATE",
    0x2069: "POP DIRECTIONAL ISOLATE",
    0x200F: "RIGHT-TO-LEFT MARK",
    0x200E: "LEFT-TO-RIGHT MARK",
}

ZERO_WIDTH_CHARS = {
    0x200B: "ZERO WIDTH SPACE",
    0x200C: "ZERO WIDTH NON-JOINER",
    0x200D: "ZERO WIDTH JOINER",
    0xFEFF: "ZERO WIDTH NO-BREAK SPACE (BOM)",
    0x00AD: "SOFT HYPHEN",
}

HOMOGLYPH_RANGES = [
    (0x0400, 0x04FF, "キリル文字"),
    (0x0370, 0x03FF, "ギリシャ文字"),
    (0xFF01, 0xFF5E, "全角ASCII"),
]

SOURCE_EXTENSIONS = {
    ".py", ".js", ".ts", ".jsx", ".tsx",
    ".go", ".rs", ".c", ".cpp", ".h", ".hpp",
    ".java", ".kt", ".swift", ".rb", ".php",
    ".cs", ".sh", ".bash", ".yml", ".yaml",
    ".json", ".xml", ".html", ".css",
}

BINARY_EXTENSIONS = {".exe", ".dll", ".sys", ".ocx", ".scr"}


# ===== ソースコードスキャン =====

def scan_text_line(line, line_num, filepath):
    findings = []
    for i, ch in enumerate(line):
        cp = ord(ch)
        if cp in BIDI_CONTROLS:
            findings.append({
                "severity": "危険",
                "type": "双方向制御文字",
                "file": filepath,
                "location": f"行 {line_num} 列 {i+1}",
                "codepoint": f"U+{cp:04X}",
                "name": BIDI_CONTROLS[cp],
                "context": line.rstrip()[:80],
                "scan_method": "テキスト解析",
            })
        elif cp in ZERO_WIDTH_CHARS:
            findings.append({
                "severity": "注意",
                "type": "ゼロ幅文字",
                "file": filepath,
                "location": f"行 {line_num} 列 {i+1}",
                "codepoint": f"U+{cp:04X}",
                "name": ZERO_WIDTH_CHARS[cp],
                "context": line.rstrip()[:80],
                "scan_method": "テキスト解析",
            })
        elif cp > 127:
            for start, end, label in HOMOGLYPH_RANGES:
                if start <= cp <= end:
                    findings.append({
                        "severity": "情報",
                        "type": f"同形異字候補 ({label})",
                        "file": filepath,
                        "location": f"行 {line_num} 列 {i+1}",
                        "codepoint": f"U+{cp:04X}",
                        "name": unicodedata.name(ch, "UNKNOWN"),
                        "context": line.rstrip()[:80],
                        "scan_method": "テキスト解析",
                    })
                    break
    return findings


def scan_source_file(filepath):
    results = []
    try:
        with open(filepath, "r", encoding="utf-8", errors="replace") as f:
            for line_num, line in enumerate(f, start=1):
                results.extend(scan_text_line(line, line_num, filepath))
    except Exception as e:
        results.append({
            "severity": "注意", "type": "読み取りエラー",
            "file": filepath, "location": "-",
            "codepoint": "-", "name": str(e), "context": "",
            "scan_method": "テキスト解析",
        })
    return results



def _is_valid_utf16le_string(chunk, str_offset, codepoints):
    """
    UTF-16LE文字列の境界正当性を検証する。

    正当なUTF-16LE文字列の特徴:
    - 2バイト単位で構成される
    - ASCII文字は 0xXX 0x00 のパターン (上位バイトがNULL)
    - 文字列の前後はNULLバイト (00 00) で区切られることが多い

    境界ずれの特徴:
    - ASCII文字の場合、上位バイトが 0x00 でなく別の値になる
    - 本来別々の文字の下位/上位バイトが組み合わさる
    """
    if not codepoints or str_offset < 0:
        return True  # 確認できない場合は通す

    # ASCII文字が含まれる場合、上位バイト(奇数バイト)が0x00かチェック
    ascii_cps = [cp for cp in codepoints if 0x20 <= cp <= 0x7E]
    if not ascii_cps:
        return True  # ASCII文字なし -> 判定スキップ

    # 実際のバイト列を確認
    end = str_offset + len(codepoints) * 2
    if end > len(chunk):
        return True

    raw = chunk[str_offset:end]
    # ASCII範囲のコードポイントに対応する奇数インデックスが0x00かチェック
    null_upper = 0
    non_null_upper = 0
    for j in range(0, len(raw) - 1, 2):
        lo = raw[j]
        hi = raw[j + 1]
        if 0x20 <= lo <= 0x7E:  # ASCII文字の下位バイト
            if hi == 0x00:
                null_upper += 1
            else:
                non_null_upper += 1

    if null_upper + non_null_upper == 0:
        return True  # ASCII文字なし

    # ASCII文字の上位バイトが50%以上0x00 -> 正当なUTF-16LE
    ratio = null_upper / (null_upper + non_null_upper)
    return ratio >= 0.5


def _is_valid_utf8_control(raw_bytes, ctrl_offset, ctrl_len):
    """
    UTF-8制御文字のバイト境界正当性を検証する。

    正当なUTF-8シーケンスの特徴:
    - マルチバイト文字の後続バイトは 0x80-0xBF の範囲
    - 3バイト文字(U+2000台): 0xE2 0x80-0x9F 0x80-0xBF

    境界ずれの特徴:
    - 前後のバイトが偶然 0xE2 + 0x80 + 0xXX の並びになる
    - 実際には別々の文字列の断片
    """
    if ctrl_offset < 0 or ctrl_offset + ctrl_len > len(raw_bytes):
        return True

    seq = raw_bytes[ctrl_offset:ctrl_offset + ctrl_len]
    if len(seq) < 2:
        return True

    # 3バイトUTF-8 (U+0800 - U+FFFF): 0xE? 0x8?-0xBF 0x80-0xBF
    if ctrl_len == 3:
        if not (0xE0 <= seq[0] <= 0xEF):
            return False
        if not (0x80 <= seq[1] <= 0xBF):
            return False
        if not (0x80 <= seq[2] <= 0xBF):
            return False
        # 前後バイトの確認
        if ctrl_offset > 0:
            prev = raw_bytes[ctrl_offset - 1]
            # 前バイトが継続バイト(0x80-0xBF)でない or 印字可能ASCIIなら境界OK
            if 0x80 <= prev <= 0xBF:
                # 前バイトが継続バイト -> 本来は別のマルチバイト文字の一部
                return False
        return True

    return True



# ===== 表示予想文字列生成 =====

# 試行するエンコーディング (優先度順)
DECODE_CANDIDATES = [
    ("UTF-8",     "utf-8"),
    ("Shift-JIS", "shift_jis"),
    ("UTF-16LE",  "utf-16-le"),
    ("UTF-16BE",  "utf-16-be"),
    ("Latin-1",   "latin-1"),
    ("CP932",     "cp932"),
]

# 制御文字の可視化マップ
CTRL_VISIBLE = {
    0x202A: "[LRE]", 0x202B: "[RLE]", 0x202C: "[PDF]",
    0x202D: "[LRO]", 0x202E: "[RLO]",
    0x2066: "[LRI]", 0x2067: "[RLI]", 0x2068: "[FSI]",
    0x2069: "[PDI]", 0x200E: "[LRM]", 0x200F: "[RLM]",
    0x200B: "[ZWS]", 0x200C: "[ZWNJ]", 0x200D: "[ZWJ]",
    0xFEFF: "[BOM]", 0x00AD: "[SHY]",
}


def _score_decoded(text):
    """
    デコード結果の「らしさ」をスコア化する。
    印字可能文字の割合・日本語・英語の自然さを評価する。
    """
    if not text:
        return -1
    printable = sum(1 for c in text
                    if c.isprintable() and ord(c) >= 0x20)
    ratio = printable / len(text)
    if ratio < 0.5:
        return -1

    score = ratio * 100

    # 英数字・記号が多いほど高スコア (プログラム文字列らしい)
    ascii_count = sum(1 for c in text if 0x20 <= ord(c) <= 0x7E)
    score += (ascii_count / len(text)) * 50

    # 日本語が含まれていても加点
    jp_count = sum(1 for c in text
                   if 0x3040 <= ord(c) <= 0x9FFF
                   or 0xFF00 <= ord(c) <= 0xFFEF)
    score += (jp_count / len(text)) * 30

    # 制御文字・特殊文字が多いと減点
    ctrl_count = sum(1 for c in text
                     if ord(c) < 0x20 and c not in "\t\n\r")
    score -= (ctrl_count / len(text)) * 80

    return score


def _make_visible(text):
    """制御文字を可視化して表示用文字列を生成する"""
    result = []
    for c in text:
        cp = ord(c)
        if cp in CTRL_VISIBLE:
            result.append(CTRL_VISIBLE[cp])
        elif cp < 0x20 and c not in "\t\n":
            result.append(f"[^{chr(cp+64)}]")
        else:
            result.append(c)
    return "".join(result)


def predict_display_string(context, scan_method):
    """
    contextの16進ダンプから表示予想文字列を生成する。

    バイナリ解析の場合のみ動作する。
    複数エンコーディングを試し、最もらしいものを返す。
    戻り値: (予想文字列, 使用エンコーディング) または ("", "")
    """
    if not context or "バイナリ解析" not in scan_method:
        return "", ""

    # contextから16進バイト列を抽出
    import re
    # <U+XXXX> 形式の制御文字も含めてバイト列を再構築
    hex_parts = re.findall(r"([0-9A-Fa-f]{2,4})|<U\+([0-9A-Fa-f]{4,6})>",
                           context)
    if not hex_parts:
        return "", ""

    raw = bytearray()
    for hex_str, uni_str in hex_parts:
        if uni_str:
            # <U+XXXX> -> UTF-8バイト列に変換
            try:
                cp = int(uni_str, 16)
                raw += chr(cp).encode("utf-8", errors="replace")
            except Exception:
                pass
        elif hex_str:
            # 16進文字列 -> バイト列
            h = hex_str.zfill(len(hex_str) + len(hex_str) % 2)
            try:
                for j in range(0, len(h), 2):
                    raw.append(int(h[j:j+2], 16))
            except Exception:
                pass

    if not raw:
        return "", ""

    # 各エンコーディングで試す
    best_score = -1
    best_text  = ""
    best_enc   = ""

    for enc_name, enc_code in DECODE_CANDIDATES:
        try:
            text = raw.decode(enc_code, errors="replace")
            score = _score_decoded(text)
            # UTF-8はボーナス (最も信頼性が高い)
            if enc_code == "utf-8":
                score += 20
            # デコードエラー文字 (U+FFFD) が多い場合は減点
            replacement_ratio = text.count("\ufffd") / max(len(text), 1)
            score -= replacement_ratio * 60
            if score > best_score:
                best_score = score
                best_text  = text
                best_enc   = enc_name
        except Exception:
            continue

    if best_score < 30 or not best_text:
        return "", ""

    # 制御文字を可視化して返す
    visible = _make_visible(best_text[:50])
    return visible, best_enc



def compute_file_hash(filepath, mode="MD5"):
    """ファイルのMD5またはSHA256ハッシュを計算する"""
    import hashlib
    try:
        h = hashlib.md5() if mode == "MD5" else hashlib.sha256()
        with open(filepath, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return ""

# ===== バイナリスキャン (チャンク処理・メモリ効率化) =====

def check_chunk_utf16(chunk, chunk_offset, filepath, pe_sections=None):
    """チャンク内のUTF-16LE文字列を検査 (リストを作らず逐次処理)"""
    findings = []
    i = 0
    buf_cps = []
    buf_start = 0

    while i + 2 <= len(chunk):
        cp = struct.unpack_from("<H", chunk, i)[0]

        # 文字列の継続判定: 印字可能 or 検出対象
        is_printable = (0x20 <= cp <= 0xFFFF)
        is_target    = (cp in BIDI_CONTROLS or cp in ZERO_WIDTH_CHARS)
        is_homoglyph = any(s <= cp <= e for s, e, _ in HOMOGLYPH_RANGES)

        if is_printable or is_target or is_homoglyph:
            if not buf_cps:
                buf_start = i
            buf_cps.append(cp)
        else:
            # 文字列終端 -> バッファを境界チェック付きで検査
            if len(buf_cps) >= 4:
                if _is_valid_utf16le_string(chunk, buf_start, buf_cps):
                    _check_codepoints(buf_cps, chunk_offset + buf_start,
                                      filepath, "UTF-16LE", findings, pe_sections)
            buf_cps = []
        i += 2

    # 末尾残り
    if len(buf_cps) >= 4:
        if _is_valid_utf16le_string(chunk, buf_start, buf_cps):
            _check_codepoints(buf_cps, chunk_offset + buf_start,
                              filepath, "UTF-16LE", findings, pe_sections)

    return findings


def check_chunk_utf8(chunk, chunk_offset, filepath, pe_sections=None):
    """チャンク内のUTF-8/ASCII文字列を検査 (逐次処理)"""
    findings = []
    i = 0
    buf = bytearray()
    buf_start = 0

    while i < len(chunk):
        b = chunk[i]
        if 0x09 <= b <= 0x7E or b >= 0x80:
            if not buf:
                buf_start = i
            buf.append(b)
        else:
            if len(buf) >= 4:
                try:
                    text = buf.decode("utf-8", errors="replace")
                    cps = [ord(c) for c in text]
                    # UTF-8境界チェック付きで検査
                    _check_codepoints_utf8_validated(
                        cps, buf, chunk_offset + buf_start,
                        filepath, findings, pe_sections)
                except Exception:
                    pass
            buf = bytearray()
        i += 1

    if len(buf) >= 4:
        try:
            text = buf.decode("utf-8", errors="replace")
            cps = [ord(c) for c in text]
            _check_codepoints_utf8_validated(
                cps, buf, chunk_offset + buf_start,
                filepath, findings, pe_sections)
        except Exception:
            pass

    return findings



# ===== PEセクション解析 =====

# セクション名ごとの性質定義
SECTION_INFO = {
    ".text":   ("機械語",       "誤検知の可能性大 - CPU命令列のバイト値が偶然一致",  "低"),
    ".rdata":  ("読み取り専用データ", "文字列定数・リソース - 実際に使用される可能性あり", "中"),
    ".data":   ("初期化済みデータ", "グローバル変数等 - 実行時に参照される可能性あり",   "中"),
    ".rsrc":   ("リソース",     "アイコン・画像等のバイナリデータ - 誤検知の可能性あり", "低"),
    ".idata":  ("インポート",   "DLL関数名 - 実行時に参照される",                      "中"),
    ".edata":  ("エクスポート", "公開関数名 - 外部から呼び出される",                    "中"),
    ".pdata":  ("例外処理",     "例外ハンドラ情報 - 誤検知の可能性あり",               "低"),
    ".reloc":  ("再配置",       "アドレス再配置情報 - 誤検知の可能性大",               "低"),
    ".tls":    ("スレッドローカル", "スレッド変数 - 実行時に参照される可能性あり",      "中"),
}

# Electronなどスクリプト埋め込み系の特徴セクション
SCRIPT_SECTION_HINTS = {".asar", "app.asar", "resources"}


# PyInstaller / zlib 関連シグネチャ
PYINSTALLER_SIG   = b"MEI\x0c\x0b\x0a\x0b\x0e"
ZLIB_HEADERS      = (b"\x78\xda", b"\x78\x9c", b"\x78\x01", b"\x78\x5e")

# 埋め込みフレームワーク判定用
EMBEDDED_FRAMEWORK_SIGS = {
    b"MEI\x0c\x0b\x0a\x0b\x0e": "PyInstaller",
    b"PYZ\x00":                      "PyInstaller (PYZ)",
    b"Electron Framework":            "Electron",
    b"NWJSAPP":                       "NW.js",
}


def parse_pe_sections(filepath):
    """
    PEヘッダを解析してセクション情報とオーバーレイ情報を返す。
    戻り値: (sections, overlay_offset, framework_name)
      sections       : list of dict
      overlay_offset : セクション外データの開始オフセット (なければ None)
      framework_name : 検出されたフレームワーク名 (なければ None)
    """
    sections = []
    try:
        with open(filepath, "rb") as f:
            file_size = os.path.getsize(filepath)
            # MZ確認
            if f.read(2) != b"MZ":
                return [], None, None
            f.seek(0x3C)
            pe_offset = struct.unpack("<I", f.read(4))[0]
            f.seek(pe_offset)
            if f.read(4) != b"PE\x00\x00":
                return [], None, None
            machine      = struct.unpack("<H", f.read(2))[0]
            num_sections = struct.unpack("<H", f.read(2))[0]
            f.read(12)
            opt_hdr_size = struct.unpack("<H", f.read(2))[0]
            f.read(2)
            f.read(opt_hdr_size)
            for _ in range(min(num_sections, 96)):
                raw_name = f.read(8)
                name     = raw_name.rstrip(b"\x00").decode("ascii", errors="replace")
                vsize    = struct.unpack("<I", f.read(4))[0]
                vaddr    = struct.unpack("<I", f.read(4))[0]
                raw_size = struct.unpack("<I", f.read(4))[0]
                raw_off  = struct.unpack("<I", f.read(4))[0]
                f.read(16)
                sections.append({
                    "name":       name,
                    "raw_offset": raw_off,
                    "raw_size":   raw_size,
                    "vaddr":      vaddr,
                })

            # オーバーレイ開始位置を計算
            overlay_offset = None
            if sections:
                last_end = max(
                    s["raw_offset"] + s["raw_size"] for s in sections
                )
                if last_end < file_size:
                    overlay_offset = last_end

            # 埋め込みフレームワーク判定
            framework_name = None
            if overlay_offset:
                f.seek(overlay_offset)
                probe = f.read(min(65536, file_size - overlay_offset))
                for sig, name in EMBEDDED_FRAMEWORK_SIGS.items():
                    if sig in probe:
                        framework_name = name
                        break
                # zlib ストリームのみの場合も PyInstaller の可能性
                if not framework_name and len(probe) >= 2:
                    if probe[:2] in ZLIB_HEADERS:
                        framework_name = "PyInstaller (zlib)"

    except Exception:
        pass
    return sections, overlay_offset, framework_name


def offset_to_section(file_offset, sections):
    """
    ファイルオフセットがどのセクションに属するかを返す。
    戻り値: sectionのdict または None
    """
    for sec in sections:
        start = sec["raw_offset"]
        end   = start + sec["raw_size"]
        if start <= file_offset < end:
            return sec
    return None


def assess_section_risk(sec, base_severity):
    """
    セクション情報をもとに深刻度・説明を補正する。
    戻り値: (severity, section_label, usage_note)
    """
    if sec is None:
        return (base_severity,
                "セクション外/不明",
                "スクリプト埋め込み(Electron等)の可能性あり - 要注意")

    name_lower = sec["name"].lower()

    # セクション名で検索
    LOW_RISK_SECTIONS = {".text", ".reloc", ".pdata", ".debug"}
    for key, (kind, note, risk) in SECTION_INFO.items():
        if name_lower == key:
            if key in LOW_RISK_SECTIONS:
                # 機械語・再配置・デバッグ領域は誤検知の可能性大 -> 情報に下げる
                return ("情報", f"{sec['name']} ({kind})", note)
            return (base_severity, f"{sec['name']} ({kind})", note)

    # 未知のセクション名
    return (base_severity,
            f"{sec['name']} (不明セクション)",
            "カスタムセクション - 内容を個別に確認してください")


def _make_binary_context(codepoints, enc_label):
    """
    バイナリ検出時のcontext文字列を生成する。
    - BIDI/ゼロ幅: 印字可能文字はそのまま表示、制御文字は<U+XXXX>で表示
    - 同形異字   : 16進ダンプで表示（文字化け防止）
    """
    parts = []
    bytes_per = 2 if "UTF-16" in enc_label else 1
    for cp in codepoints[:40]:
        if cp in BIDI_CONTROLS or cp in ZERO_WIDTH_CHARS:
            parts.append(f"<U+{cp:04X}>")
        elif 0x20 <= cp <= 0x7E:
            parts.append(chr(cp))
        else:
            # 非ASCII はバイト列で表示
            try:
                raw = cp.to_bytes(bytes_per, "little")
                parts.append(" ".join(f"{b:02X}" for b in raw))
            except Exception:
                parts.append(f"[{cp:04X}]")
    return "".join(parts)[:80]


def _is_likely_real_string(codepoints):
    """
    コードポイント列が実際の文字列である可能性を判定する。
    印字可能ASCII文字の割合が低い場合は機械語データとみなす。
    同形異字の誤検知抑制に使用。
    """
    if not codepoints:
        return False
    printable = sum(1 for cp in codepoints if 0x20 <= cp <= 0x7E)
    ratio = printable / len(codepoints)
    return ratio >= 0.5   # ASCII印字可能文字が50%以上なら本物の文字列と判断



def _check_codepoints_utf8_validated(codepoints, raw_bytes, offset,
                                      filepath, findings, pe_sections=None):
    """
    UTF-8バイト境界の正当性を検証しながらコードポイントを検査する。
    制御文字を発見したとき、そのバイト位置がUTF-8として正当か確認する。
    """
    # バイト位置マッピングを構築 (コードポイントindex -> バイトoffset)
    byte_pos = []
    pos = 0
    for cp in codepoints:
        byte_pos.append(pos)
        if cp < 0x80:
            pos += 1
        elif cp < 0x800:
            pos += 2
        elif cp < 0x10000:
            pos += 3
        else:
            pos += 4

    for i, cp in enumerate(codepoints):
        if cp not in BIDI_CONTROLS and cp not in ZERO_WIDTH_CHARS:
            continue

        b_off = byte_pos[i]
        cp_len = 3 if cp < 0x10000 else 4  # U+2000台は3バイト

        # 境界正当性チェック
        if not _is_valid_utf8_control(raw_bytes, b_off, cp_len):
            continue  # 境界ずれ -> スキップ

        # 正当なUTF-8シーケンス -> 通常の検査に渡す
        _check_codepoints([cp], offset + b_off, filepath,
                          "UTF-8/ASCII", findings, pe_sections)

    # 同形異字は従来通り一括検査
    has_homoglyph = any(
        any(s <= cp <= e for s, e, _ in HOMOGLYPH_RANGES)
        for cp in codepoints if cp > 127
    )
    if has_homoglyph:
        _check_codepoints(codepoints, offset, filepath,
                          "UTF-8/ASCII", findings, pe_sections)


def _check_codepoints(codepoints, offset, filepath, enc_label, findings, pe_sections=None):
    """コードポイント列を検査して findings に追記 (セクション判定付き)"""
    for i, cp in enumerate(codepoints):
        byte_offset = offset + i * (2 if "UTF-16" in enc_label else 1)

        # セクション判定
        sec = offset_to_section(byte_offset, pe_sections) if pe_sections else None
        sec_name   = sec["name"] if sec else "不明"
        loc = f"オフセット 0x{byte_offset:08X} [{sec_name}]"

        if cp in BIDI_CONTROLS:
            context = _make_binary_context(codepoints, enc_label)
            base_sev = "危険"
            sev, sec_label, usage_note = assess_section_risk(sec, base_sev)
            findings.append({
                "severity": sev,
                "type": f"双方向制御文字 [{sec_label}]",
                "file": filepath,
                "location": loc,
                "codepoint": f"U+{cp:04X}",
                "name": BIDI_CONTROLS[cp],
                "context": context,
                "scan_method": f"バイナリ解析 ({enc_label}) / {usage_note}",
            })
        elif cp in ZERO_WIDTH_CHARS:
            context = _make_binary_context(codepoints, enc_label)
            base_sev = "注意"
            sev, sec_label, usage_note = assess_section_risk(sec, base_sev)
            findings.append({
                "severity": sev,
                "type": f"ゼロ幅文字 [{sec_label}]",
                "file": filepath,
                "location": loc,
                "codepoint": f"U+{cp:04X}",
                "name": ZERO_WIDTH_CHARS[cp],
                "context": context,
                "scan_method": f"バイナリ解析 ({enc_label}) / {usage_note}",
            })
        elif cp > 127:
            for s, e, label in HOMOGLYPH_RANGES:
                if s <= cp <= e:
                    if not _is_likely_real_string(codepoints):
                        break
                    bytes_per = 2 if "UTF-16" in enc_label else 1
                    hex_dump = " ".join(
                        f"{b:02X}"
                        for cp2 in codepoints[:20]
                        for b in cp2.to_bytes(bytes_per, "little")
                    )
                    base_sev = "情報"
                    sev, sec_label, usage_note = assess_section_risk(sec, base_sev)
                    findings.append({
                        "severity": sev,
                        "type": f"同形異字候補 ({label}) [{sec_label}]",
                        "file": filepath,
                        "location": loc,
                        "codepoint": f"U+{cp:04X}",
                        "name": unicodedata.name(chr(cp), "UNKNOWN"),
                        "context": hex_dump[:80],
                        "scan_method": f"バイナリ解析 ({enc_label}) / {usage_note}",
                    })
                    break


def scan_pe_binary(filepath, chunk_callback=None):
    """exe/dllをチャンク単位でバイナリ解析 (メモリ効率化版)"""
    findings = []

    file_size = os.path.getsize(filepath)

    # PEセクション情報・オーバーレイ・フレームワークを取得
    pe_sections, overlay_offset, framework_name = parse_pe_sections(filepath)

    # ファイルハッシュを計算 (MD5をデフォルト、後でSHA256に切替可)
    file_md5    = compute_file_hash(filepath, 'MD5')
    file_sha256 = compute_file_hash(filepath, 'SHA256')

    # オーバーレイがある場合はスキャン対象をセクション範囲内に限定
    scan_limit = overlay_offset if overlay_offset else file_size
    if framework_name and overlay_offset:
        overlay_mb = (file_size - overlay_offset) / (1024 * 1024)
        findings.append({
            "severity": "情報",
            "type": "埋め込みフレームワーク検出",
            "file": filepath,
            "location": f"オフセット 0x{overlay_offset:08X} 以降",
            "codepoint": "-",
            "name": framework_name,
            "context": (f"オーバーレイ {overlay_mb:.1f}MB をスキャン対象外にしました。"
                        f"圧縮データのため誤検知が発生します。"),
            "scan_method": "PEヘッダ解析",
            "hashval_md5": file_md5,
            "hashval_sha256": file_sha256,
        })

    # サイズ上限チェック
    if file_size > MAX_FILE_SIZE:
        findings.append({
            "severity": "情報",
            "type": "スキャンスキップ",
            "file": filepath,
            "location": "-",
            "codepoint": "-",
            "name": f"ファイルサイズ超過 ({file_size // (1024*1024)} MB > {MAX_FILE_SIZE_MB} MB)",
            "context": "",
            "scan_method": "バイナリ解析",
        })
        return findings

    try:
        with open(filepath, "rb") as f:
            # MZヘッダ確認 (先頭2バイトだけ読む)
            header = f.read(2)
            is_pe = header == b"MZ"
            if not is_pe:
                findings.append({
                    "severity": "情報",
                    "type": "非PEファイル",
                    "file": filepath,
                    "location": "ヘッダ",
                    "codepoint": "-",
                    "name": "MZシグネチャなし - バイナリとして解析",
                    "context": "",
                    "scan_method": "バイナリ解析",
                })

            # チャンク単位で読み込み・解析 (scan_limit まで)
            f.seek(0)
            prev_tail = b""
            chunk_offset = 0

            while True:
                # 残り読み取り可能バイト数を計算
                remaining = scan_limit - chunk_offset
                if remaining <= 0:
                    break
                read_size = min(CHUNK_SIZE, remaining)
                raw = f.read(read_size)
                if not raw:
                    break

                chunk = prev_tail + raw

                # UTF-16LE 検査
                findings.extend(
                    check_chunk_utf16(chunk, chunk_offset, filepath, pe_sections))

                # UTF-8/ASCII 検査
                findings.extend(
                    check_chunk_utf8(chunk, chunk_offset, filepath, pe_sections))

                # 次チャンクのために末尾を保持
                prev_tail = raw[-OVERLAP_SIZE:] if len(raw) >= OVERLAP_SIZE else raw
                chunk_offset += len(raw)

                # チャンク進捗を通知 (scan_limit ベース)
                if chunk_callback and scan_limit > 0:
                    chunk_callback(min(chunk_offset, scan_limit), scan_limit)

                # チャンクを明示的に解放
                del chunk
                del raw
                gc.collect()

    except PermissionError:
        findings.append({
            "severity": "注意", "type": "アクセス拒否",
            "file": filepath, "location": "-",
            "codepoint": "-", "name": "管理者権限が必要なファイル",
            "context": "", "scan_method": "バイナリ解析",
        })
    except Exception as e:
        findings.append({
            "severity": "注意", "type": "読み取りエラー",
            "file": filepath, "location": "-",
            "codepoint": "-", "name": str(e),
            "context": "", "scan_method": "バイナリ解析",
        })

    # 全findingsにハッシュ値を付与
    for item in findings:
        item.setdefault("hashval_md5",    file_md5)
        item.setdefault("hashval_sha256", file_sha256)

    return findings


# ===== メインスキャン =====

def scan_path(path, progress_callback=None, stop_check=None,
              file_chunk_callback=None, result_callback=None):
    all_results = []
    p = Path(path)

    if p.is_file():
        ext = p.suffix.lower()
        if ext in BINARY_EXTENSIONS:
            items = scan_pe_binary(str(p), chunk_callback=file_chunk_callback)
        else:
            items = scan_source_file(str(p))
        for item in items:
            all_results.append(item)
            if result_callback:
                result_callback(item)
    elif p.is_dir():
        files = [fp for fp in p.rglob("*") if fp.is_file()]
        total = len(files)
        for idx, fp in enumerate(files):
            ext = fp.suffix.lower()
            if ext in BINARY_EXTENSIONS:
                items = scan_pe_binary(str(fp), chunk_callback=file_chunk_callback)
            elif ext in SOURCE_EXTENSIONS:
                if file_chunk_callback:
                    file_chunk_callback(0, 1)
                items = scan_source_file(str(fp))
                if file_chunk_callback:
                    file_chunk_callback(1, 1)
            else:
                items = []
            for item in items:
                all_results.append(item)
                if result_callback:
                    result_callback(item)

            # 停止チェック
            if stop_check and stop_check():
                break

            # 進捗コールバック
            if progress_callback:
                progress_callback(idx + 1, total, str(fp.name))

            # 10ファイルごとにGC
            if idx % 10 == 0:
                gc.collect()

    return all_results



HELP_DATA = {
    "overview": {
        "title": "検出結果の見方",
        "content": [
            {
                "heading": "このツールについて",
                "body": (
                    "本ツールはUnicode制御文字や同形異字をファイル内から検出します。\n"
                    "検出=即危険ではなく、検出された場所や種類によって対応が異なります。\n"
                    "以下の案内を参考に、適切な対応を判断してください。"
                )
            },
            {
                "heading": "深刻度の意味",
                "body": (
                    "[危険]  実際に動作に影響する可能性がある制御文字が検出されました。\n"
                    "        ただし場所によっては誤検知の場合があります。\n\n"
                    "[注意]  影響は限定的ですが意図しない文字が含まれています。\n"
                    "        開発元への確認を推奨します。\n\n"
                    "[情報]  参考情報です。多くの場合は対応不要です。"
                )
            },
        ]
    },
    "categories": [
        {
            "id": "bidi_rdata",
            "type_keyword": "双方向制御文字",
            "section_keyword": ".rdata",
            "color": "#A32D2D", "bg": "#FCEBEB",
            "title": "危険 - 双方向制御文字 [.rdata / .rsrc]",
            "summary": "文字列定数領域に双方向制御文字が混入しています。実際の動作に影響する可能性が最も高い検出です。",
            "detail": (
                "[*] どんな危険があるか\n"
                "  .rdata は文字列定数が格納されるセクションです。\n"
                "  ここに双方向制御文字が含まれると:\n"
                "  - 認証ロジックの比較文字列が意図と異なるバイト列になっている\n"
                "  - UIテキストが右から左に反転して表示される\n\n"
                "[*] 具体的なアクション\n"
                "  1. 該当ファイルの開発元・配布元を確認する\n"
                "  2. 公式サイト以外から入手した場合は削除を検討する\n"
                "  3. 開発者の場合: ソースコードを本ツールでスキャンし混入箇所を特定する\n"
                "  4. 社内ツールの場合: 開発チームに報告し調査を依頼する\n\n"
                "[*] 誤検知の可能性\n"
                "  「埋め込みフレームワーク検出」が同時に報告されている場合は\n"
                "  PyInstaller等由来の誤検知の可能性があります。"
            ),
            "action_level": "要確認", "action_color": "#A32D2D",
        },
        {
            "id": "bidi_text",
            "type_keyword": "双方向制御文字",
            "section_keyword": ".text",
            "color": "#185FA5", "bg": "#E6F1FB",
            "title": "情報 - 双方向制御文字 [.text / .reloc / .pdata]",
            "summary": "機械語領域でのバイト値の偶然の一致です。ほぼ誤検知です。",
            "detail": (
                "[*] なぜ検出されるか\n"
                "  .text セクションはCPUが実行する機械語命令の領域です。\n"
                "  CPUはこのバイト値を文字として解釈せず数値として演算に使います。\n"
                "  制御文字のUTF-8バイト列が命令列に偶然含まれることがあります。\n\n"
                "[*] 具体的なアクション\n"
                "  対応不要です。他のセクションで危険が検出されていなければ\n"
                "  このファイルは安全と判断して問題ありません。"
            ),
            "action_level": "対応不要", "action_color": "#185FA5",
        },
        {
            "id": "bidi_unknown",
            "type_keyword": "双方向制御文字",
            "section_keyword": "セクション外",
            "color": "#854F0B", "bg": "#FAEEDA",
            "title": "注意 - 双方向制御文字 [セクション外/不明]",
            "summary": "PEセクション外での検出です。フレームワーク由来の場合はほぼ無害です。",
            "detail": (
                "[*] 「埋め込みフレームワーク検出」が同時にある場合\n"
                "  PyInstaller / Electron 等のフレームワーク由来のデータです。\n"
                "  zlib圧縮されたバイナリを文字として解釈した誤検知です。\n"
                "  対応不要です。\n\n"
                "[*] 「埋め込みフレームワーク検出」がない場合\n"
                "  正体不明のデータが付加されている可能性があります。\n"
                "  1. ファイルの入手元を確認する\n"
                "  2. ウイルス対策ソフトでフルスキャンを実施する\n"
                "  3. 公式サイトのハッシュ値と照合する"
            ),
            "action_level": "状況確認", "action_color": "#854F0B",
        },
        {
            "id": "zwc_rdata",
            "type_keyword": "ゼロ幅文字",
            "section_keyword": ".rdata",
            "color": "#854F0B", "bg": "#FAEEDA",
            "title": "注意 - ゼロ幅文字 [.rdata / .rsrc]",
            "summary": "文字列定数領域にゼロ幅文字が混入しています。識別子や文字列比較に影響する可能性があります。",
            "detail": (
                "[*] どんな危険があるか\n"
                "  ゼロ幅文字は画面に表示されません。\n"
                "  文字列定数に含まれると:\n"
                "  - 見た目が同じでも別の文字列として扱われる\n"
                "  - 認証比較が意図通りに動作しない\n\n"
                "[*] 具体的なアクション\n"
                "  1. contextの内容（該当箇所欄）を確認する\n"
                "  2. 認証・セキュリティ関連の文字列の場合は開発元に報告する\n"
                "  3. U+00AD (SOFT HYPHEN) は正規に使用される場合があります"
            ),
            "action_level": "要確認", "action_color": "#854F0B",
        },
        {
            "id": "zwc_text",
            "type_keyword": "ゼロ幅文字",
            "section_keyword": ".text",
            "color": "#185FA5", "bg": "#E6F1FB",
            "title": "情報 - ゼロ幅文字 [.text / .reloc]",
            "summary": "機械語領域でのバイト値の偶然の一致です。誤検知です。",
            "detail": (
                "[*] 対応\n"
                "  機械語領域のバイト値の偶然の一致です。対応不要です。\n\n"
                "[*] 参考\n"
                "  U+200B の UTF-8 表現は E2 80 8B (3バイト) です。\n"
                "  これが機械語命令列に偶然含まれることがあります。"
            ),
            "action_level": "対応不要", "action_color": "#185FA5",
        },
        {
            "id": "homoglyph",
            "type_keyword": "同形異字候補",
            "section_keyword": "",
            "color": "#185FA5", "bg": "#E6F1FB",
            "title": "情報 - 同形異字候補 (キリル文字/ギリシャ文字)",
            "summary": "ラテン文字に似た別の文字体系の文字が検出されました。ソースコードでの検出は特に注意が必要です。",
            "detail": (
                "[*] どんな危険があるか\n"
                "  キリル文字の a(U+0430) はラテン文字の a と\n"
                "  見た目がほぼ同じです。これを悪用して:\n"
                "  - 変数名が偽装される\n"
                "  - 正規の関数と同名に見える偽関数が定義される\n\n"
                "[*] ソースコードでの検出\n"
                "  特に深刻です。該当行をエディタのHex表示機能で確認し\n"
                "  意図しない文字が含まれていないか確認してください。\n\n"
                "[*] 具体的なアクション\n"
                "  1. 該当行をHex表示で確認する\n"
                "  2. 不審な場合は開発元に報告する"
            ),
            "action_level": "参考情報", "action_color": "#185FA5",
        },
        {
            "id": "framework",
            "type_keyword": "埋め込みフレームワーク検出",
            "section_keyword": "",
            "color": "#3B6D11", "bg": "#EAF3DE",
            "title": "情報 - 埋め込みフレームワーク検出",
            "summary": "PyInstaller等が検出されました。オーバーレイ領域は自動スキップされています。",
            "detail": (
                "[*] これは何か\n"
                "  PyInstaller / Electron 等のフレームワークは\n"
                "  アプリのランタイムやライブラリをexeに埋め込みます。\n"
                "  このデータはzlib等で圧縮されており、スキャンすると\n"
                "  大量の誤検知が発生するためスキップしています。\n\n"
                "[*] 対応\n"
                "  この検出は正常な動作を示すものです。対応不要です。\n"
                "  他のセクションで危険が検出されていなければ\n"
                "  そのファイルは安全と判断して問題ありません。"
            ),
            "action_level": "正常", "action_color": "#3B6D11",
        },
        {
            "id": "source_bidi",
            "type_keyword": "双方向制御文字",
            "section_keyword": "テキスト解析",
            "color": "#A32D2D", "bg": "#FCEBEB",
            "title": "危険 - 双方向制御文字 [ソースコード]",
            "summary": "ソースコードに双方向制御文字が混入しています。Trojan Source攻撃の典型的な手法です。",
            "detail": (
                "[*] どんな危険があるか (Trojan Source / CVE-2021-42574)\n"
                "  双方向制御文字はテキストの表示方向を変える文字です。\n"
                "  コードの見た目と実際の実行順序を乖離させることができます。\n\n"
                "[*] 具体的なアクション\n"
                "  1. 該当ファイルをバージョン管理システムで差分確認\n"
                "  2. 該当行をHexエディタで確認し制御文字を削除\n"
                "  3. Git等で変更者・変更日時を特定する\n"
                "  4. 本番環境へのデプロイを一時停止することを検討する\n\n"
                "[*] 再発防止\n"
                "  CIパイプラインに本ツールのスキャンを組み込む"
            ),
            "action_level": "即対応推奨", "action_color": "#A32D2D",
        },
        {
            "id": "source_zwc",
            "type_keyword": "ゼロ幅文字",
            "section_keyword": "テキスト解析",
            "color": "#854F0B", "bg": "#FAEEDA",
            "title": "注意 - ゼロ幅文字 [ソースコード]",
            "summary": "ソースコードにゼロ幅文字が混入しています。識別子や文字列の偽装に使われる手法です。",
            "detail": (
                "[*] どんな危険があるか\n"
                "  ゼロ幅文字はコードエディタで表示されません。\n"
                "  同じ名前に見える変数・関数が実は別物になります。\n\n"
                "[*] 具体的なアクション\n"
                "  1. 該当行をHexエディタで確認する\n"
                "  2. VS Code拡張「Highlight Bad Chars」等で可視化する\n"
                "  3. 該当コードの変更履歴をGitで確認する\n"
                "  4. 意図しない混入の場合は直ちに除去する"
            ),
            "action_level": "要対応", "action_color": "#854F0B",
        },
    ],
    "ctrl_chars": {
        "title": "表示予想欄の記号説明 - 制御文字一覧",
        "summary": "表示予想列に表示される [XXX] 記号と、それぞれの制御文字が持つ意味・危険性の説明です。",
        "action_level": "参考情報",
        "action_color": "#533AB7",
        "entries": [
            {"symbol":"[RLO]","codepoint":"U+202E","name":"RIGHT-TO-LEFT OVERRIDE","danger":"最高","danger_color":"#A32D2D",
             "desc":"テキストの表示方向を強制的に右から左に変更します。\n最も悪用されやすい制御文字で、Trojan Source攻撃の中心的な手法です。\n例: user[RLO] ADMIN は画面上では NIMDA resu と表示されます。\nソースコードや文字列定数に含まれている場合は即座に調査が必要です。"},
            {"symbol":"[LRO]","codepoint":"U+202D","name":"LEFT-TO-RIGHT OVERRIDE","danger":"高","danger_color":"#A32D2D",
             "desc":"テキストの表示方向を強制的に左から右に変更します。\n右から左に書く言語を含むコードで誤用されることがあります。\nプログラムソースに含まれる場合は意図的な混入の可能性があります。"},
            {"symbol":"[RLE]","codepoint":"U+202B","name":"RIGHT-TO-LEFT EMBEDDING","danger":"高","danger_color":"#A32D2D",
             "desc":"埋め込まれたテキストを右から左方向で表示させます。\nRLOより影響範囲は限定的ですが、コードの見た目と動作を乖離させます。\n終端に[PDF]が対応していない場合は特に注意が必要です。"},
            {"symbol":"[LRE]","codepoint":"U+202A","name":"LEFT-TO-RIGHT EMBEDDING","danger":"中","danger_color":"#854F0B",
             "desc":"埋め込まれたテキストを左から右方向で表示させます。\n多言語対応アプリで正当に使われることもありますが、\nプログラムソースコード内での使用はほぼ意図的な混入です。"},
            {"symbol":"[PDF]","codepoint":"U+202C","name":"POP DIRECTIONAL FORMATTING","danger":"中","danger_color":"#854F0B",
             "desc":"直前のRLO/LRO/RLE/LREの効果を終了させます。\n単体では無害ですが、RLO/RLEと対になって使われます。\nRLOの後にPDFが続く場合、その間のテキストが完全に反転して表示されます。"},
            {"symbol":"[RLI]","codepoint":"U+2067","name":"RIGHT-TO-LEFT ISOLATE","danger":"高","danger_color":"#A32D2D",
             "desc":"周囲のテキストから分離して右から左方向で表示させます。\nUnicode 6.3以降のシステムで動作する比較的新しい制御文字です。\n文字列の一部を反転して表示させるグラスワーム攻撃に使われます。\nバイナリの.rdataセクションで検出された場合は要確認です。"},
            {"symbol":"[LRI]","codepoint":"U+2066","name":"LEFT-TO-RIGHT ISOLATE","danger":"中","danger_color":"#854F0B",
             "desc":"周囲から分離して左から右方向で表示させます。\n多言語テキストの混在で正当に使われることもありますが、\nプログラムソースでの使用は意図的な混入の可能性があります。"},
            {"symbol":"[FSI]","codepoint":"U+2068","name":"FIRST STRONG ISOLATE","danger":"中","danger_color":"#854F0B",
             "desc":"最初の強い方向性文字に従って方向を自動決定します。\nアラビア語や英語が混在するテキストで使われる場合があります。\nプログラムの文字列定数に含まれる場合は確認が必要です。"},
            {"symbol":"[PDI]","codepoint":"U+2069","name":"POP DIRECTIONAL ISOLATE","danger":"低","danger_color":"#185FA5",
             "desc":"直前のRLI/LRI/FSIの効果を終了させます。\n単体では無害で、RLI/LRI/FSIの終端として使われます。\nRLIやFSIと対になって検出された場合は、対応する制御文字を確認してください。"},
            {"symbol":"[LRM]","codepoint":"U+200E","name":"LEFT-TO-RIGHT MARK","danger":"低","danger_color":"#185FA5",
             "desc":"不可視の左から右方向マーカーです。\n多言語テキストの表示方向を調整するために正当に使われることがあります。\nプログラムソース内に多数含まれる場合は確認を推奨します。"},
            {"symbol":"[RLM]","codepoint":"U+200F","name":"RIGHT-TO-LEFT MARK","danger":"低","danger_color":"#185FA5",
             "desc":"不可視の右から左方向マーカーです。\nアラビア語・ヘブライ語を含む多言語アプリで正当に使われることがあります。\nプログラムソース内での使用は意図的な混入の可能性があります。"},
            {"symbol":"[ZWS]","codepoint":"U+200B","name":"ZERO WIDTH SPACE","danger":"中","danger_color":"#854F0B",
             "desc":"幅がゼロの不可視スペースです。\n変数名・関数名に挿入することで、見た目が同じでも別の識別子を作れます。\nソースコード内での使用はほぼ意図的な混入です。"},
            {"symbol":"[ZWNJ]","codepoint":"U+200C","name":"ZERO WIDTH NON-JOINER","danger":"中","danger_color":"#854F0B",
             "desc":"隣接する文字が結合しないようにする不可視文字です。\nアラビア語・ペルシャ語のテキストで正当に使われることがあります。\nプログラムソースコードでの使用は意図的な混入の可能性があります。"},
            {"symbol":"[ZWJ]","codepoint":"U+200D","name":"ZERO WIDTH JOINER","danger":"中","danger_color":"#854F0B",
             "desc":"隣接する文字を結合させる不可視文字です。\n絵文字の組み合わせ表現で正当に使われます。\nプログラムソースコード内での使用は確認が必要です。"},
            {"symbol":"[BOM]","codepoint":"U+FEFF","name":"ZERO WIDTH NO-BREAK SPACE / BOM","danger":"低","danger_color":"#185FA5",
             "desc":"ファイル先頭のバイトオーダーマーク（BOM）または不可視スペースです。\nUTF-8ファイルの先頭に付加されることがあり、それ自体は無害です。\nファイル途中や文字列定数の中に含まれる場合は確認が必要です。"},
            {"symbol":"[SHY]","codepoint":"U+00AD","name":"SOFT HYPHEN","danger":"低","danger_color":"#185FA5",
             "desc":"ソフトハイフン。テキストを折り返す位置のヒントとして使われます。\nWebページやドキュメントで正当に使われることがあります。\nプログラムの文字列定数に含まれる場合は影響は限定的です。"},
        ]
    }
}


# ===== 多言語対応システム (i18n) =====
import csv
import os

# デフォルト文字列テーブル (日本語)
_DEFAULT_STRINGS = {
    # ウィンドウ・タイトル
    "UI_TITLE_MAIN":       f"{APP_NAME} {APP_VERSION} - バイナリ対応版",
    "UI_TITLE_BAR":        f"{APP_NAME} {APP_VERSION}  -  ソースコード / exe / dll 対応",
    "UI_TITLE_HELP":       f"{APP_NAME} - ヘルプ",
    # 操作パネル
    "UI_SCAN_TARGET":      "スキャン対象:",
    "UI_FOLDER_BTN":       "フォルダ",
    "UI_FILE_BTN":         "ファイル",
    "UI_SCAN_START":       "スキャン開始",
    "UI_CSV_OUTPUT":       "CSV出力先:",
    "UI_FILE_SIZE_LIMIT":  "1ファイルの上限サイズ:",
    "UI_FILE_SIZE_UNIT":   "MB  (大きいファイルはスキップされます)",
    "UI_CSV_HINT":         "(未指定の場合はスキャン対象フォルダに保存)",
    # 対応形式バッジ
    "UI_BADGE_LABEL":      "対応形式:",
    "UI_BADGE_BINARY":     ".exe .dll .sys",
    "UI_BADGE_SOURCE":     ".py .js .ts .go .c .cpp ...",
    # 統計カード
    "UI_STAT_DANGER":      "危険 - 双方向制御",
    "UI_STAT_WARNING":     "注意 - ゼロ幅文字",
    "UI_STAT_INFO":        "情報 - 同形異字候補",
    "UI_STAT_FILES":       "スキャン済みファイル",
    # プログレスバー
    "UI_PROG_TOTAL":       "全体:",
    "UI_PROG_CURRENT":     "現在:",
    "UI_PROG_DONE":        "完了",
    # テーブルヘッダー
    "COL_SEVERITY":        "深刻度",
    "COL_TYPE":            "種類",
    "COL_FILE":            "ファイル",
    "COL_LOCATION":        "位置",
    "COL_CODEPOINT":       "コードポイント",
    "COL_NAME":            "文字名",
    "COL_METHOD":          "解析方法",
    "COL_CONTEXT":         "該当箇所",
    "COL_PREDICTED":       "表示予想",
    "COL_HASH":            "ハッシュ ({mode})",
    # テーブルヒント
    "UI_TABLE_HINT":       "行をダブルクリックすると該当カテゴリのヘルプを表示します",
    # フィルターバー
    "UI_FILTER_LABEL":     "絞込:",
    "UI_FILTER_SEV":       "深刻度:",
    "UI_FILTER_ALL":       "すべて",
    "UI_FILTER_CLEAR":     "クリア",
    "UI_FILTER_COUNT":     "{shown} / {total} 件表示中",
    "UI_HASH_LABEL":       "ハッシュ:",
    # 下部バー
    "UI_STOP_BTN":         "スキャン停止",
    "UI_EXPORT_BTN":       "CSVエクスポート",
    # ヘルプ
    "HELP_COPYRIGHT":      "Copyright (c) 2026 cyokobo  |  MIT License  |  github.com/cyokobo",
    "UI_HELP_BTN":         "? ヘルプ",
    "UI_HELP_CATEGORY":    "カテゴリ選択",
    "UI_HELP_OVERVIEW":    "概要 - 検出結果の見方",
    "UI_HELP_HOWTO":       "使い方ガイド",
    "UI_HELP_CTRL_CHARS":  "表示予想の記号説明 [RLO][FSI]...",
    "UI_HELP_TITLE_BAR":   "検出結果の見方とアクションガイド",
    "UI_HELP_OVERVIEW_LBL":"概要",
    # 使い方ガイドページ
    "HELP_HOWTO_TITLE":    "使い方ガイド",
    "HELP_HOWTO_INTRO":    "各項目の名前・設定内容・使い方を説明します。",
    "HELP_HOWTO_S1_HEAD":  "スキャン対象",
    "HELP_HOWTO_S1_PATH":  "スキャンするファイルまたはフォルダのパスを直接入力するか、右のボタンで選択します。",
    "HELP_HOWTO_S1_FOLDER":"フォルダ選択ダイアログを開きます。フォルダを選択すると配下の全ファイルを再帰的にスキャンします。",
    "HELP_HOWTO_S1_FILE":  "ファイル選択ダイアログを開きます。単一ファイルを対象にスキャンします。",
    "HELP_HOWTO_S1_START": "スキャンを開始します。スキャン中は進捗バーが更新され、完了後に結果が表示されます。",
    "HELP_HOWTO_S2_HEAD":  "CSV出力先",
    "HELP_HOWTO_S2_DIR":   "スキャン結果のCSVを保存するフォルダを指定します。未設定の場合はスキャン対象と同じ場所に保存されます。スキャン完了後、右のヒントラベルに保存先パスが表示されます。",
    "HELP_HOWTO_S2_BTN":   "CSV保存先のフォルダ選択ダイアログを開きます。",
    "HELP_HOWTO_S3_HEAD":  "スキャン設定オプション",
    "HELP_HOWTO_S3_SIZE":  "このサイズ(MB)を超えるファイルはスキャンをスキップします。大きなバイナリファイルによるメモリ不足を防ぐための上限値です。デフォルトは512MBです。",
    "HELP_HOWTO_S3_RDATA": "チェックすると、バイナリの読み取り専用データ(.rdata)・リソース(.rsrc)セクションの検出を「危険」「注意」から「情報」に格下げします。MicrosoftOfficeのような多言語アプリでは、RTL言語(アラビア語・ヘブライ語)対応のためBiDi制御文字が正常に存在するため、このオプションで誤検知を減らせます。",
    "HELP_HOWTO_S3_SIG":   "チェックすると、有効なWindowsデジタル署名(Authenticode)を持つファイルの検出を1段階格下げします(危険→注意、注意→情報)。署名確認にはPowerShellのGet-AuthenticodeSignatureを使用します。初回チェック時は少し時間がかかりますが、2回目以降はキャッシュにより高速です。",
    "HELP_HOWTO_S4_HEAD":  "結果フィルタと表示",
    "HELP_HOWTO_S4_FILTER":"テキストを入力すると、ファイル名・種類・文字名・コードポイントなどでリストをリアルタイムに絞り込みます。",
    "HELP_HOWTO_S4_SEV":   "深刻度（すべて / 危険 / 注意 / 情報）でリストをフィルタリングします。",
    "HELP_HOWTO_S4_CLEAR": "絞込テキストと深刻度フィルタを同時にリセットして全件表示に戻します。",
    "HELP_HOWTO_S4_HASH":  "結果一覧の「ハッシュ値」列に表示するアルゴリズムをMD5とSHA-256から選択します。既にスキャン済みの結果にも即時反映されます。",
    "HELP_HOWTO_S5_HEAD":  "結果一覧",
    "HELP_HOWTO_S5_BODY":  (
        "スキャン結果を一覧表示します。\n"
        "  ・列ヘッダをクリック → その列でソート（再クリックで逆順）\n"
        "  ・行をダブルクリック → その検出タイプのヘルプページを表示\n\n"
        "【列の説明】\n"
        "  深刻度       危険 / 注意 / 情報 の3段階\n"
        "  種類         検出されたコードの分類とセクション名\n"
        "  ファイル     検出元のファイルパス\n"
        "  位置         バイナリはオフセット値、ソースコードは行番号\n"
        "  コードポイント  UnicodeコードポイントまたはHex値\n"
        "  文字名       Unicode公式文字名称\n"
        "  解析方法     UTF-8 / UTF-16LE / バイナリ解析 の種別\n"
        "  コンテキスト  検出された前後の文字列（16進数）\n"
        "  表示予想     ブラウザ/エディタで表示される推定文字列\n"
        "  ハッシュ値    MD5またはSHA-256のファイルハッシュ"
    ),
    "HELP_HOWTO_S6_HEAD":  "操作ボタン",
    "HELP_HOWTO_S6_STOP":  "進行中のスキャンを中断します。中断後はそれまでに検出された結果が表示されます。",
    "HELP_HOWTO_S6_CSV":   "スキャン結果をCSVファイルとして書き出します。「CSV出力先」で設定したフォルダに glassworm_report_YYYYMMDDHHMMSS.csv として保存されます。",
    # 言語設定
    "UI_LANG_MENU":        "言語設定",
    "UI_LANG_SELECT":      "表示言語の選択",
    "UI_LANG_APPLY":       "適用",
    "UI_LANG_CANCEL":      "キャンセル",
    "UI_LANG_RESTART":     "一部の変更は再起動後に反映されます",
    "UI_LANG_CSV_SELECT":  "言語CSVを選択",
    "UI_LANG_LOADED":      "言語ファイルを読み込みました: {lang}",
    "UI_LANG_LOAD_ERR":    "言語ファイルの読み込みに失敗しました",
    # ステータスメッセージ
    "MSG_SELECT_TARGET":   "スキャン対象を選択してください",
    "MSG_SCANNING":        "スキャン中...",
    "MSG_STOPPING":        "停止中... 現在のファイルの処理完了後に停止します",
    "MSG_DONE":            "完了{stopped} - 総検出: {total}件 (要確認: {real}件{fp_note})",
    "MSG_DONE_STOPPED":    "(停止)",
    "MSG_FP_NOTE":         " / 誤検知除外: {count}件",
    "MSG_CSV_DONE":        "CSV保存完了: {path}",
    "MSG_CSV_SAVING":      "保存先: {path}",
    "MSG_SCANNING_FILE":   "処理中: {filename}",
    "MSG_LANG_SAVED":      "Settings saved: {path}",
    "MSG_LANG_CSV_MISS":   "Language CSV not found: {csv}",
    # ダイアログ
    "DLG_NO_TARGET":       "未選択",
    "DLG_NO_TARGET_MSG":   "有効なパスを選択してください",
    "DLG_NO_DATA":         "情報",
    "DLG_NO_DATA_MSG":     "エクスポートするデータがありません",
    "DLG_CSV_DONE":        "完了",
    "DLG_CSV_DONE_MSG":    "CSVを保存しました:\n{path}\n\n総検出件数: {total} 件",
    "DLG_CSV_ERROR":       "エラー",
    # フィルタオプション
    "UI_OPT_RDATA_DG":     ".rdata/.rsrc を情報に格下げ",
    "UI_OPT_SIG_CHECK":    "署名済みファイルを格下げ",
    # フォルダ選択ダイアログ
    "DLG_SELECT_FOLDER":   "スキャンするフォルダを選択",
    "DLG_SELECT_FILE":     "スキャンするファイルを選択",
    "DLG_SELECT_CSV_DIR":  "CSV保存先フォルダを選択",
    # スキャン結果 深刻度ラベル (フィルター用)
    "RES_DANGER":          "危険",
    "RES_WARNING":         "注意",
    "RES_INFO":            "情報",
    "RES_LIMIT_EXCEEDED":  "--- 表示上限 ({limit}件) 超過 ---",
    "RES_SEE_CSV":         "全件はCSVを参照してください",
    # ヘルプ: バナーラベル
    "HELP_ACTION_LEVEL":   "対応レベル: {level}",
    # ヘルプ: 概要ページ
    "HELP_OV_TITLE":       "検出結果の見方",
    "HELP_OV_ABOUT_HEAD":  "このツールについて",
    "HELP_OV_ABOUT_BODY":  (
        "本ツールはUnicode制御文字や同形異字をファイル内から検出します。\n"
        "検出=即危険ではなく、検出された場所や種類によって対応が異なります。\n"
        "以下の案内を参考に、適切な対応を判断してください。"
    ),
    "HELP_OV_SEV_HEAD":    "深刻度の意味",
    "HELP_OV_SEV_BODY":    (
        "[危険]  実際に動作に影響する可能性がある制御文字が検出されました。\n"
        "        ただし場所によっては誤検知の場合があります。\n\n"
        "[注意]  影響は限定的ですが意図しない文字が含まれています。\n"
        "        開発元への確認を推奨します。\n\n"
        "[情報]  参考情報です。多くの場合は対応不要です。"
    ),
    # ヘルプ: カテゴリ bidi_rdata
    "HELP_CAT_BIDI_RDATA_TITLE":  "危険 - 双方向制御文字 [.rdata / .rsrc]",
    "HELP_CAT_BIDI_RDATA_SUMM":   "文字列定数領域に双方向制御文字が混入しています。実際の動作に影響する可能性が最も高い検出です。",
    "HELP_CAT_BIDI_RDATA_DETAIL": (
        "[*] どんな危険があるか\n"
        "  .rdata は文字列定数が格納されるセクションです。\n"
        "  ここに双方向制御文字が含まれると:\n"
        "  - 認証ロジックの比較文字列が意図と異なるバイト列になっている\n"
        "  - UIテキストが右から左に反転して表示される\n\n"
        "[*] 具体的なアクション\n"
        "  1. 該当ファイルの開発元・配布元を確認する\n"
        "  2. 公式サイト以外から入手した場合は削除を検討する\n"
        "  3. 開発者の場合: ソースコードを本ツールでスキャンし混入箇所を特定する\n"
        "  4. 社内ツールの場合: 開発チームに報告し調査を依頼する\n\n"
        "[*] 誤検知の可能性\n"
        "  「埋め込みフレームワーク検出」が同時に報告されている場合は\n"
        "  PyInstaller等由来の誤検知の可能性があります。"
    ),
    "HELP_CAT_BIDI_RDATA_ACTION": "要確認",
    # ヘルプ: カテゴリ bidi_text
    "HELP_CAT_BIDI_TEXT_TITLE":  "情報 - 双方向制御文字 [.text / .reloc / .pdata]",
    "HELP_CAT_BIDI_TEXT_SUMM":   "機械語領域でのバイト値の偶然の一致です。ほぼ誤検知です。",
    "HELP_CAT_BIDI_TEXT_DETAIL": (
        "[*] なぜ検出されるか\n"
        "  .text セクションはCPUが実行する機械語命令の領域です。\n"
        "  CPUはこのバイト値を文字として解釈せず数値として演算に使います。\n"
        "  制御文字のUTF-8バイト列が命令列に偶然含まれることがあります。\n\n"
        "[*] 具体的なアクション\n"
        "  対応不要です。他のセクションで危険が検出されていなければ\n"
        "  このファイルは安全と判断して問題ありません。"
    ),
    "HELP_CAT_BIDI_TEXT_ACTION": "対応不要",
    # ヘルプ: カテゴリ bidi_unknown
    "HELP_CAT_BIDI_UNKNOWN_TITLE":  "注意 - 双方向制御文字 [セクション外/不明]",
    "HELP_CAT_BIDI_UNKNOWN_SUMM":   "PEセクション外での検出です。フレームワーク由来の場合はほぼ無害です。",
    "HELP_CAT_BIDI_UNKNOWN_DETAIL": (
        "[*] 「埋め込みフレームワーク検出」が同時にある場合\n"
        "  PyInstaller / Electron 等のフレームワーク由来のデータです。\n"
        "  zlib圧縮されたバイナリを文字として解釈した誤検知です。\n"
        "  対応不要です。\n\n"
        "[*] 「埋め込みフレームワーク検出」がない場合\n"
        "  正体不明のデータが付加されている可能性があります。\n"
        "  1. ファイルの入手元を確認する\n"
        "  2. ウイルス対策ソフトでフルスキャンを実施する\n"
        "  3. 公式サイトのハッシュ値と照合する"
    ),
    "HELP_CAT_BIDI_UNKNOWN_ACTION": "状況確認",
    # ヘルプ: カテゴリ zwc_rdata
    "HELP_CAT_ZWC_RDATA_TITLE":  "注意 - ゼロ幅文字 [.rdata / .rsrc]",
    "HELP_CAT_ZWC_RDATA_SUMM":   "文字列定数領域にゼロ幅文字が混入しています。識別子や文字列比較に影響する可能性があります。",
    "HELP_CAT_ZWC_RDATA_DETAIL": (
        "[*] どんな危険があるか\n"
        "  ゼロ幅文字は画面に表示されません。\n"
        "  文字列定数に含まれると:\n"
        "  - 見た目が同じでも別の文字列として扱われる\n"
        "  - 認証比較が意図通りに動作しない\n\n"
        "[*] 具体的なアクション\n"
        "  1. contextの内容（該当箇所欄）を確認する\n"
        "  2. 認証・セキュリティ関連の文字列の場合は開発元に報告する\n"
        "  3. U+00AD (SOFT HYPHEN) は正規に使用される場合があります"
    ),
    "HELP_CAT_ZWC_RDATA_ACTION": "要確認",
    # ヘルプ: カテゴリ zwc_text
    "HELP_CAT_ZWC_TEXT_TITLE":  "情報 - ゼロ幅文字 [.text / .reloc]",
    "HELP_CAT_ZWC_TEXT_SUMM":   "機械語領域でのバイト値の偶然の一致です。誤検知です。",
    "HELP_CAT_ZWC_TEXT_DETAIL": (
        "[*] 対応\n"
        "  機械語領域のバイト値の偶然の一致です。対応不要です。\n\n"
        "[*] 参考\n"
        "  U+200B の UTF-8 表現は E2 80 8B (3バイト) です。\n"
        "  これが機械語命令列に偶然含まれることがあります。"
    ),
    "HELP_CAT_ZWC_TEXT_ACTION": "対応不要",
    # ヘルプ: カテゴリ homoglyph
    "HELP_CAT_HOMOGLYPH_TITLE":  "情報 - 同形異字候補 (キリル文字/ギリシャ文字)",
    "HELP_CAT_HOMOGLYPH_SUMM":   "ラテン文字に似た別の文字体系の文字が検出されました。ソースコードでの検出は特に注意が必要です。",
    "HELP_CAT_HOMOGLYPH_DETAIL": (
        "[*] どんな危険があるか\n"
        "  キリル文字の a(U+0430) はラテン文字の a と\n"
        "  見た目がほぼ同じです。これを悪用して:\n"
        "  - 変数名が偽装される\n"
        "  - 正規の関数と同名に見える偽関数が定義される\n\n"
        "[*] ソースコードでの検出\n"
        "  特に深刻です。該当行をエディタのHex表示機能で確認し\n"
        "  意図しない文字が含まれていないか確認してください。\n\n"
        "[*] 具体的なアクション\n"
        "  1. 該当行をHex表示で確認する\n"
        "  2. 不審な場合は開発元に報告する"
    ),
    "HELP_CAT_HOMOGLYPH_ACTION": "参考情報",
    # ヘルプ: カテゴリ framework
    "HELP_CAT_FRAMEWORK_TITLE":  "情報 - 埋め込みフレームワーク検出",
    "HELP_CAT_FRAMEWORK_SUMM":   "PyInstaller等が検出されました。オーバーレイ領域は自動スキップされています。",
    "HELP_CAT_FRAMEWORK_DETAIL": (
        "[*] これは何か\n"
        "  PyInstaller / Electron 等のフレームワークは\n"
        "  アプリのランタイムやライブラリをexeに埋め込みます。\n"
        "  このデータはzlib等で圧縮されており、スキャンすると\n"
        "  大量の誤検知が発生するためスキップしています。\n\n"
        "[*] 対応\n"
        "  この検出は正常な動作を示すものです。対応不要です。\n"
        "  他のセクションで危険が検出されていなければ\n"
        "  そのファイルは安全と判断して問題ありません。"
    ),
    "HELP_CAT_FRAMEWORK_ACTION": "正常",
    # ヘルプ: カテゴリ source_bidi
    "HELP_CAT_SOURCE_BIDI_TITLE":  "危険 - 双方向制御文字 [ソースコード]",
    "HELP_CAT_SOURCE_BIDI_SUMM":   "ソースコードに双方向制御文字が混入しています。Trojan Source攻撃の典型的な手法です。",
    "HELP_CAT_SOURCE_BIDI_DETAIL": (
        "[*] どんな危険があるか (Trojan Source / CVE-2021-42574)\n"
        "  双方向制御文字はテキストの表示方向を変える文字です。\n"
        "  コードの見た目と実際の実行順序を乖離させることができます。\n\n"
        "[*] 具体的なアクション\n"
        "  1. 該当ファイルをバージョン管理システムで差分確認\n"
        "  2. 該当行をHexエディタで確認し制御文字を削除\n"
        "  3. Git等で変更者・変更日時を特定する\n"
        "  4. 本番環境へのデプロイを一時停止することを検討する\n\n"
        "[*] 再発防止\n"
        "  CIパイプラインに本ツールのスキャンを組み込む"
    ),
    "HELP_CAT_SOURCE_BIDI_ACTION": "即対応推奨",
    # ヘルプ: カテゴリ source_zwc
    "HELP_CAT_SOURCE_ZWC_TITLE":  "注意 - ゼロ幅文字 [ソースコード]",
    "HELP_CAT_SOURCE_ZWC_SUMM":   "ソースコードにゼロ幅文字が混入しています。識別子や文字列の偽装に使われる手法です。",
    "HELP_CAT_SOURCE_ZWC_DETAIL": (
        "[*] どんな危険があるか\n"
        "  ゼロ幅文字はコードエディタで表示されません。\n"
        "  同じ名前に見える変数・関数が実は別物になります。\n\n"
        "[*] 具体的なアクション\n"
        "  1. 該当行をHexエディタで確認する\n"
        "  2. VS Code拡張「Highlight Bad Chars」等で可視化する\n"
        "  3. 該当コードの変更履歴をGitで確認する\n"
        "  4. 意図しない混入の場合は直ちに除去する"
    ),
    "HELP_CAT_SOURCE_ZWC_ACTION": "要対応",
    # ヘルプ: 制御文字一覧ページ
    "HELP_CC_TITLE":      "表示予想欄の記号説明 - 制御文字一覧",
    "HELP_CC_SUMMARY":    "表示予想列に表示される [XXX] 記号と、それぞれの制御文字が持つ意味・危険性の説明です。",
    "HELP_CC_ACTION":     "参考情報",
    "HELP_CC_DANGER_LBL": "危険度:",
    "HELP_CC_D_MAX":      "最高",
    "HELP_CC_D_HIGH":     "高",
    "HELP_CC_D_MID":      "中",
    "HELP_CC_D_LOW":      "低",
    # 制御文字 個別説明
    "HELP_CC_RLO_DESC":  "テキストの表示方向を強制的に右から左に変更します。\n最も悪用されやすい制御文字で、Trojan Source攻撃の中心的な手法です。\n例: user[RLO] ADMIN は画面上では NIMDA resu と表示されます。\nソースコードや文字列定数に含まれている場合は即座に調査が必要です。",
    "HELP_CC_LRO_DESC":  "テキストの表示方向を強制的に左から右に変更します。\n右から左に書く言語を含むコードで誤用されることがあります。\nプログラムソースに含まれる場合は意図的な混入の可能性があります。",
    "HELP_CC_RLE_DESC":  "埋め込まれたテキストを右から左方向で表示させます。\nRLOより影響範囲は限定的ですが、コードの見た目と動作を乖離させます。\n終端に[PDF]が対応していない場合は特に注意が必要です。",
    "HELP_CC_LRE_DESC":  "埋め込まれたテキストを左から右方向で表示させます。\n多言語対応アプリで正当に使われることもありますが、\nプログラムソースコード内での使用はほぼ意図的な混入です。",
    "HELP_CC_PDF_DESC":  "直前のRLO/LRO/RLE/LREの効果を終了させます。\n単体では無害ですが、RLO/RLEと対になって使われます。\nRLOの後にPDFが続く場合、その間のテキストが完全に反転して表示されます。",
    "HELP_CC_RLI_DESC":  "周囲のテキストから分離して右から左方向で表示させます。\nUnicode 6.3以降のシステムで動作する比較的新しい制御文字です。\n文字列の一部を反転して表示させるグラスワーム攻撃に使われます。\nバイナリの.rdataセクションで検出された場合は要確認です。",
    "HELP_CC_LRI_DESC":  "周囲から分離して左から右方向で表示させます。\n多言語テキストの混在で正当に使われることもありますが、\nプログラムソースでの使用は意図的な混入の可能性があります。",
    "HELP_CC_FSI_DESC":  "最初の強い方向性文字に従って方向を自動決定します。\nアラビア語や英語が混在するテキストで使われる場合があります。\nプログラムの文字列定数に含まれる場合は確認が必要です。",
    "HELP_CC_PDI_DESC":  "直前のRLI/LRI/FSIの効果を終了させます。\n単体では無害で、RLI/LRI/FSIの終端として使われます。\nRLIやFSIと対になって検出された場合は、対応する制御文字を確認してください。",
    "HELP_CC_LRM_DESC":  "不可視の左から右方向マーカーです。\n多言語テキストの表示方向を調整するために正当に使われることがあります。\nプログラムソース内に多数含まれる場合は確認を推奨します。",
    "HELP_CC_RLM_DESC":  "不可視の右から左方向マーカーです。\nアラビア語・ヘブライ語を含む多言語アプリで正当に使われることがあります。\nプログラムソース内での使用は意図的な混入の可能性があります。",
    "HELP_CC_ZWS_DESC":  "幅がゼロの不可視スペースです。\n変数名・関数名に挿入することで、見た目が同じでも別の識別子を作れます。\nソースコード内での使用はほぼ意図的な混入です。",
    "HELP_CC_ZWNJ_DESC": "隣接する文字が結合しないようにする不可視文字です。\nアラビア語・ペルシャ語のテキストで正当に使われることがあります。\nプログラムソースコードでの使用は意図的な混入の可能性があります。",
    "HELP_CC_ZWJ_DESC":  "隣接する文字を結合させる不可視文字です。\n絵文字の組み合わせ表現で正当に使われます。\nプログラムソースコード内での使用は確認が必要です。",
    "HELP_CC_BOM_DESC":  "ファイル先頭のバイトオーダーマーク（BOM）または不可視スペースです。\nUTF-8ファイルの先頭に付加されることがあり、それ自体は無害です。\nファイル途中や文字列定数の中に含まれる場合は確認が必要です。",
    "HELP_CC_SHY_DESC":  "ソフトハイフン。テキストを折り返す位置のヒントとして使われます。\nWebページやドキュメントで正当に使われることがあります。\nプログラムの文字列定数に含まれる場合は影響は限定的です。",
}

# 現在の文字列テーブル (言語切替で差し替わる)
_strings = dict(_DEFAULT_STRINGS)
_current_lang = "ja"
_available_langs = {"ja": "日本語"}



# 設定ファイルのパス (exeと同じフォルダ、またはスクリプトと同じフォルダ)
import json

def _get_settings_path():
    """設定ファイルのパスを返す (exe/py 両対応)"""
    import sys
    if getattr(sys, "frozen", False):
        # PyInstaller exe の場合: exeファイルのフォルダ
        base = os.path.dirname(sys.executable)
    else:
        # .py スクリプトの場合: スクリプトのフォルダ
        base = os.path.dirname(os.path.abspath(__file__))
    return os.path.join(base, "glassworm_settings.json")


def save_lang_settings(csv_path, lang_code):
    """言語設定をJSONファイルに保存する"""
    try:
        data = {
            "lang_csv":  csv_path,
            "lang_code": lang_code,
        }
        with open(_get_settings_path(), "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        return True
    except Exception:
        return False


def load_lang_settings():
    """保存された言語設定を読み込んで適用する。
    戻り値: (成功, csv_path, lang_code)"""
    try:
        path = _get_settings_path()
        if not os.path.exists(path):
            return False, None, None
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        csv_path  = data.get("lang_csv", "")
        lang_code = data.get("lang_code", "ja")
        if not csv_path or not os.path.exists(csv_path):
            return False, None, None
        ok, lang_name, count = load_language_csv(csv_path, lang_code=lang_code)
        return ok, csv_path, lang_code
    except Exception:
        return False, None, None

def T(key, **kwargs):
    """翻訳文字列を取得する。{変数} 形式のプレースホルダーに対応。"""
    text = _strings.get(key, _DEFAULT_STRINGS.get(key, f"[{key}]"))
    # {version} と {app_name} を自動置換
    text = text.replace("{version}", APP_VERSION)
    text = text.replace("{app_name}", APP_NAME)
    if kwargs:
        try:
            text = text.format(**kwargs)
        except (KeyError, ValueError):
            pass
    return text


def get_help_data():
    """翻訳済みHELP_DATAを返す。HelpWindow表示時に呼び出す。
    HELP_DATAの構造(id/color/type_keyword等)はそのまま、テキストフィールドのみT()で翻訳する。
    """
    # 危険度の内部コードと表示テキストのマッピング
    _danger_map = {
        "最高": ("very_high", T("HELP_CC_D_MAX")),
        "高":   ("high",      T("HELP_CC_D_HIGH")),
        "中":   ("mid",       T("HELP_CC_D_MID")),
        "低":   ("low",       T("HELP_CC_D_LOW")),
    }

    overview = {
        "title": T("HELP_OV_TITLE"),
        "content": [
            {"heading": T("HELP_OV_ABOUT_HEAD"), "body": T("HELP_OV_ABOUT_BODY")},
            {"heading": T("HELP_OV_SEV_HEAD"),   "body": T("HELP_OV_SEV_BODY")},
        ],
    }

    categories = []
    for cat in HELP_DATA["categories"]:
        cid = cat["id"].upper()
        level_code, _ = _danger_map.get("低", ("low", ""))  # action_levelは別途翻訳
        categories.append({
            **cat,
            "title":        T(f"HELP_CAT_{cid}_TITLE"),
            "summary":      T(f"HELP_CAT_{cid}_SUMM"),
            "detail":       T(f"HELP_CAT_{cid}_DETAIL"),
            "action_level": T(f"HELP_CAT_{cid}_ACTION"),
        })

    ctrl_entries = []
    for entry in HELP_DATA["ctrl_chars"]["entries"]:
        sym_key = entry["symbol"][1:-1]   # "[RLO]" -> "RLO"
        level_code, level_text = _danger_map.get(entry["danger"], ("low", entry["danger"]))
        ctrl_entries.append({
            **entry,
            "danger_level": level_code,   # 色判定用 (言語非依存)
            "danger":       level_text,   # 表示用 (翻訳済み)
            "desc":         T(f"HELP_CC_{sym_key}_DESC"),
        })

    ctrl_chars = {
        **HELP_DATA["ctrl_chars"],
        "title":        T("HELP_CC_TITLE"),
        "summary":      T("HELP_CC_SUMMARY"),
        "action_level": T("HELP_CC_ACTION"),
        "entries":      ctrl_entries,
    }

    return {"overview": overview, "categories": categories, "ctrl_chars": ctrl_chars}


def load_language_csv(csv_path, lang_code=None):
    """
    言語CSVを読み込んで文字列テーブルを更新する。

    CSVフォーマット:
      行1: #LANG_NAME  日本語  English  ...
      行2: #LANG_CODE  ja      en       ...
      行3: KEY         JA      EN       ...  (ヘッダー)
      行4以降: データ行

    lang_code: 読み込む言語コード (None の場合は最初の非空列を使用)
    戻り値: (成功, 言語名, 読み込み件数)
    """
    global _strings, _current_lang, _available_langs

    try:
        with open(csv_path, "r", encoding="utf-8-sig") as f:
            reader = csv.reader(f)
            rows = list(reader)
    except Exception as e:
        return False, str(e), 0

    if len(rows) < 3:
        return False, "CSVの行数が不足しています", 0

    # 言語名・コードを取得
    lang_names = {}
    lang_codes = {}
    col_index  = None

    for row in rows[:3]:
        if not row:
            continue
        if row[0] == "#LANG_NAME":
            for i, name in enumerate(row[1:], 1):
                if name.strip():
                    lang_names[i] = name.strip()
        elif row[0] == "#LANG_CODE":
            for i, code in enumerate(row[1:], 1):
                if code.strip():
                    lang_codes[i] = code.strip()

    # 利用可能な言語を更新
    _available_langs = {}
    for i in lang_names:
        code = lang_codes.get(i, f"lang{i}")
        _available_langs[code] = lang_names[i]

    # 対象言語の列インデックスを決定
    if lang_code:
        for i, code in lang_codes.items():
            if code == lang_code:
                col_index = i
                break
    if col_index is None:
        # デフォルト: 最初の非空列
        col_index = min(lang_codes.keys()) if lang_codes else 1

    target_lang_code = lang_codes.get(col_index, "unknown")
    target_lang_name = lang_names.get(col_index, target_lang_code)

    # データ行を読み込み
    new_strings = dict(_DEFAULT_STRINGS)
    loaded = 0
    header_passed = False

    for row in rows:
        if not row or row[0].startswith("#"):
            continue
        if row[0] == "KEY":
            header_passed = True
            continue
        if not header_passed:
            continue

        key = row[0].strip()
        if not key or col_index >= len(row):
            continue

        value = row[col_index].strip()
        if value:  # 空の場合はデフォルト(日本語)を維持
            new_strings[key] = value
            loaded += 1

    _strings = new_strings
    _current_lang = target_lang_code
    return True, target_lang_name, loaded


def get_available_langs():
    """利用可能な言語の辞書 {code: name} を返す"""
    return dict(_available_langs)


def get_current_lang():
    """現在の言語コードを返す"""
    return _current_lang


def get_all_keys():
    """全キーのリストを返す"""
    return list(_DEFAULT_STRINGS.keys())


# ===== GUI =====



class LanguageDialog:
    """言語設定ダイアログ"""

    def __init__(self, parent, current_csv_path=None, on_apply=None):
        self.on_apply = on_apply
        self.win = tk.Toplevel(parent)
        self.win.title(T("UI_LANG_SELECT"))
        self.win.geometry("520x340")
        self.win.resizable(False, False)
        self.win.grab_set()

        self.win.columnconfigure(0, weight=1)
        self.win.rowconfigure(2, weight=1)

        # タイトル
        title_bar = tk.Frame(self.win, bg="#0f172a", height=40)
        title_bar.grid(row=0, column=0, sticky="ew")
        title_bar.grid_propagate(False)
        tk.Label(title_bar, text=f"  {T('UI_LANG_SELECT')}",
                 bg="#0f172a", fg="#e2e8f0",
                 font=("", 11)).pack(side="left", padx=10, pady=8)

        # CSV選択
        csv_frame = tk.Frame(self.win, padx=16, pady=12, bg="#f1f5f9")
        csv_frame.grid(row=1, column=0, sticky="ew")
        csv_frame.columnconfigure(1, weight=1)

        tk.Label(csv_frame, text="言語CSV:", bg="#f1f5f9",
                 font=("", 10)).grid(row=0, column=0, sticky="w", padx=(0,8))
        self.csv_var = tk.StringVar(value=current_csv_path or "")
        tk.Entry(csv_frame, textvariable=self.csv_var,
                 font=("", 9)).grid(row=0, column=1, sticky="ew")
        tk.Button(csv_frame, text="...", command=self._browse_csv,
                  relief="flat", bg="#e2e8f0", padx=8, pady=3,
                  cursor="hand2").grid(row=0, column=2, padx=(6,0))

        tk.Label(csv_frame,
                 text="glassworm_i18n.csv を選択してください",
                 bg="#f1f5f9", font=("", 8), fg="#94a3b8"
                 ).grid(row=1, column=0, columnspan=3, sticky="w", pady=(4,0))

        # 言語リスト
        list_frame = tk.Frame(self.win, padx=16, pady=8, bg="#ffffff")
        list_frame.grid(row=2, column=0, sticky="nsew")
        list_frame.columnconfigure(0, weight=1)
        list_frame.rowconfigure(1, weight=1)

        tk.Label(list_frame, text="利用可能な言語:",
                 bg="#ffffff", font=("", 9), fg="#475569",
                 anchor="w").grid(row=0, column=0, sticky="ew")

        self.lang_listbox = tk.Listbox(
            list_frame, font=("", 10), height=6,
            selectmode="single", relief="flat",
            highlightthickness=1,
            highlightbackground="#e2e8f0")
        self.lang_listbox.grid(row=1, column=0, sticky="nsew", pady=4)

        vsb = ttk.Scrollbar(list_frame, command=self.lang_listbox.yview)
        vsb.grid(row=1, column=1, sticky="ns", pady=4)
        self.lang_listbox.configure(yscrollcommand=vsb.set)

        # 注記
        tk.Label(list_frame,
                 text="※ CSVを選択すると利用可能な言語が表示されます",
                 bg="#ffffff", font=("", 8), fg="#94a3b8"
                 ).grid(row=2, column=0, sticky="w")

        # ボタン
        btn_frame = tk.Frame(self.win, padx=16, pady=10, bg="#f1f5f9")
        btn_frame.grid(row=3, column=0, sticky="ew")
        bs = {"font": ("", 10), "relief": "flat", "padx": 14,
              "pady": 5, "cursor": "hand2"}
        tk.Button(btn_frame, text=T("UI_LANG_CANCEL"),
                  command=self.win.destroy,
                  bg="#e2e8f0", **bs).pack(side="right", padx=(6,0))
        tk.Button(btn_frame, text=T("UI_LANG_APPLY"),
                  command=self._apply,
                  bg="#185FA5", fg="white", **bs).pack(side="right")

        self.status_var = tk.StringVar(value="")
        tk.Label(btn_frame, textvariable=self.status_var,
                 bg="#f1f5f9", font=("", 8),
                 fg="#3B6D11").pack(side="left")

        # 初期CSV読み込み
        if current_csv_path and os.path.exists(current_csv_path):
            self._load_csv_preview(current_csv_path)

        # 現在の言語を選択状態にする
        self._select_current_lang()

    def _browse_csv(self):
        path = filedialog.askopenfilename(
            title=T("UI_LANG_CSV_SELECT"),
            filetypes=[("CSV", "*.csv"), ("*", "*.*")])
        if path:
            self.csv_var.set(path)
            self._load_csv_preview(path)

    def _load_csv_preview(self, path):
        """CSVを読み込んで言語リストを更新"""
        ok, lang_name, count = load_language_csv(path, lang_code="__preview__")
        # 利用可能言語を取得
        langs = get_available_langs()
        self.lang_listbox.delete(0, "end")
        self._lang_codes = []
        for code, name in langs.items():
            self.lang_listbox.insert("end", f"  {name}  ({code})")
            self._lang_codes.append(code)
        self._select_current_lang()

    def _select_current_lang(self):
        cur = get_current_lang()
        if hasattr(self, "_lang_codes"):
            for i, code in enumerate(self._lang_codes):
                if code == cur:
                    self.lang_listbox.selection_clear(0, "end")
                    self.lang_listbox.selection_set(i)
                    self.lang_listbox.see(i)
                    break

    def _apply(self):
        csv_path = self.csv_var.get().strip()
        if not csv_path or not os.path.exists(csv_path):
            self.status_var.set("CSVファイルを選択してください")
            return

        sel = self.lang_listbox.curselection()
        if not sel:
            self.status_var.set("言語を選択してください")
            return

        lang_code = self._lang_codes[sel[0]]
        ok, lang_name, count = load_language_csv(csv_path, lang_code=lang_code)
        if ok:
            self.status_var.set(
                T("UI_LANG_LOADED", lang=lang_name))
            if self.on_apply:
                self.on_apply(csv_path, lang_code)  # lang_code も渡す
            # ダイアログを閉じる
            self.win.after(800, self.win.destroy)
        else:
            self.status_var.set(T("UI_LANG_LOAD_ERR"))


class HelpWindow:
    """検出結果ヘルプウィンドウ"""

    def __init__(self, parent, filter_type=None, filter_section=None):
        self._hd = get_help_data()   # 翻訳済みヘルプデータ (起動時に確定)
        self.win = tk.Toplevel(parent)
        self.win.title(T("UI_TITLE_HELP"))
        self.win.geometry("820x600")
        self.win.minsize(700, 480)
        self.win.columnconfigure(0, weight=1)
        self.win.rowconfigure(1, weight=1)

        # タイトル
        title_bar = tk.Frame(self.win, bg="#0f172a", height=40)
        title_bar.grid(row=0, column=0, sticky="ew")
        title_bar.grid_propagate(False)
        tk.Label(title_bar,
                 text=f"  {T("UI_HELP_TITLE_BAR")}",
                 bg="#0f172a", fg="#e2e8f0",
                 font=("", 11)).pack(side="left", padx=10, pady=8)

        # メイン領域
        main = tk.Frame(self.win, bg="#ffffff")
        main.grid(row=1, column=0, sticky="nsew")
        main.columnconfigure(1, weight=1)
        main.rowconfigure(0, weight=1)

        # 左ペイン: 目次
        left = tk.Frame(main, bg="#f1f5f9", width=230)
        left.grid(row=0, column=0, sticky="nsew")
        left.grid_propagate(False)
        left.columnconfigure(0, weight=1)

        tk.Label(left, text=T("UI_HELP_CATEGORY"), bg="#f1f5f9",
                 font=("", 9, "bold"), fg="#475569",
                 anchor="w").pack(fill="x", padx=10, pady=(10, 4))

        self._make_nav_btn(left, T("UI_HELP_OVERVIEW"),
                           "#374151", "#f8fafc",
                           lambda: self._show_overview())
        self._make_nav_btn(left, T("UI_HELP_HOWTO"),
                           "#0e6b3d", "#ecfdf5",
                           lambda: self._show_howto())
        self._make_nav_btn(
            left,
            T("UI_HELP_CTRL_CHARS"),
            "#533AB7", "#EEEDFE",
            lambda: self._show_ctrl_chars())
        tk.Frame(left, bg="#e2e8f0", height=1).pack(fill="x", padx=8, pady=4)
        for cat in self._hd["categories"]:
            self._make_nav_btn(left, cat["title"], cat["color"], cat["bg"],
                               lambda c=cat: self._show_category(c))

        # 右ペイン: 詳細
        right = tk.Frame(main, bg="#ffffff")
        right.grid(row=0, column=1, sticky="nsew")
        right.columnconfigure(0, weight=1)
        right.rowconfigure(1, weight=1)

        self.banner_frame = tk.Frame(right, bg="#1e293b", height=36)
        self.banner_frame.grid(row=0, column=0, sticky="ew")
        self.banner_frame.grid_propagate(False)
        self.banner_label = tk.Label(self.banner_frame, text="",
            font=("", 10, "bold"), bg="#1e293b", fg="#e2e8f0")
        self.banner_label.pack(fill="both", expand=True, padx=12)

        txt_frame = tk.Frame(right)
        txt_frame.grid(row=1, column=0, sticky="nsew")
        txt_frame.columnconfigure(0, weight=1)
        txt_frame.rowconfigure(0, weight=1)

        self.text = tk.Text(txt_frame, wrap="word", font=("", 10),
            relief="flat", padx=16, pady=12,
            bg="#ffffff", fg="#1e293b",
            state="disabled", cursor="arrow")
        vsb = ttk.Scrollbar(txt_frame, command=self.text.yview)
        self.text.configure(yscrollcommand=vsb.set)
        self.text.grid(row=0, column=0, sticky="nsew")
        vsb.grid(row=0, column=1, sticky="ns")

        self.text.tag_configure("heading",
            font=("", 13, "bold"), foreground="#0f172a",
            spacing1=10, spacing3=6)
        self.text.tag_configure("summary",
            font=("", 10, "bold"), foreground="#A32D2D",
            spacing1=4, spacing3=8,
            lmargin1=8, lmargin2=8)
        self.text.tag_configure("body",
            font=("", 10), foreground="#374151",
            spacing1=2, lmargin1=8, lmargin2=8)

        if filter_type:
            for i, cat in enumerate(HELP_DATA["categories"]):
                type_match = filter_type in cat["type_keyword"]
                sec_kw = cat.get("section_keyword", "")
                sec_match = (not sec_kw or
                             (filter_section and sec_kw in filter_section))
                if type_match and sec_match:
                    self._show_category(self._hd["categories"][i])
                    return
        self._show_overview()

    def _make_nav_btn(self, parent, label, color, bg, command):
        btn = tk.Button(parent, text=label, command=command,
            anchor="w", relief="flat", cursor="hand2",
            bg=bg, fg=color, font=("", 8),
            wraplength=210, justify="left", padx=8, pady=4)
        btn.pack(fill="x", padx=6, pady=1)
        btn.bind("<Enter>", lambda e, b=btn, c=bg: b.config(bg="#e2e8f0"))
        btn.bind("<Leave>", lambda e, b=btn, c=bg: b.config(bg=c))

    def _set_text(self, items):
        self.text.config(state="normal")
        self.text.delete("1.0", "end")
        for tag, txt in items:
            self.text.insert("end", txt + "\n", tag)
        self.text.config(state="disabled")
        self.text.yview_moveto(0)


    def _show_ctrl_chars(self):
        cc = self._hd["ctrl_chars"]
        self.banner_label.config(
            text=f"  {cc['action_level']}",
            bg=cc["action_color"], fg="#ffffff")
        self.banner_frame.config(bg=cc["action_color"])

        self.text.config(state="normal")
        self.text.delete("1.0", "end")

        # タグ追加 (初回のみ)
        for tag in ("ctrl_symbol", "ctrl_name", "ctrl_danger",
                    "ctrl_danger_high", "ctrl_danger_mid", "ctrl_danger_low"):
            try:
                self.text.tag_configure(tag)
            except Exception:
                pass

        self.text.tag_configure("ctrl_symbol",
            font=("Courier", 12, "bold"), foreground="#533AB7",
            spacing1=10, spacing3=2)
        self.text.tag_configure("ctrl_name",
            font=("", 9), foreground="#64748b",
            spacing1=0, spacing3=2)
        self.text.tag_configure("ctrl_danger_high",
            font=("", 9, "bold"), foreground="#A32D2D")
        self.text.tag_configure("ctrl_danger_mid",
            font=("", 9, "bold"), foreground="#854F0B")
        self.text.tag_configure("ctrl_danger_low",
            font=("", 9, "bold"), foreground="#185FA5")
        self.text.tag_configure("ctrl_desc",
            font=("", 10), foreground="#374151",
            lmargin1=16, lmargin2=16, spacing1=2, spacing3=8)
        self.text.tag_configure("ctrl_sep",
            font=("", 4), foreground="#e2e8f0")

        self.text.insert("end", cc["title"] + "\n", "heading")
        self.text.insert("end", cc["summary"] + "\n\n", "summary")

        for entry in cc["entries"]:
            # 記号 + コードポイント
            self.text.insert("end",
                f"{entry['symbol']}  ", "ctrl_symbol")
            self.text.insert("end",
                f"{entry['codepoint']}  {entry['name']}\n", "ctrl_name")

            # 危険度バッジ (danger_level=言語非依存コード, danger=翻訳済み表示文字列)
            dlevel = entry.get("danger_level", "low")
            if dlevel in ("very_high", "high"):
                dtag = "ctrl_danger_high"
            elif dlevel == "mid":
                dtag = "ctrl_danger_mid"
            else:
                dtag = "ctrl_danger_low"
            self.text.insert("end",
                f"  {T('HELP_CC_DANGER_LBL')} {entry['danger']}\n", dtag)

            # 説明
            self.text.insert("end", entry["desc"] + "\n", "ctrl_desc")
            self.text.insert("end", "\n", "ctrl_sep")

        self.text.config(state="disabled")
        self.text.yview_moveto(0)

    def _show_howto(self):
        self.banner_label.config(
            text=f"  {T('UI_HELP_HOWTO')}", bg="#0e6b3d", fg="#ffffff")
        self.banner_frame.config(bg="#0e6b3d")

        self.text.config(state="normal")
        self.text.delete("1.0", "end")

        # タグ定義
        for tag in ("howto_lbl", "howto_arr", "howto_desc"):
            try:
                self.text.tag_configure(tag)
            except Exception:
                pass
        self.text.tag_configure("howto_lbl",
            font=("", 10, "bold"), foreground="#185FA5",
            lmargin1=16, lmargin2=16, spacing1=5, spacing3=1)
        self.text.tag_configure("howto_arr",
            font=("", 10), foreground="#94a3b8")
        self.text.tag_configure("howto_desc",
            font=("", 10), foreground="#374151",
            lmargin1=16, lmargin2=32, spacing1=0, spacing3=7)

        def _sec(key):
            self.text.insert("end", "\n" + T(key) + "\n", "summary")

        def _item(lbl, desc_key):
            self.text.insert("end", f"  {lbl}", "howto_lbl")
            self.text.insert("end", "  →  ", "howto_arr")
            self.text.insert("end", T(desc_key) + "\n", "howto_desc")

        # ページタイトルと導入
        self.text.insert("end", T("HELP_HOWTO_TITLE") + "\n", "heading")
        self.text.insert("end", T("HELP_HOWTO_INTRO") + "\n", "body")

        # ─── スキャン対象
        _sec("HELP_HOWTO_S1_HEAD")
        _item(T("UI_SCAN_TARGET"),  "HELP_HOWTO_S1_PATH")
        _item(T("UI_FOLDER_BTN") + "  (" + T("UI_SCAN_TARGET").rstrip(":").strip() + ")", "HELP_HOWTO_S1_FOLDER")
        _item(T("UI_FILE_BTN"),     "HELP_HOWTO_S1_FILE")
        _item(T("UI_SCAN_START"),   "HELP_HOWTO_S1_START")

        # ─── CSV出力先
        _sec("HELP_HOWTO_S2_HEAD")
        _item(T("UI_CSV_OUTPUT"),   "HELP_HOWTO_S2_DIR")
        _item(T("UI_FOLDER_BTN") + "  (" + T("UI_CSV_OUTPUT").rstrip(":").strip() + ")", "HELP_HOWTO_S2_BTN")

        # ─── スキャン設定オプション
        _sec("HELP_HOWTO_S3_HEAD")
        _item(T("UI_FILE_SIZE_LIMIT"), "HELP_HOWTO_S3_SIZE")
        _item(T("UI_OPT_RDATA_DG"), "HELP_HOWTO_S3_RDATA")
        _item(T("UI_OPT_SIG_CHECK"), "HELP_HOWTO_S3_SIG")

        # ─── 結果フィルタと表示
        _sec("HELP_HOWTO_S4_HEAD")
        _item(T("UI_FILTER_LABEL"), "HELP_HOWTO_S4_FILTER")
        _item(T("UI_FILTER_SEV"),   "HELP_HOWTO_S4_SEV")
        _item(T("UI_FILTER_CLEAR"), "HELP_HOWTO_S4_CLEAR")
        _item("MD5 / SHA-256",      "HELP_HOWTO_S4_HASH")

        # ─── 結果一覧
        _sec("HELP_HOWTO_S5_HEAD")
        self.text.insert("end", T("HELP_HOWTO_S5_BODY") + "\n", "body")

        # ─── 操作ボタン
        _sec("HELP_HOWTO_S6_HEAD")
        _item(T("UI_STOP_BTN"),     "HELP_HOWTO_S6_STOP")
        _item(T("UI_EXPORT_BTN"),   "HELP_HOWTO_S6_CSV")

        self.text.config(state="disabled")
        self.text.yview_moveto(0)

    def _show_overview(self):
        self.banner_label.config(text=f"  {T('UI_HELP_OVERVIEW_LBL')}", bg="#1e293b", fg="#e2e8f0")
        self.banner_frame.config(bg="#1e293b")
        ov = self._hd["overview"]
        items = [("heading", ov["title"])]
        for sec in ov["content"]:
            items.append(("summary", sec["heading"]))
            items.append(("body", sec["body"]))
        self._set_text(items)
        # 著作権表示を末尾に追加
        self.text.config(state="normal")
        self.text.tag_configure("copyright",
            font=("", 8), foreground="#94a3b8",
            justify="center", spacing1=20, spacing3=4)
        self.text.insert("end", "\n" + T("HELP_COPYRIGHT") + "\n", "copyright")
        self.text.config(state="disabled")

    def _show_category(self, cat):
        self.banner_label.config(
            text=T("HELP_ACTION_LEVEL", level=cat["action_level"]),
            bg=cat["action_color"], fg="#ffffff")
        self.banner_frame.config(bg=cat["action_color"])
        items = [
            ("heading", cat["title"]),
            ("summary", cat["summary"]),
            ("body", ""),
            ("body", cat["detail"]),
        ]
        self._set_text(items)


class GlasswormApp:
    def __init__(self, root):
        self.root = root
        self.root.title(T("UI_TITLE_MAIN"))
        self.root.geometry("1050x700")
        self.root.minsize(800, 500)

        self.results         = []      # 画面表示用 (上位MAX_DISPLAY件のみ)
        self.sort_col        = None   # 現在のソート列
        self.sort_reverse    = False  # ソート方向
        self._detached_items = []     # detach中のTreeviewアイテム
        self.hash_mode           = tk.StringVar(value='MD5')
        self._lang_csv_path      = None  # 読み込んだ言語CSVのパス
        self.all_results         = []    # 後処理用全件バッファ
        self.result_csv_path     = None  # 逐次書き出し先CSVパス
        self.csv_writer          = None
        self.csv_file            = None
        self.total_count         = 0     # 実際の総検出件数
        self.scan_path_var       = tk.StringVar()
        self.csv_save_dir_var    = tk.StringVar()
        self.max_size_var        = tk.IntVar(value=MAX_FILE_SIZE_MB)
        self.rdata_downgrade_var = tk.BooleanVar(value=False)  # .rdata/.rsrc格下げ
        self.sig_check_var       = tk.BooleanVar(value=False)  # 署名済み格下げ
        self._sig_cache          = {}    # ファイルパス→署名状態キャッシュ
        self.scanning            = False
        self.stop_requested      = False
        self._build_ui()

    def _build_ui(self):
        self.root.columnconfigure(0, weight=1)
        self.root.rowconfigure(4, weight=1)

        # タイトルバー
        title_frame = tk.Frame(self.root, bg="#0f172a", height=46)
        title_frame.grid(row=0, column=0, sticky="ew")
        title_frame.grid_propagate(False)
        self.title_label = tk.Label(
            title_frame,
            text=f"  {T('UI_TITLE_BAR')}",
            bg="#0f172a", fg="#e2e8f0", font=("", 11),
        )
        self.title_label.pack(side="left", padx=10, pady=12)
        self.help_btn = tk.Button(
            title_frame, text=T("UI_HELP_BTN"),
            command=self._open_help,
            bg="#1e3a5f", fg="#93c5fd",
            font=("", 9), relief="flat",
            padx=10, pady=4, cursor="hand2",
        )
        self.help_btn.pack(side="right", padx=10, pady=8)
        self.lang_btn = tk.Button(
            title_frame, text="Language",
            command=self._open_lang_dialog,
            bg="#1e293b", fg="#94a3b8",
            font=("", 9), relief="flat",
            padx=10, pady=4, cursor="hand2",
        )
        self.lang_btn.pack(side="right", padx=2, pady=8)

        # 操作パネル
        ctrl = tk.Frame(self.root, padx=12, pady=8, bg="#f1f5f9")
        ctrl.grid(row=1, column=0, sticky="ew")
        ctrl.columnconfigure(1, weight=1)

        self.scan_target_label = tk.Label(ctrl, text=T("UI_SCAN_TARGET"), bg="#f1f5f9",
                 font=("", 10))
        self.scan_target_label.grid(row=0, column=0, sticky="w", padx=(0, 6))
        tk.Entry(ctrl, textvariable=self.scan_path_var,
                 font=("", 10)).grid(row=0, column=1, sticky="ew", padx=4)

        bs = {"font": ("", 10), "relief": "flat",
              "padx": 10, "pady": 5, "cursor": "hand2"}
        self.folder_btn = tk.Button(ctrl, text=T("UI_FOLDER_BTN"), command=self._choose_dir,
                  bg="#e2e8f0", **bs)
        self.folder_btn.grid(row=0, column=2, padx=2)
        self.file_btn = tk.Button(ctrl, text=T("UI_FILE_BTN"), command=self._choose_file,
                  bg="#e2e8f0", **bs)
        self.file_btn.grid(row=0, column=3, padx=2)
        self.scan_start_btn = tk.Button(ctrl, text=T("UI_SCAN_START"), command=self._start_scan,
                  bg="#185FA5", fg="white", **bs)
        self.scan_start_btn.grid(row=0, column=4, padx=(8, 0))

        # CSV出力先
        self.csv_output_label = tk.Label(ctrl, text=T("UI_CSV_OUTPUT"), bg="#f1f5f9",
                 font=("", 10))
        self.csv_output_label.grid(row=1, column=0, sticky="w",
                                   padx=(0, 6), pady=(4, 0))
        self.csv_dir_entry = tk.Entry(
            ctrl, textvariable=self.csv_save_dir_var, font=("", 10))
        self.csv_dir_entry.grid(row=1, column=1, sticky="ew",
                                padx=4, pady=(4, 0))
        self.csv_folder_btn = tk.Button(ctrl, text=T("UI_FOLDER_BTN"), command=self._choose_csv_dir,
                  bg="#e2e8f0", **bs)
        self.csv_folder_btn.grid(row=1, column=2, padx=2, pady=(4, 0))
        self.csv_hint_label = tk.Label(
            ctrl,
            text=T("UI_CSV_HINT"),
            bg="#f1f5f9", font=("", 8), fg="#94a3b8", anchor="w")
        self.csv_hint_label.grid(row=1, column=3, columnspan=2,
                                  sticky="w", padx=(4, 0), pady=(4, 0))

        # 設定バー (上限サイズ + フィルタオプション)
        cfg = tk.Frame(self.root, padx=12, pady=4, bg="#ffffff")
        cfg.grid(row=2, column=0, sticky="ew")
        self.file_size_label = tk.Label(cfg, text=T("UI_FILE_SIZE_LIMIT"),
                 bg="#ffffff", font=("", 9), fg="#64748b")
        self.file_size_label.pack(side="left")
        tk.Spinbox(cfg, from_=1, to=2048, width=6,
                   textvariable=self.max_size_var,
                   font=("", 9)).pack(side="left", padx=4)
        self.file_size_unit_label = tk.Label(cfg, text=T("UI_FILE_SIZE_UNIT"),
                 bg="#ffffff", font=("", 9), fg="#64748b")
        self.file_size_unit_label.pack(side="left")

        # セパレータ
        tk.Label(cfg, text="  |  ", bg="#ffffff",
                 font=("", 9), fg="#cbd5e1").pack(side="left")
        # .rdata/.rsrc格下げチェックボックス
        self.rdata_chk = tk.Checkbutton(
            cfg, text=T("UI_OPT_RDATA_DG"),
            variable=self.rdata_downgrade_var,
            bg="#ffffff", font=("", 9), fg="#374151",
            activebackground="#ffffff", cursor="hand2")
        self.rdata_chk.pack(side="left", padx=(0, 8))
        # 署名済み格下げチェックボックス
        self.sig_chk = tk.Checkbutton(
            cfg, text=T("UI_OPT_SIG_CHECK"),
            variable=self.sig_check_var,
            bg="#ffffff", font=("", 9), fg="#374151",
            activebackground="#ffffff", cursor="hand2")
        self.sig_chk.pack(side="left")

        # 対応形式バッジ
        badge_frame = tk.Frame(self.root, bg="#ffffff", padx=12, pady=2)
        badge_frame.grid(row=3, column=0, sticky="ew")
        self.badge_label = tk.Label(badge_frame, text=T("UI_BADGE_LABEL"),
                 bg="#ffffff", font=("", 9), fg="#64748b")
        self.badge_label.pack(side="left")
        self.badge_binary = tk.Label(badge_frame,
                     text=f"  {T('UI_BADGE_BINARY')}  ",
                     bg="#1e3a5f", fg="#bfdbfe", font=("", 9),
                     padx=6, pady=2)
        self.badge_binary.pack(side="left", padx=4)
        self.badge_source = tk.Label(badge_frame,
                     text=f"  {T('UI_BADGE_SOURCE')}  ",
                     bg="#1c3a1c", fg="#bbf7d0", font=("", 9),
                     padx=6, pady=2)
        self.badge_source.pack(side="left", padx=4)

        # 統計カード
        stats_frame = tk.Frame(self.root, padx=12, pady=8, bg="#ffffff")
        stats_frame.grid(row=4, column=0, sticky="new")
        self.stat_labels = {}
        self.stat_text_labels = {}
        for i, (key, label, color) in enumerate([
            ("危険",  T("UI_STAT_DANGER"),    "#A32D2D"),
            ("注意",  T("UI_STAT_WARNING"),    "#854F0B"),
            ("情報",  T("UI_STAT_INFO"),  "#185FA5"),
            ("files", T("UI_STAT_FILES"), "#374151"),
        ]):
            f = tk.Frame(stats_frame, bg="#f8fafc",
                         highlightbackground="#e2e8f0",
                         highlightthickness=1, padx=14, pady=8)
            f.grid(row=0, column=i, padx=6, sticky="ew")
            stats_frame.columnconfigure(i, weight=1)
            n = tk.Label(f, text="-", font=("", 22, "bold"),
                         fg=color, bg="#f8fafc")
            n.pack()
            txt_lbl = tk.Label(f, text=label, font=("", 9),
                                fg="#64748b", bg="#f8fafc")
            txt_lbl.pack()
            self.stat_text_labels[key] = txt_lbl
            self.stat_labels[key] = n

        # 2段プログレスバー
        prog_frame = tk.Frame(self.root, padx=12, pady=4, bg="#ffffff")
        prog_frame.grid(row=5, column=0, sticky="ew")
        prog_frame.columnconfigure(1, weight=1)

        # 1段目: 全体進捗
        self.prog_total_label = tk.Label(prog_frame, text=T("UI_PROG_TOTAL"),
                 bg="#ffffff", font=("", 8), fg="#475569", width=8, anchor="e")
        self.prog_total_label.grid(row=0, column=0, sticky="e", padx=(0,4))
        self.progress_total = ttk.Progressbar(
            prog_frame, mode="determinate", maximum=100)
        self.progress_total.grid(row=0, column=1, sticky="ew", pady=2)
        self.progress_total_var = tk.StringVar(value="")
        tk.Label(prog_frame, textvariable=self.progress_total_var,
                 bg="#ffffff", font=("", 8), fg="#475569",
                 width=12, anchor="w").grid(row=0, column=2, padx=(4,12))

        # 2段目: 現在ファイル進捗
        self.prog_file_label = tk.Label(prog_frame, text=T("UI_PROG_CURRENT"),
                 bg="#ffffff", font=("", 8), fg="#94a3b8", width=8, anchor="e")
        self.prog_file_label.grid(row=1, column=0, sticky="e", padx=(0,4))
        self.progress_file = ttk.Progressbar(
            prog_frame, mode="determinate", maximum=100)
        self.progress_file.grid(row=1, column=1, sticky="ew", pady=2)
        self.progress_file_var = tk.StringVar(value="")
        tk.Label(prog_frame, textvariable=self.progress_file_var,
                 bg="#ffffff", font=("", 8), fg="#94a3b8",
                 width=12, anchor="w").grid(row=1, column=2, padx=(4,12))

        # 現在処理中ファイル名
        self.current_file_var = tk.StringVar(value="")
        tk.Label(prog_frame, textvariable=self.current_file_var,
                 font=("", 8), fg="#94a3b8",
                 bg="#ffffff", anchor="w").grid(
                 row=2, column=0, columnspan=3, sticky="ew", pady=(0,2))

        # フィルターバー
        filter_frame = tk.Frame(self.root, padx=12, pady=4, bg="#f8fafc")
        filter_frame.grid(row=6, column=0, sticky="ew")
        self.filter_label = tk.Label(filter_frame, text=T("UI_FILTER_LABEL"),
                 bg="#f8fafc", font=("", 9), fg="#475569")
        self.filter_label.pack(side="left")
        self.filter_var = tk.StringVar()
        self.filter_entry = tk.Entry(
            filter_frame, textvariable=self.filter_var,
            font=("", 9), width=20)
        self.filter_entry.pack(side="left", padx=4)
        self.filter_var.trace_add("write",
                                  lambda *a: self._apply_filter())
        self.filter_sev_label = tk.Label(filter_frame, text=T("UI_FILTER_SEV"),
                 bg="#f8fafc", font=("", 9), fg="#475569")
        self.filter_sev_label.pack(side="left", padx=(10,2))
        self.filter_sev = tk.StringVar(value=T("UI_FILTER_ALL"))
        self.sev_cb = ttk.Combobox(
            filter_frame, textvariable=self.filter_sev,
            values=[T("UI_FILTER_ALL"),T("RES_DANGER"),T("RES_WARNING"),T("RES_INFO")],
            state="readonly", width=6, font=("", 9))
        self.sev_cb.pack(side="left", padx=2)
        self.sev_cb.bind("<<ComboboxSelected>>",
                    lambda e: self._apply_filter())
        self.filter_clear_btn = tk.Button(filter_frame, text=T("UI_FILTER_CLEAR"),
                  command=self._clear_filter,
                  bg="#e2e8f0", relief="flat",
                  font=("", 9), padx=6, pady=2, cursor="hand2")
        self.filter_clear_btn.pack(side="left", padx=6)
        self.filter_count_var = tk.StringVar(value="")
        tk.Label(filter_frame, textvariable=self.filter_count_var,
                 bg="#f8fafc", font=("", 9),
                 fg="#64748b").pack(side="left", padx=8)
        # ハッシュ切替 (Combobox)
        self.hash_label = tk.Label(filter_frame, text=T("UI_HASH_LABEL"),
                 bg="#f8fafc", font=("", 9), fg="#475569")
        self.hash_label.pack(side="right", padx=(0,2))
        hash_cb = ttk.Combobox(
            filter_frame, textvariable=self.hash_mode,
            values=["MD5", "SHA256"],
            state="readonly", width=8, font=("", 9))
        hash_cb.pack(side="right", padx=(0,8))
        hash_cb.bind("<<ComboboxSelected>>",
                     lambda e: self._refresh_hash_col())

        # 結果テーブル
        table_frame = tk.Frame(self.root)
        table_frame.grid(row=7, column=0, sticky="nsew",
                         padx=12, pady=4)
        self.root.rowconfigure(7, weight=1)
        table_frame.columnconfigure(0, weight=1)
        table_frame.rowconfigure(0, weight=1)

        cols    = ("severity", "type", "file", "location", "codepoint",
                   "name", "method", "context", "predicted", "hashval")
        headers = (T("COL_SEVERITY"), T("COL_TYPE"), T("COL_FILE"),
                   T("COL_LOCATION"), T("COL_CODEPOINT"), T("COL_NAME"),
                   T("COL_METHOD"), T("COL_CONTEXT"),
                   T("COL_PREDICTED"), T("COL_HASH", mode="MD5"))
        widths  = (60, 140, 200, 130, 100, 180, 130, 200, 180, 260)

        self.tree = ttk.Treeview(table_frame, columns=cols,
                                 show="headings", selectmode="browse")
        for col, hdr, w in zip(cols, headers, widths):
            self.tree.heading(col, text=hdr,
                command=lambda c=col: self._sort_by_col(c))
            self.tree.column(col, width=w, minwidth=40, anchor="w", stretch=False)

        vsb = ttk.Scrollbar(table_frame, orient="vertical",
                            command=self.tree.yview)
        hsb = ttk.Scrollbar(table_frame, orient="horizontal",
                            command=self.tree.xview)
        self.tree.configure(yscrollcommand=vsb.set,
                            xscrollcommand=hsb.set)
        self.tree.grid(row=0, column=0, sticky="nsew")
        vsb.grid(row=0, column=1, sticky="ns")
        hsb.grid(row=1, column=0, sticky="ew")

        self.tree.tag_configure("危険", background="#FCEBEB")
        self.tree.tag_configure("注意", background="#FAEEDA")
        self.tree.tag_configure("情報", background="#E6F1FB")
        self.tree.bind("<Double-1>", self._on_row_double_click)
        self.table_hint_label = tk.Label(table_frame,
                 text=T("UI_TABLE_HINT"),
                 bg="#f8fafc", font=("", 8), fg="#94a3b8", anchor="w")
        self.table_hint_label.grid(row=2, column=0, sticky="ew", padx=4)

        # 下部バー
        bottom = tk.Frame(self.root, bg="#f1f5f9", padx=12, pady=6)
        bottom.grid(row=8, column=0, sticky="ew")
        self.status_var = tk.StringVar(value=T("MSG_SELECT_TARGET"))
        tk.Label(bottom, textvariable=self.status_var,
                 bg="#f1f5f9", font=("", 9), fg="#475569").pack(side="left")
        self.export_btn = tk.Button(bottom, text=T("UI_EXPORT_BTN"),
                  command=self._export_csv,
                  bg="#e2e8f0", font=("", 10), relief="flat",
                  padx=10, pady=4, cursor="hand2")
        self.export_btn.pack(side="right")
        self.stop_btn = tk.Button(
                  bottom, text=T("UI_STOP_BTN"),
                  command=self._stop_scan,
                  bg="#A32D2D", fg="white",
                  font=("", 10), relief="flat",
                  padx=10, pady=4,
                  cursor="hand2", state="disabled")
        self.stop_btn.pack(side="right", padx=8)

    def _choose_dir(self):
        p = filedialog.askdirectory(title=T("DLG_SELECT_FOLDER"))
        if p:
            self.scan_path_var.set(p)

    def _choose_csv_dir(self):
        p = filedialog.askdirectory(title=T("DLG_SELECT_CSV_DIR"))
        if p:
            self.csv_save_dir_var.set(p)

    def _choose_file(self):
        p = filedialog.askopenfilename(
            title=T("DLG_SELECT_FILE"),
            filetypes=[
                ("対応ファイル",
                 "*.exe *.dll *.sys *.py *.js *.ts "
                 "*.go *.c *.cpp *.java *.rb *.cs"),
                ("*", "*.*"),
            ],
        )
        if p:
            self.scan_path_var.set(p)

    def _start_scan(self):
        if self.scanning:
            return
        path = self.scan_path_var.get().strip()
        if not path or not os.path.exists(path):
            messagebox.showwarning(T("DLG_NO_TARGET"), T("DLG_NO_TARGET_MSG"))
            return

        # 上限サイズを設定に反映
        global MAX_FILE_SIZE
        MAX_FILE_SIZE = self.max_size_var.get() * 1024 * 1024

        self.scanning = True
        self.total_count = 0
        self.results = []
        self.all_results = []
        self._sig_cache = {}  # スキャン毎にキャッシュリセット
        self.progress_total.configure(value=0)
        self.progress_file.configure(value=0)
        self.progress_total_var.set("")
        self.progress_file_var.set("")
        self.status_var.set(T("MSG_SCANNING"))
        self.current_file_var.set("")
        for item in self.tree.get_children():
            self.tree.delete(item)
        for k in self.stat_labels:
            self.stat_labels[k].config(text="...")

        # 逐次CSV書き出し先を準備
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        csv_dir = self.csv_save_dir_var.get().strip()
        if not csv_dir:
            # 未指定: スキャン対象がフォルダならそこに、ファイルなら同じフォルダに
            scan_target = self.scan_path_var.get().strip()
            csv_dir = (scan_target
                       if os.path.isdir(scan_target)
                       else os.path.dirname(scan_target))
        if not os.path.isdir(csv_dir):
            import tempfile
            csv_dir = tempfile.gettempdir()
        self.result_csv_path = os.path.join(
            csv_dir, f"glassworm_scan_{ts}.csv")
        # ヒントラベルに保存先を表示
        self.csv_hint_label.config(
            text=T("MSG_CSV_SAVING", path=self.result_csv_path),
            fg="#185FA5")
        self.csv_file = open(self.result_csv_path, "w",
                             newline="", encoding="utf-8-sig")
        self.csv_writer = csv.DictWriter(self.csv_file, fieldnames=[
            "severity", "type", "file", "location",
            "codepoint", "name", "context", "scan_method"
        ])
        self.csv_writer.writeheader()

        self.stop_requested = False
        self.stop_btn.config(state="normal")
        Thread(target=self._run_scan, args=(path,), daemon=True).start()

    def _run_scan(self, path):
        def progress_cb(done, total, filename):
            pct = int(done / total * 100) if total else 0
            self.root.after(0, self._update_total, pct, done, total, filename)

        def chunk_cb(done_bytes, total_bytes):
            pct = int(done_bytes / total_bytes * 100) if total_bytes else 0
            self.root.after(0, self._update_file, pct, done_bytes, total_bytes)

        def result_cb(r):
            """検出1件ごとに呼ばれる逐次コールバック"""
            self.root.after(0, self._on_result, r)

        scan_path(path,
                  progress_callback=progress_cb,
                  stop_check=lambda: self.stop_requested,
                  file_chunk_callback=chunk_cb,
                  result_callback=result_cb)
        self.root.after(0, self._show_results, path)

    def _on_result(self, r):
        """検出1件ごとにCSV一時保存 + 全件バッファに追加"""
        self.total_count += 1
        # 全件バッファに追加 (後処理で誤検知判定に使う)
        self.all_results.append(r)

    def _update_total(self, pct, done, total, filename):
        self.progress_total.configure(value=pct)
        self.progress_total_var.set(f"{done}/{total}")
        self.progress_file.configure(value=0)
        self.progress_file_var.set("")
        self.current_file_var.set(f"処理中: {filename}")

    def _update_file(self, pct, done_bytes, total_bytes):
        self.progress_file.configure(value=pct)
        mb_done  = done_bytes  / (1024 * 1024)
        mb_total = total_bytes / (1024 * 1024)
        if mb_total >= 1:
            self.progress_file_var.set(
                f"{mb_done:.0f}/{mb_total:.0f}MB")
        else:
            self.progress_file_var.set(f"{pct}%")


    def _is_hex_dump_context(self, context):
        """
        contextが16進ダンプ主体かどうかを判定する。
        16進ダンプ形式 (XX XXXX ...) でASCII印字可能文字が30%未満なら True
        """
        if not context:
            return False
        # <U+XXXX> を除いた文字列でASCII率を計算
        import re
        stripped = re.sub(r'<U\+[0-9A-F]+>', '', context)
        if not stripped:
            return False
        ascii_chars = sum(1 for c in stripped if 0x20 <= ord(c) <= 0x7E
                          and c not in ' ')
        hex_chars = sum(1 for c in stripped if c in '0123456789ABCDEFabcdef ')
        total = len(stripped)
        # 16進文字が70%以上 かつ ASCII印字可能文字が30%未満
        return (hex_chars / total > 0.7 and ascii_chars / total < 0.3)

    def _postprocess_results(self):
        """
        スキャン完了後に誤検知を後処理で判定し深刻度を調整する。

        判定ルール:
        [A] 同一ファイルに「埋め込みフレームワーク検出」がある
            -> セクション外/不明 の検出を「誤検知(自動判定)」に変更
        [B] .text / .reloc / .pdata セクションの検出
            -> 「誤検知(自動判定)」に変更 (すでに情報扱いだが明示)
        [C] 埋め込みフレームワークがなく セクション外 に危険/注意がある
            -> 深刻度を維持 (本物の可能性あり)
        """
        # ファイルごとにフレームワーク検出の有無を集計
        fw_files = set()
        for r in self.all_results:
            if "埋め込みフレームワーク検出" in r.get("type", ""):
                fw_files.add(r["file"])

        MACHINE_CODE_SECS = {".text", ".reloc", ".pdata", ".debug", ".rsrc"}

        adjusted = []
        for r in self.all_results:
            r2 = dict(r)
            type_str = r2.get("type", "")
            sev      = r2.get("severity", "")
            filepath = r2.get("file", "")

            # ルールA: フレームワーク検出済みファイルのセクション外検出
            if (filepath in fw_files
                    and "セクション外" in type_str
                    and "埋め込みフレームワーク検出" not in type_str
                    and sev in ("危険", "注意")):
                r2["severity"] = "情報"
                r2["type"] = type_str + " [誤検知:FW由来]"
                r2["scan_method"] = (r2.get("scan_method", "") +
                                     " / フレームワーク圧縮データのため誤検知と判定")

            # ルールB: 機械語・再配置セクションの検出を誤検知として明示
            elif any(f"[{s}" in type_str for s in MACHINE_CODE_SECS):
                if sev in ("危険", "注意"):
                    r2["severity"] = "情報"
                    r2["type"] = type_str + " [誤検知:機械語]"
                    r2["scan_method"] = (r2.get("scan_method", "") +
                                         " / 機械語領域のバイト値の偶然一致のため誤検知と判定")

            adjusted.append(r2)

        # ルールC: .rdata/.rsrc格下げ (オプション有効時)
        if self.rdata_downgrade_var.get():
            RDATA_SECS = {".rdata", ".rsrc"}
            for r2 in adjusted:
                if any(f"[{s}" in r2.get("type", "") for s in RDATA_SECS):
                    if r2["severity"] in ("危険", "注意"):
                        r2["severity"] = "情報"
                        r2["type"] += " [格下げ:データ領域]"

        # ルールD: デジタル署名済みファイルの格下げ (オプション有効時)
        if self.sig_check_var.get():
            for r2 in adjusted:
                if r2["severity"] in ("危険", "注意"):
                    filepath = r2.get("file", "")
                    if filepath and self._check_has_valid_signature(filepath):
                        if r2["severity"] == "危険":
                            r2["severity"] = "注意"
                        else:
                            r2["severity"] = "情報"
                        r2["type"] += " [格下げ:署名済み]"

        return adjusted, fw_files

    def _show_results(self, path):
        # CSVファイルを閉じる
        if self.csv_file:
            try:
                self.csv_file.flush()
                self.csv_file.close()
            except Exception:
                pass
            self.csv_file = None
            self.csv_writer = None

        # 誤検知後処理
        adjusted, fw_files = self._postprocess_results()
        false_positive_count = sum(
            1 for r in adjusted if "誤検知" in r.get("type", ""))

        # adjusted に表示予想とハッシュを付加
        hmode = self.hash_mode.get()
        for r in adjusted:
            predicted, pred_enc = predict_display_string(
                r.get("context", ""), r.get("scan_method", ""))
            r["predicted"] = (f"{predicted} ({pred_enc})"
                              if predicted else "")
            # ハッシュ値を選択中のモードで設定
            if hmode == "MD5":
                r["hashval"] = r.get("hashval_md5", "")
            else:
                r["hashval"] = r.get("hashval_sha256", "")

        # CSVを後処理済み結果で書き直す
        if self.result_csv_path:
            try:
                import csv as _csv
                with open(self.result_csv_path, "w",
                          newline="", encoding="utf-8-sig") as cf:
                    writer = _csv.DictWriter(cf, fieldnames=[
                        "severity", "type", "file", "location",
                        "codepoint", "name", "context",
                        "scan_method", "predicted",
                        "hashval_md5", "hashval_sha256"],
                        extrasaction="ignore", restval="")
                    writer.writeheader()
                    writer.writerows(adjusted)
            except Exception as e:
                self.status_var.set(T("DLG_CSV_ERROR") + f": {e}")

        # 画面表示を後処理済み結果で再構築
        for item in self.tree.get_children():
            self.tree.delete(item)
        self.results = []
        display_count = 0
        for r in adjusted:
            if display_count < MAX_DISPLAY:
                sev = r["severity"]
                self.results.append(r)
                predicted, pred_enc = predict_display_string(
                    r.get("context", ""), r.get("scan_method", ""))
                pred_str = (f"{predicted} ({pred_enc})"
                            if predicted else "")
                hashval = r.get("hashval", "")
                self.tree.insert("", "end", values=(
                    sev, r["type"], r["file"], r["location"],
                    r["codepoint"], r["name"],
                    r["scan_method"], r["context"],
                    pred_str, hashval,
                ), tags=(sev,))
                display_count += 1
            elif display_count == MAX_DISPLAY:
                self.tree.insert("", "end", values=(
                    "情報", T("RES_LIMIT_EXCEEDED", limit=f"{MAX_DISPLAY:,}"),
                    T("RES_SEE_CSV"),
                    "", "", "", "", "", "", ""
                ))
                display_count += 1

        # 統計を後処理済み結果から集計
        counts = {"危険": 0, "注意": 0, "情報": 0}
        files_seen = set()
        for r in adjusted:
            counts[r["severity"]] = counts.get(r["severity"], 0) + 1
            files_seen.add(r["file"])

        for k in ("危険", "注意", "情報"):
            self.stat_labels[k].config(text=str(counts.get(k, 0)))
        self.stat_labels["files"].config(text=str(len(files_seen)))

        stopped = "(停止)" if self.stop_requested else ""
        real_count = sum(1 for r in adjusted
                         if "誤検知" not in r.get("type", ""))
        fp_note = (f" / 誤検知除外: {false_positive_count:,}件"
                   if false_positive_count > 0 else "")
        self.status_var.set(
            f"完了{stopped} - 総検出: {self.total_count:,}件"
            f" (要確認: {real_count:,}件{fp_note})"
        )
        self.progress_total.configure(value=100)
        self.progress_file.configure(value=100)
        self.progress_total_var.set("完了")
        self.progress_file_var.set("")
        self.current_file_var.set("")
        self.scanning = False
        self.stop_requested = False
        self.stop_btn.config(state="disabled")
        # ヒントラベルにCSV保存先を表示
        if self.result_csv_path and os.path.exists(self.result_csv_path):
            self.csv_hint_label.config(
                text=T("MSG_CSV_DONE", path=self.result_csv_path),
                fg="#3B6D11")
        gc.collect()


    def _sort_by_col(self, col):
        """列ヘッダークリックで昇順/降順ソート
        hashval列クリック時はMD5/SHA256を切り替えてからソート
        """
        # hashval列クリック時はハッシュ種別を切替
        if col == "hashval":
            new_mode = "SHA256" if self.hash_mode.get() == "MD5" else "MD5"
            self.hash_mode.set(new_mode)
            self._refresh_hash_col()
            return  # ソートはしない (切替のみ)

        if self.sort_col == col:
            self.sort_reverse = not self.sort_reverse
        else:
            self.sort_col    = col
            self.sort_reverse = False

        # ヘッダーに矢印を表示 (hashval以外)
        col_map = {
            "severity": "深刻度", "type": "種類", "file": "ファイル",
            "location": "位置", "codepoint": "コードポイント",
            "name": "文字名", "method": "解析方法",
            "context": "該当箇所", "predicted": "表示予想",
        }
        for c, base in col_map.items():
            arrow = " v" if (c == col and self.sort_reverse) else \
                    " ^" if (c == col) else ""
            self.tree.heading(c, text=base + arrow)
        # hashval列のヘッダーはハッシュ名を維持
        self._update_hash_heading()

        # Treeviewのデータを取得してソート
        items = [(self.tree.set(k, col), k)
                 for k in self.tree.get_children("")]
        items.sort(reverse=self.sort_reverse,
                   key=lambda x: x[0].lower() if x[0] else "")
        for idx, (_, k) in enumerate(items):
            self.tree.move(k, "", idx)

    def _apply_filter(self):
        """キーワード・深刻度でフィルター表示"""
        keyword = self.filter_var.get().lower().strip()
        sev_filter = self.filter_sev.get()

        # detach中のアイテムを一度すべて戻してから再フィルター
        for item in self._detached_items:
            try:
                self.tree.reattach(item, "", "end")
            except Exception:
                pass
        self._detached_items = []

        all_items = list(self.tree.get_children(""))
        shown = 0
        for item in all_items:
            vals = self.tree.item(item, "values")
            if not vals:
                continue
            sev = vals[0] if vals else ""

            hide = False
            # 深刻度フィルター
            if sev_filter != T("UI_FILTER_ALL") and sev != sev_filter:
                hide = True
            # キーワードフィルター (全列対象)
            if not hide and keyword:
                matched = any(keyword in str(v).lower() for v in vals)
                if not matched:
                    hide = True

            if hide:
                self.tree.detach(item)
                self._detached_items.append(item)
            else:
                shown += 1

        total = len(all_items)
        if keyword or sev_filter != T("UI_FILTER_ALL"):
            self.filter_count_var.set(T("UI_FILTER_COUNT", shown=f"{shown:,}", total=f"{total:,}"))
        else:
            self.filter_count_var.set("")

    def _clear_filter(self):
        """フィルターをクリアして全件表示"""
        self.filter_var.set("")
        self.filter_sev.set(T("UI_FILTER_ALL"))
        # detach中のアイテムを全て戻す
        for item in self._detached_items:
            try:
                self.tree.reattach(item, "", "end")
            except Exception:
                pass
        self._detached_items = []
        self.filter_count_var.set("")

    def _update_hash_heading(self):
        """hashval列のヘッダー名をハッシュ種別に合わせて更新"""
        hmode = self.hash_mode.get()
        # ソート中の場合は矢印も付ける
        arrow = ""
        if self.sort_col == "hashval":
            arrow = " v" if self.sort_reverse else " ^"
        self.tree.heading("hashval",
                          text=T("COL_HASH", mode=hmode) + arrow)

    def _refresh_hash_col(self):
        """ハッシュ種別切替時にTreeviewとComboboxを連動更新"""
        hmode = self.hash_mode.get()
        key = "hashval_md5" if hmode == "MD5" else "hashval_sha256"

        # 列ヘッダー名を更新 (ハッシュ名を含む)
        self._update_hash_heading()

        # 各行のhashval列をまとめて差し替え
        # ファイルパス -> ハッシュ値 のキャッシュを作成
        hash_cache = {}
        for r in self.results:
            fp = r.get("file", "")
            if fp not in hash_cache:
                hash_cache[fp] = r.get(key, "")
            r["hashval"] = hash_cache[fp]

        # Treeviewを再描画 (detach中も含めて全アイテム)
        all_items = list(self.tree.get_children(""))
        all_items += self._detached_items
        for item in all_items:
            try:
                vals = list(self.tree.item(item, "values"))
                if len(vals) >= 10:
                    iid_file = str(vals[2])
                    new_hash = ""
                    for fp, h in hash_cache.items():
                        if iid_file in fp or fp.endswith(iid_file):
                            new_hash = h
                            break
                    vals[9] = new_hash
                    self.tree.item(item, values=vals)
            except Exception:
                pass

    def _open_lang_dialog(self):
        LanguageDialog(
            self.root,
            current_csv_path=self._lang_csv_path,
            on_apply=self._on_lang_applied)

    def _on_lang_applied(self, csv_path, lang_code=None):
        """言語適用後にUIを更新・設定を保存する"""
        self._lang_csv_path = csv_path
        # 言語コードが渡されない場合は現在の言語を使用
        code_to_save = lang_code or get_current_lang()
        # 設定ファイルに保存
        saved = save_lang_settings(csv_path, code_to_save)
        self._refresh_ui_strings()
        # 保存先をステータスに表示
        if saved:
            path = _get_settings_path()
            self.status_var.set(T("MSG_LANG_SAVED", path=path))

    def _refresh_ui_strings(self):
        """言語切替後にUI上のテキストを一括更新する"""
        # ウィンドウタイトル
        self.root.title(T("UI_TITLE_MAIN"))
        # タイトルバーのラベルとボタン
        self.title_label.config(text=f"  {T('UI_TITLE_BAR')}")
        self.help_btn.config(text=T("UI_HELP_BTN"))
        # lang_btn は常に "Language" 固定 (言語に関係なく押せる必要があるため更新しない)
        # 操作パネル
        self.scan_target_label.config(text=T("UI_SCAN_TARGET"))
        self.folder_btn.config(text=T("UI_FOLDER_BTN"))
        self.file_btn.config(text=T("UI_FILE_BTN"))
        self.scan_start_btn.config(text=T("UI_SCAN_START"))
        self.csv_output_label.config(text=T("UI_CSV_OUTPUT"))
        self.csv_folder_btn.config(text=T("UI_FOLDER_BTN"))
        self.csv_hint_label.config(text=T("UI_CSV_HINT"))
        self.file_size_label.config(text=T("UI_FILE_SIZE_LIMIT"))
        self.file_size_unit_label.config(text=T("UI_FILE_SIZE_UNIT"))
        self.rdata_chk.config(text=T("UI_OPT_RDATA_DG"))
        self.sig_chk.config(text=T("UI_OPT_SIG_CHECK"))
        # バッジ
        self.badge_label.config(text=T("UI_BADGE_LABEL"))
        self.badge_binary.config(text=f"  {T('UI_BADGE_BINARY')}  ")
        self.badge_source.config(text=f"  {T('UI_BADGE_SOURCE')}  ")
        # 統計カード
        for key, lbl_key in [
            ("危険",  "UI_STAT_DANGER"),
            ("注意",  "UI_STAT_WARNING"),
            ("情報",  "UI_STAT_INFO"),
            ("files", "UI_STAT_FILES"),
        ]:
            self.stat_text_labels[key].config(text=T(lbl_key))
        # プログレスバー
        self.prog_total_label.config(text=T("UI_PROG_TOTAL"))
        self.prog_file_label.config(text=T("UI_PROG_CURRENT"))
        # フィルターバー
        self.filter_label.config(text=T("UI_FILTER_LABEL"))
        self.filter_sev_label.config(text=T("UI_FILTER_SEV"))
        self.filter_sev.set(T("UI_FILTER_ALL"))
        self.sev_cb.config(values=[
            T("UI_FILTER_ALL"), T("RES_DANGER"),
            T("RES_WARNING"), T("RES_INFO")])
        self.filter_clear_btn.config(text=T("UI_FILTER_CLEAR"))
        self.hash_label.config(text=T("UI_HASH_LABEL"))
        # テーブルヒント
        self.table_hint_label.config(text=T("UI_TABLE_HINT"))
        # 下部バー
        self.export_btn.config(text=T("UI_EXPORT_BTN"))
        self.stop_btn.config(text=T("UI_STOP_BTN"))
        # ステータスバー
        if not self.scanning:
            self.status_var.set(T("MSG_SELECT_TARGET"))
        # テーブルヘッダーを更新
        col_map = {
            "severity":  T("COL_SEVERITY"),
            "type":      T("COL_TYPE"),
            "file":      T("COL_FILE"),
            "location":  T("COL_LOCATION"),
            "codepoint": T("COL_CODEPOINT"),
            "name":      T("COL_NAME"),
            "method":    T("COL_METHOD"),
            "context":   T("COL_CONTEXT"),
            "predicted": T("COL_PREDICTED"),
            "hashval":   T("COL_HASH", mode=self.hash_mode.get()),
        }
        for col, hdr in col_map.items():
            self.tree.heading(col, text=hdr)

    def _open_help(self, filter_type=None, filter_section=None):
        HelpWindow(self.root, filter_type, filter_section)

    def _on_row_double_click(self, event):
        item = self.tree.focus()
        if not item:
            return
        values = self.tree.item(item, "values")
        if not values or len(values) < 7:
            return
        type_str   = str(values[1])
        method_str = str(values[6])
        import re
        sec_match = re.search(r"\[([^\]]+)\]", type_str)
        section = sec_match.group(1) if sec_match else ""
        if "テキスト解析" in method_str:
            section = "テキスト解析"
        type_kw = ""
        for kw in ["双方向制御文字", "ゼロ幅文字",
                   "同形異字候補", "埋め込みフレームワーク検出"]:
            if kw in type_str:
                type_kw = kw
                break
        self._open_help(filter_type=type_kw, filter_section=section)

    def _stop_scan(self):
        if not self.scanning:
            return
        self.stop_requested = True
        self.stop_btn.config(state="disabled")
        self.status_var.set(T("MSG_STOPPING"))

    def _check_has_valid_signature(self, filepath):
        """Windowsのデジタル署名 (Authenticode) を確認する。結果はキャッシュする。"""
        if filepath in self._sig_cache:
            return self._sig_cache[filepath]
        valid = False
        try:
            # シングルクォートを '' にエスケープしてPowerShellインジェクションを防ぐ。
            # -LiteralPath を使用してワイルドカード展開も無効化する。
            safe_path = filepath.replace("'", "''")
            result = subprocess.run(
                ["powershell", "-NonInteractive", "-WindowStyle", "Hidden",
                 "-Command",
                 f"(Get-AuthenticodeSignature -LiteralPath '{safe_path}').Status"],
                capture_output=True, text=True, timeout=10,
                creationflags=subprocess.CREATE_NO_WINDOW
            )
            valid = result.stdout.strip() == "Valid"
        except Exception:
            valid = False
        self._sig_cache[filepath] = valid
        return valid

    def _export_csv(self):
        if not self.result_csv_path or not os.path.exists(self.result_csv_path):
            messagebox.showinfo(T("DLG_NO_DATA"), T("DLG_NO_DATA_MSG"))
            return
        # 保存先フォルダを csv_save_dir_var から取得 (未設定時はスキャン対象と同じ場所)
        save_dir = self.csv_save_dir_var.get().strip()
        if not save_dir or not os.path.isdir(save_dir):
            save_dir = os.path.dirname(self.result_csv_path)
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        save_path = os.path.join(save_dir, f"glassworm_report_{ts}.csv")
        try:
            import shutil
            shutil.copy2(self.result_csv_path, save_path)
        except Exception as e:
            messagebox.showerror(T("DLG_CSV_ERROR"), str(e))
            return
        messagebox.showinfo(
            T("DLG_CSV_DONE"),
            T("DLG_CSV_DONE_MSG", path=save_path, total=f"{self.total_count:,}")
        )


# ===== エントリポイント =====


class SplashScreen:
    """
    起動中スプラッシュスクリーン。
    root (Tk) を受け取り、その Toplevel として表示する。
    メインウィンドウ表示前に即座に表示し、起動完了後に自動で閉じる。
    """
    def __init__(self, root):
        self.root = root
        self.win = tk.Toplevel(root)
        self.win.overrideredirect(True)   # タイトルバーなし
        self.win.attributes("-topmost", True)  # 最前面
        self.win.configure(bg="#0f172a")

        # 画面中央に配置
        W, H = 360, 200
        sw = self.win.winfo_screenwidth()
        sh = self.win.winfo_screenheight()
        x = (sw - W) // 2
        y = (sh - H) // 2
        self.win.geometry(f"{W}x{H}+{x}+{y}")

        # アイコン的な上部帯
        tk.Frame(self.win, bg="#185FA5", height=6).pack(fill="x")

        # アプリ名
        tk.Label(self.win,
                 text=APP_NAME,
                 bg="#0f172a", fg="#e2e8f0",
                 font=("", 14, "bold")).pack(pady=(24, 4))

        # バージョン
        tk.Label(self.win,
                 text=APP_VERSION,
                 bg="#0f172a", fg="#93c5fd",
                 font=("", 11)).pack()

        # 区切り線
        tk.Frame(self.win, bg="#1e3a5f", height=1).pack(
            fill="x", padx=30, pady=16)

        # ステータスメッセージ
        self.status_var = tk.StringVar(value="起動しています...")
        tk.Label(self.win,
                 textvariable=self.status_var,
                 bg="#0f172a", fg="#64748b",
                 font=("", 9)).pack()

        # プログレスバー
        self.progress = ttk.Progressbar(
            self.win, mode="indeterminate", length=300)
        self.progress.pack(pady=(10, 0))
        self.progress.start(12)

        self.win.update()

    def set_status(self, msg):
        """ステータスメッセージを更新する"""
        self.status_var.set(msg)
        self.win.update()

    def close(self):
        """スプラッシュを閉じる (Toplevelのみ破棄)"""
        try:
            self.progress.stop()
            self.win.destroy()
        except Exception:
            pass

def main():
    # PyInstaller --splash のスプラッシュを閉じる
    try:
        import pyi_splash
        pyi_splash.update_text('Starting...')
        pyi_splash.close()
    except ImportError:
        pass  # .py 直接実行時は無視

    # root (Tk) を先に生成して非表示に
    root = tk.Tk()
    root.withdraw()   # メインウィンドウをまだ隠す

    # スプラッシュを Toplevel として即座に表示
    splash = SplashScreen(root)
    splash.set_status("初期化中...")
    root.update()

    style = ttk.Style()
    style.theme_use("clam")
    style.configure("Treeview", rowheight=24, font=("", 10))
    style.configure("Treeview.Heading", font=("", 10, "bold"))

    splash.set_status("UIを構築中...")
    app = GlasswormApp(root)

    def _apply_saved_lang():
        """UI構築完了後に保存済み言語を適用してスプラッシュを閉じる"""
        # 言語設定を読み込む
        splash.set_status("言語設定を読み込み中...")
        ok, saved_csv, saved_lang = load_lang_settings()
        if ok and saved_csv:
            app._lang_csv_path = saved_csv
            app._refresh_ui_strings()
        elif _get_settings_path() and os.path.exists(_get_settings_path()):
            import json as _json
            try:
                with open(_get_settings_path()) as _f:
                    _d = _json.load(_f)
                _csv = _d.get('lang_csv','')
                if _csv and not os.path.exists(_csv):
                    app.status_var.set(T("MSG_LANG_CSV_MISS", csv=_csv))
            except Exception:
                pass

        # スプラッシュを閉じてメインウィンドウを表示
        splash.set_status("完了")
        root.after(200, _show_main)

    def _show_main():
        """メインウィンドウを表示してスプラッシュを閉じる"""
        splash.close()
        root.deiconify()   # メインウィンドウを表示
        root.lift()
        root.focus_force()

    # UIが完全に構築・描画された後に言語を適用
    root.after(50, _apply_saved_lang)

    def _on_closing():
        """アプリ終了時に一時CSVファイルを削除する。"""
        import tempfile
        tmp = tempfile.gettempdir()
        csv_path = getattr(app, "result_csv_path", None)
        if csv_path:
            try:
                if app.csv_file:
                    app.csv_file.close()
                    app.csv_file = None
            except Exception:
                pass
            try:
                if os.path.isfile(csv_path) and os.path.dirname(csv_path) == tmp:
                    os.remove(csv_path)
            except Exception:
                pass
        root.destroy()

    root.protocol("WM_DELETE_WINDOW", _on_closing)

    # メインループは root (Tk) で回す
    root.mainloop()


if __name__ == "__main__":
    main()
