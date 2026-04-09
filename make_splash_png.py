"""
スプラッシュ画像生成スクリプト
glassworm_detector_vX_X_X.py のバージョンに合わせた splash.png を生成する。

使用方法:
    python make_splash_png.py

必要ライブラリ:
    pip install pillow
"""

import sys
import os
import re

# ===== バージョンを .py ファイルから自動取得 =====

def get_app_version():
    """同フォルダ内の glassworm_detector_*.py から APP_VERSION を読み取る"""
    folder = os.path.dirname(os.path.abspath(__file__))
    for fname in sorted(os.listdir(folder), reverse=True):
        if fname.startswith("glassworm_detector_") and fname.endswith(".py"):
            fpath = os.path.join(folder, fname)
            try:
                with open(fpath, "r", encoding="utf-8") as f:
                    for line in f:
                        m = re.match(r'\s*APP_VERSION\s*=\s*["\']([^"\']+)["\']', line)
                        if m:
                            return m.group(1)
            except Exception:
                continue
    return "v?.?.?"


# ===== 画像パラメータ =====

WIDTH  = 600
HEIGHT = 350

BG_COLOR       = (13, 27, 42)       # 背景: 濃紺
ACCENT_COLOR   = (59, 130, 246)     # アクセント: 青
TITLE_COLOR    = (226, 232, 240)    # タイトル: 明るいグレー白
VERSION_COLOR  = (96, 165, 250)     # バージョン: ライトブルー
SUBTITLE_COLOR = (148, 163, 184)    # サブタイトル: グレー
FOOTER_COLOR   = (71, 85, 105)      # フッター: 暗いグレー
BAR_BG_COLOR   = (30, 41, 59)       # プログレスバー背景
BAR_FG_COLOR   = (59, 130, 246)     # プログレスバー前景
STATUS_COLOR   = (203, 213, 225)    # ステータステキスト


def make_splash(output_path, version):
    from PIL import Image, ImageDraw, ImageFont

    img  = Image.new("RGB", (WIDTH, HEIGHT), BG_COLOR)
    draw = ImageDraw.Draw(img)

    # ----- フォント読み込み -----
    def load_font(size, bold=False):
        """Windows / Mac / Linux 共通でシステムフォントを探す"""
        candidates_bold = [
            "C:/Windows/Fonts/arialbd.ttf",
            "C:/Windows/Fonts/calibrib.ttf",
            "/System/Library/Fonts/Helvetica.ttc",
            "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
        ]
        candidates_normal = [
            "C:/Windows/Fonts/arial.ttf",
            "C:/Windows/Fonts/calibri.ttf",
            "/System/Library/Fonts/Helvetica.ttc",
            "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        ]
        candidates = candidates_bold if bold else candidates_normal
        for path in candidates:
            if os.path.exists(path):
                try:
                    return ImageFont.truetype(path, size)
                except Exception:
                    continue
        # フォールバック: PIL デフォルトフォント
        try:
            return ImageFont.load_default(size=size)
        except TypeError:
            return ImageFont.load_default()

    font_title    = load_font(42, bold=True)
    font_version  = load_font(28, bold=False)
    font_subtitle = load_font(16, bold=False)
    font_status   = load_font(14, bold=False)
    font_footer   = load_font(12, bold=False)

    # ----- 上部アクセントライン -----
    draw.rectangle([0, 0, WIDTH, 4], fill=ACCENT_COLOR)

    # ----- タイトル -----
    title_text = "Glassworm Detector"
    bbox = draw.textbbox((0, 0), title_text, font=font_title)
    tw = bbox[2] - bbox[0]
    draw.text(((WIDTH - tw) // 2, 60), title_text,
              fill=TITLE_COLOR, font=font_title)

    # ----- バージョン -----
    ver_text = version
    bbox = draw.textbbox((0, 0), ver_text, font=font_version)
    vw = bbox[2] - bbox[0]
    draw.text(((WIDTH - vw) // 2, 114), ver_text,
              fill=VERSION_COLOR, font=font_version)

    # ----- サブタイトル -----
    sub_text = "Unicode / Trojan Source Detection Tool"
    bbox = draw.textbbox((0, 0), sub_text, font=font_subtitle)
    sw = bbox[2] - bbox[0]
    draw.text(((WIDTH - sw) // 2, 154), sub_text,
              fill=SUBTITLE_COLOR, font=font_subtitle)

    # ----- 区切りライン -----
    draw.line([(60, 182), (WIDTH - 60, 182)], fill=ACCENT_COLOR, width=1)

    # ----- ステータステキスト -----
    st_text = "Starting up..."
    bbox = draw.textbbox((0, 0), st_text, font=font_status)
    stw = bbox[2] - bbox[0]
    draw.text(((WIDTH - stw) // 2, 194), st_text,
              fill=STATUS_COLOR, font=font_status)

    # ----- プログレスバー (装飾) -----
    bar_x      = 60
    bar_y      = 220
    bar_width  = WIDTH - 120
    bar_height = 8
    bar_radius = 4

    # バー背景 (角丸矩形)
    draw.rounded_rectangle(
        [bar_x, bar_y, bar_x + bar_width, bar_y + bar_height],
        radius=bar_radius, fill=BAR_BG_COLOR)

    # バー前景 (約 35%)
    fg_width = int(bar_width * 0.35)
    draw.rounded_rectangle(
        [bar_x, bar_y, bar_x + fg_width, bar_y + bar_height],
        radius=bar_radius, fill=BAR_FG_COLOR)

    # ----- フッター -----
    ft_text = "Glassworm Detector Project"
    bbox = draw.textbbox((0, 0), ft_text, font=font_footer)
    ftw = bbox[2] - bbox[0]
    draw.text(((WIDTH - ftw) // 2, HEIGHT - 36), ft_text,
              fill=FOOTER_COLOR, font=font_footer)

    img.save(output_path, "PNG")
    print(f"Saved: {output_path}  ({version})")


if __name__ == "__main__":
    version = get_app_version()
    out_dir = os.path.dirname(os.path.abspath(__file__))
    out_path = os.path.join(out_dir, "splash.png")

    try:
        make_splash(out_path, version)
    except ImportError:
        print("ERROR: Pillow が必要です。  pip install pillow  を実行してください。")
        sys.exit(1)
    except Exception as e:
        print(f"ERROR: {e}")
        sys.exit(1)
