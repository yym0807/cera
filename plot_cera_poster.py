"""
CERA 期末海報高解析圖表繪製腳本（n=32 單一切線響應式版）

功能：
  1. 圖一 (fig1_score_distribution)：3 組帶狀一維散佈圖（單一決策切線、組別均分、FP 標註、均分差距）
  2. 圖二 (fig2_ablation_analysis)：消融實驗雙視角圖（左：正常／釣魚兩類正確率對照｜右：關鍵案例分數位移啞鈴圖）

響應式設計重點：
  - 修改 DECISION_THRESHOLD（支援 50 / 55 / 40 等），圖表切線、底色分區、完整版指標與啞鈴圖漏報標註皆自動連動。
  - 修改 LAYOUT_MODE（"standard" / "wide" / "compact"），自動等比縮放畫布尺寸、字級與間距，適配不同海報欄寬。
  - 可透過 SHOW_FOUR_TIER_GUIDES 開關決定是否在背景加上微淡的四階段刻度輔助線（25 / 50 / 75）。

使用方式：
  python plot_cera_poster.py
"""

from collections import Counter
from pathlib import Path
import sys
import numpy as np
import matplotlib.pyplot as plt
from matplotlib.font_manager import FontProperties, fontManager


# ==============================================================================
# 1. 響應式核心控制區（CONFIG）：只需改這裡即可快速微調海報圖表
# ==============================================================================
OUTPUT_DIR = Path("poster_figures")
EXPORT_FORMATS = ("png", "svg")   # 海報印刷推薦 svg（向量無損）與 300 DPI png
DPI = 300

# 單一決策切線：建議 50（0-100 正中點，對應前端四階段前二段安全 vs 後二段警示）
# 若想比較 55 或 40，直接修改此數值即可自動連動更新兩張圖
DECISION_THRESHOLD = 50

# 版面響應式預設：
#   "standard" -> 適合一般簡報 / 海報半欄至跨欄（預設）
#   "wide"     -> 適合海報橫幅寬版（圖形較扁長、留白充裕）
#   "compact"  -> 適合海報較窄欄位（字體相對放大、比例緊湊）
LAYOUT_MODE = "standard"

# 是否在背景加上極淡的四階段危險度參考刻度線（25 / 75，與前端四階段呼應）
SHOW_FOUR_TIER_GUIDES = False

# 若自動偵測字體不滿意，可直接填入電腦內字體檔完整路徑，例如：
# CUSTOM_FONT_REGULAR = r"C:\Windows\Fonts\msjh.ttc"
# CUSTOM_FONT_BOLD    = r"C:\Windows\Fonts\msjhbd.ttc"
CUSTOM_FONT_REGULAR = None
CUSTOM_FONT_BOLD = None

# 響應式版面配置表（畫布尺寸與字體倍率）
LAYOUT_PRESETS = {
    "standard": {
        "fig1_size": (10.8, 5.8),
        "fig2_size": (15.0, 6.2),
        "font_scale": 1.00,
        "fig2_ratios": [0.96, 1.38],
    },
    "wide": {
        "fig1_size": (12.2, 5.4),
        "fig2_size": (16.4, 5.8),
        "font_scale": 1.04,
        "fig2_ratios": [0.95, 1.42],
    },
    "compact": {
        "fig1_size": (9.4, 5.6),
        "fig2_size": (13.4, 6.0),
        "font_scale": 0.96,
        "fig2_ratios": [0.94, 1.34],
    },
}

# 統一視覺色彩 Token（高對比、印刷清晰）
PALETTE = {
    "safe_bg": "#dcfce7",
    "risk_bg": "#fee2e2",
    "threshold_line": "#c2410c",
    "threshold_text": "#9a3412",
    "tier_guide": "#94a3b8",
    "official": "#15803d",
    "lots": "#0284c7",
    "phish": "#dc2626",
    "fp_fill": "#f97316",
    "fp_edge": "#7c2d12",
    "full": "#1d4ed8",
    "noocr": "#f59e0b",
    "nobv": "#dc2626",
    "ink": "#111827",
    "muted": "#6b7280",
}


# ==============================================================================
# 2. 實驗數據定義區（n = 32 有效存活樣本）
# ==============================================================================
FIG1_DATA = {
    "title": "CERA 真實網址風險分數分布（有效樣本 n=32）",
    "ylabel": "CERA 綜合風險分數 (0–100)",
    "groups": [
        {
            "key": "official",
            "label": "官方正常網站\n(n=12)",
            "scores": [5, 5, 5, 5, 15, 15, 15, 15, 15, 15, 15, 18],
            "is_phish": False,
            "color": PALETTE["official"],
            "badge_pos": (0.0, 26.5, "center"),
        },
        {
            "key": "lots",
            "label": "合法免費託管平台網站\n(n=8)",
            "scores": [15, 15, 15, 20, 20, 20, 65, 75],
            "is_phish": False,
            "color": PALETTE["lots"],
            "badge_pos": (1.28, 30.6, "left"),
        },
        {
            "key": "phish",
            "label": "存活釣魚網站\n(n=12)",
            "scores": [65, 75, 75, 82, 85, 85, 85, 85, 85, 85, 85, 85],
            "is_phish": True,
            "color": PALETTE["phish"],
            "badge_pos": (2.0, 94.2, "center"),
            # 82 分與組均值 81.4 接近，微幅左移避免被平均數菱形遮擋
            "score_x_nudge": {82: -0.14},
        },
    ],
    "fp_annotations": [
        {
            "text": "FP: benign_19 (75分)\nGoogle Workspace Blog",
            "xy": (0.97, 75.5),
            "xytext": (0.40, 86.0),
            "rad": -0.12,
        },
        {
            "text": "FP: benign_20 (65分)\nGoogle Developers Blog",
            "xy": (1.03, 64.5),
            "xytext": (1.50, 58.2),
            "rad": -0.10,
        },
    ],
    "gap_x": 2.38,
}

# 消融實驗於不同單一切線下的精確筆數統計（由 n=32 凍結快照實際分數計算驗證）
# 格式：{"benign": (正常網站正確放行數, 正常總數), "phish": (釣魚網站正確攔截數, 釣魚總數)}
# 註：在 [46, 65] 區間內（含 50 與 55 分）各組樣本無跨越邊界者，因此 50 與 55 結果完全一致。
ABLATION_ACCURACY_TABLE = {
    "ge_50": {
        # Full:   正常 <50: 18/20 (FP: benign_19=75, benign_20=65) | 釣魚 >=50: 12/12
        # no_ocr: 正常 <50: 18/20                                  | 釣魚 >=50: 9/12 (漏 phish_11/14/15)
        # no_bv:  正常 <50: 19/20 (FP: benign_19=85)               | 釣魚 >=50: 10/12 (漏 phish_15/16)
        "full":  {"benign": (18, 20), "phish": (12, 12)},
        "noocr": {"benign": (18, 20), "phish": (9, 12)},
        "nobv":  {"benign": (19, 20), "phish": (10, 12)},
    },
    "ge_40": {
        # Full:   正常 <40: 18/20 | 釣魚 >=40: 12/12
        # no_ocr: 正常 <40: 18/20 | 釣魚 >=40: 11/12 (漏 phish_11=25)
        # no_bv:  正常 <40: 19/20 | 釣魚 >=40: 10/12 (漏 phish_15/16)
        "full":  {"benign": (18, 20), "phish": (12, 12)},
        "noocr": {"benign": (18, 20), "phish": (11, 12)},
        "nobv":  {"benign": (19, 20), "phish": (10, 12)},
    },
}

# 關鍵案例啞鈴圖設定（會依 DECISION_THRESHOLD 自動判斷是否標註「漏報」或「消誤報」）
FIG2_CASES = [
    {
        "title": "phish_11 (Netflix 仿冒登入頁)",
        "sub_50": "[移除 OCR 暴跌 60 分漏報]",
        "sub_40": "[移除 OCR 暴跌 60 分漏報]",
        "is_phish": True,
        "full": 85,
        "noocr": 25,
        "nobv": 75,
        "label_offsets": {"noocr": (0.0, 0.28), "nobv": (0.0, -0.35), "full": (0.0, 0.28)},
    },
    {
        "title": "phish_14 (過渡頁冒充 Microsoft)",
        "sub_50": "[移除 OCR 暴跌 40 分漏報]",
        "sub_40": "[移除 OCR 暴跌 40 分]",
        "is_phish": True,
        "full": 85,
        "noocr": 45,
        "nobv": 78,
        "label_offsets": {"noocr": (-4.0, 0.28), "nobv": (0.0, -0.35), "full": (0.0, 0.28)},
    },
    {
        "title": "phish_15 (Blogspot 冒充手遊)",
        "sub_50": "[移除 OCR／查證皆漏報]",
        "sub_40": "[移除查證跌落安全區]",
        "is_phish": True,
        "full": 65,
        "noocr": 42,
        "nobv": 25,
        "label_offsets": {"nobv": (0.0, 0.28), "noocr": (0.0, -0.36), "full": (0.0, 0.28)},
    },
    {
        "title": "phish_16 (Blogspot 冒充 FB)",
        "sub_50": "[移除查證跌落安全區漏報]",
        "sub_40": "[移除查證跌落安全區漏報]",
        "is_phish": True,
        "full": 75,
        "noocr": 78,
        "nobv": 30,
        "label_offsets": {"nobv": (0.0, 0.28), "full": (0.0, 0.28)},
    },
    {
        "title": "benign_20 (Google Dev Blog)",
        "sub_50": "[移除查證消除誤報]",
        "sub_40": "[移除查證消除誤報]",
        "is_phish": False,
        "full": 65,
        "noocr": 65,
        "nobv": 15,
        "label_offsets": {"nobv": (0.0, 0.28), "full": (0.0, 0.30)},
        "custom_full_text": "65 (同分)",
    },
    {
        "title": "benign_19 (Google WS Blog)",
        "sub_50": "[多表單跳轉仍維持高分]",
        "sub_40": "[多表單跳轉仍維持高分]",
        "is_phish": False,
        "full": 75,
        "noocr": 78,
        "nobv": 85,
        "label_offsets": {"nobv": (0.0, 0.28), "full": (0.0, -0.35)},
        "custom_nobv_text": "85 (+10)",
    },
    {
        "title": "合法免費託管平台均值 (n=6)",
        "sub_50": "[移除 OCR 風險上移 +7.5]",
        "sub_40": "[移除 OCR 風險上移 +7.5]",
        "is_phish": False,
        "is_summary": True,
        "full": 17.5,
        "noocr": 25.0,
        "nobv": 21.0,
        "label_offsets": {"full": (0.0, -0.36), "noocr": (2.5, 0.28)},
        "custom_full_text": "17.5",
        "custom_noocr_text": "25.0 (+7.5)",
    },
]


# ==============================================================================
# 3. 輔助工具函式：字體偵測、指標自動計算、點位防重疊展開
# ==============================================================================
def load_cjk_fonts():
    """自動偵測系統內繁體中文字體（支援 Windows / WSL / Linux / macOS）。"""
    if CUSTOM_FONT_REGULAR and Path(CUSTOM_FONT_REGULAR).exists():
        f_reg = FontProperties(fname=CUSTOM_FONT_REGULAR)
        f_bold = (
            FontProperties(fname=CUSTOM_FONT_BOLD)
            if (CUSTOM_FONT_BOLD and Path(CUSTOM_FONT_BOLD).exists())
            else FontProperties(fname=CUSTOM_FONT_REGULAR, weight="bold")
        )
        return f_reg, f_bold

    candidates = [
        ("/usr/share/fonts/NotoSansCJK-Regular.ttc", "/usr/share/fonts/opentype/noto/NotoSansCJK-Bold.ttc"),
        ("/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc", "/usr/share/fonts/opentype/noto/NotoSansCJK-Bold.ttc"),
        (r"C:\Windows\Fonts\msjh.ttc", r"C:\Windows\Fonts\msjhbd.ttc"),
        ("/mnt/c/Windows/Fonts/msjh.ttc", "/mnt/c/Windows/Fonts/msjhbd.ttc"),
        ("/System/Library/Fonts/PingFang.ttc", "/System/Library/Fonts/PingFang.ttc"),
        ("/System/Library/Fonts/STHeiti Medium.ttc", "/System/Library/Fonts/STHeiti Medium.ttc"),
    ]
    for reg_path, bold_path in candidates:
        if Path(reg_path).exists():
            f_reg = FontProperties(fname=reg_path)
            f_bold = (
                FontProperties(fname=bold_path)
                if Path(bold_path).exists()
                else FontProperties(fname=reg_path, weight="bold")
            )
            return f_reg, f_bold

    for fam in ["Microsoft JhengHei", "Noto Sans CJK TC", "PingFang TC", "WenQuanYi Zen Hei", "SimHei"]:
        if any(f.name == fam for f in fontManager.ttflist):
            return FontProperties(family=fam), FontProperties(family=fam, weight="bold")

    print("⚠️ 未偵測到繁體中文字體，請在程式上方填入 CUSTOM_FONT_REGULAR 路徑。")
    return FontProperties(), FontProperties(weight="bold")


def get_layout_config():
    """取得目前 LAYOUT_MODE 對應的響應式版面參數。"""
    if LAYOUT_MODE not in LAYOUT_PRESETS:
        raise ValueError(f"不支援的 LAYOUT_MODE='{LAYOUT_MODE}'，請選擇：{list(LAYOUT_PRESETS.keys())}")
    return LAYOUT_PRESETS[LAYOUT_MODE]


def compute_full_metrics(groups, threshold):
    """根據目前單一門檻值動態計算完整版 (Full) 分類指標。"""
    tp = fn = fp = tn = 0
    benign_scores = []
    phish_scores = []

    for g in groups:
        for s in g["scores"]:
            pred_pos = s >= threshold
            if g["is_phish"]:
                phish_scores.append(s)
                if pred_pos:
                    tp += 1
                else:
                    fn += 1
            else:
                benign_scores.append(s)
                if pred_pos:
                    fp += 1
                else:
                    tn += 1

    total = tp + tn + fp + fn
    n_benign = tn + fp
    n_phish = tp + fn
    acc = (tp + tn) / total * 100.0 if total else 0.0
    prec = tp / (tp + fp) * 100.0 if (tp + fp) else 0.0
    rec = tp / n_phish * 100.0 if n_phish else 0.0
    benign_acc = tn / n_benign * 100.0 if n_benign else 0.0
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
    fpr = fp / n_benign * 100.0 if n_benign else 0.0

    return {
        "accuracy": acc,
        "precision": prec,
        "recall": rec,
        "f1": f1,
        "fpr": fpr,
        "benign_acc": benign_acc,
        "phish_acc": rec,
        "tn": tn,
        "n_benign": n_benign,
        "tp": tp,
        "n_phish": n_phish,
        "benign_mean": float(np.mean(benign_scores)),
        "phish_mean": float(np.mean(phish_scores)),
    }


def get_ablation_accuracy(threshold):
    """依據單一切線取得對應的消融正確率筆數（支援 46–65 與 40–45 兩個主要門檻區間）。"""
    if 46 <= threshold <= 65:
        return ABLATION_ACCURACY_TABLE["ge_50"]
    if 40 <= threshold <= 45:
        return ABLATION_ACCURACY_TABLE["ge_40"]
    raise ValueError(
        f"DECISION_THRESHOLD={threshold} 超出預設驗證區間（40–65）。"
        "請先於 ABLATION_ACCURACY_TABLE 補齊該門檻下的實測數據。"
    )


def swarm_x(x_center, scores, step=0.052, score_x_nudge=None):
    """將同分數的點以中心對稱方式水平展開，避免重疊。"""
    score_x_nudge = score_x_nudge or {}
    counts = Counter(scores)
    seen = Counter()
    xs = []
    for s in scores:
        k = counts[s]
        idx = seen[s]
        seen[s] += 1
        dyn_step = step if k <= 5 else step * (5.2 / k)
        offset = (idx - (k - 1) / 2.0) * dyn_step + score_x_nudge.get(s, 0.0)
        xs.append(x_center + offset)
    return xs


# ==============================================================================
# 4. 繪製圖一：3 組帶狀一維散佈圖（單一切線乾淨版）
# ==============================================================================
def plot_fig1(font_reg, font_bold, layout):
    fs = layout["font_scale"]
    th = DECISION_THRESHOLD
    groups = FIG1_DATA["groups"]
    n_grp = len(groups)
    stats = compute_full_metrics(groups, th)

    fig, ax = plt.subplots(figsize=layout["fig1_size"], dpi=DPI)
    fig.patch.set_facecolor("white")
    ax.set_facecolor("white")

    # 雙分區淡底色（安全／放行區 vs 警示／高風險區）
    ax.axhspan(0, th, color=PALETTE["safe_bg"], alpha=0.40, zorder=0)
    ax.axhspan(th, 104, color=PALETTE["risk_bg"], alpha=0.38, zorder=0)

    # 可選：極淡的四階段刻度輔助線（呼應前端四階段危險度）
    if SHOW_FOUR_TIER_GUIDES:
        for guide_y in (25, 75):
            ax.axhline(guide_y, color=PALETTE["tier_guide"], linestyle=":", linewidth=1.0, alpha=0.55, zorder=1)

    # 右側雙分區文字標示
    x_right = n_grp - 0.30
    ax.text(
        x_right, th * 0.42, f"低風險區\n(0–{th - 1})",
        fontproperties=font_bold, fontsize=9.8 * fs, color="#166534", va="center", ha="right",
    )
    ax.text(
        x_right, th + (100 - th) * 0.62, f"風險警示區\n({th}–100)",
        fontproperties=font_bold, fontsize=9.8 * fs, color="#991b1b", va="center", ha="right",
    )

    # 單一警戒切線與動態統計標註（與圖二統一使用正常／釣魚正確率語彙）
    ax.axhline(th, color=PALETTE["threshold_line"], linestyle="--", linewidth=2.1, zorder=2)
    phish_pct = "100%" if stats["phish_acc"] >= 99.9 else f"{stats['phish_acc']:.1f}%"
    th_label = (
        f"決策切線 = {th}（正常正確率 {stats['benign_acc']:.1f}% [{stats['tn']}/{stats['n_benign']}]｜"
        f"釣魚正確率 {phish_pct} [{stats['tp']}/{stats['n_phish']}]）"
    )
    # 切線 >= 46 時將文字置於切線下方空白處，避免與右側 benign_20 標註框碰觸
    label_y, label_va = (th - 2.2, "top") if th >= 46 else (th + 2.0, "bottom")
    ax.text(
        -0.46, label_y, th_label,
        fontproperties=font_bold, fontsize=9.2 * fs, color=PALETTE["threshold_text"],
        ha="left", va=label_va,
        bbox=dict(boxstyle="round,pad=0.18", facecolor="white", edgecolor="none", alpha=0.78),
        zorder=3,
    )

    # 繪製三組資料點與組平均數
    for i, g in enumerate(groups):
        scores = g["scores"]
        xs = swarm_x(i, scores, step=0.052, score_x_nudge=g.get("score_x_nudge"))

        for x, s in zip(xs, scores):
            is_fp = (not g["is_phish"]) and (s >= th)
            if is_fp:
                ax.scatter(
                    x, s, s=132, color=PALETTE["fp_fill"],
                    edgecolor=PALETTE["fp_edge"], linewidth=1.8, zorder=5,
                )
            else:
                ax.scatter(
                    x, s, s=98, color=g["color"],
                    edgecolor="white", linewidth=1.2, alpha=0.92, zorder=4,
                )

        mean_val = float(np.mean(scores))
        ax.hlines(mean_val, i - 0.24, i + 0.24, colors=PALETTE["ink"], linewidth=2.6, zorder=6)
        ax.scatter(i, mean_val, marker="D", s=68, color=PALETTE["ink"], edgecolor="white", linewidth=1.0, zorder=7)

        bx, by, bha = g["badge_pos"]
        ax.text(
            bx, by, f"均分 {mean_val:.1f}",
            fontproperties=font_bold, fontsize=10.2 * fs, color=PALETTE["ink"],
            ha=bha, va="center",
            bbox=dict(boxstyle="round,pad=0.26", facecolor="white", edgecolor=PALETTE["muted"], alpha=0.94),
            zorder=8,
        )

    # 標註誤報樣本 (FP)
    for ann in FIG1_DATA["fp_annotations"]:
        ax.annotate(
            ann["text"],
            xy=ann["xy"], xytext=ann["xytext"],
            fontproperties=font_reg, fontsize=9.0 * fs, color="#9a3412", ha="center",
            arrowprops=dict(arrowstyle="->", color="#c2410c", lw=1.35, connectionstyle=f"arc3,rad={ann['rad']}"),
            bbox=dict(boxstyle="round,pad=0.28", facecolor="#fff7ed", edgecolor="#fdba74"),
            zorder=9,
        )

    # 標註全體正常站均值 vs 存活釣魚均值差距（文字避開 y=th 切線）
    b_mean = stats["benign_mean"]
    p_mean = stats["phish_mean"]
    gap_val = p_mean - b_mean
    gx = FIG1_DATA["gap_x"]
    ax.annotate(
        "", xy=(gx, p_mean), xytext=(gx, b_mean),
        arrowprops=dict(arrowstyle="<->", color="#1f2937", lw=1.7),
    )
    gap_label_y = 36.0 if abs(((b_mean + p_mean) / 2.0) - th) < 8 else (b_mean + p_mean) / 2.0
    ax.text(
        gx - 0.05, gap_label_y,
        f"釣魚 vs. 全體正常\n均分差距\n{gap_val:.1f} 分",
        fontproperties=font_bold, fontsize=9.2 * fs, color="#1f2937", ha="right", va="center",
        bbox=dict(boxstyle="round,pad=0.28", facecolor="white", edgecolor=PALETTE["muted"], alpha=0.95),
        zorder=8,
    )

    ax.set_xticks(range(n_grp))
    ax.set_xticklabels([g["label"] for g in groups], fontproperties=font_bold, fontsize=11.5 * fs)
    ax.set_ylabel(FIG1_DATA["ylabel"], fontproperties=font_bold, fontsize=12.0 * fs)
    ax.set_ylim(-2, 104)
    ax.set_xlim(-0.52, n_grp - 0.25)
    ax.yaxis.grid(True, linestyle=":", alpha=0.45, color="#9ca3af")
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.set_title(FIG1_DATA["title"], fontproperties=font_bold, fontsize=14.0 * fs, pad=34, color=PALETTE["ink"])

    legend_handles = [
        plt.Line2D([0], [0], marker="o", color="w", markerfacecolor=PALETTE["official"], markersize=9, label="官方正常站"),
        plt.Line2D([0], [0], marker="o", color="w", markerfacecolor=PALETTE["lots"], markersize=9, label="合法免費託管平台"),
        plt.Line2D([0], [0], marker="o", color="w", markerfacecolor=PALETTE["phish"], markersize=9, label="存活釣魚站"),
        plt.Line2D([0], [0], marker="o", color="w", markerfacecolor=PALETTE["fp_fill"], markeredgecolor=PALETTE["fp_edge"], markersize=9, label="誤報樣本 (FP)"),
        plt.Line2D([0], [0], marker="D", color=PALETTE["ink"], linewidth=2, markersize=6.5, label="組別平均數"),
    ]
    ax.legend(
        handles=legend_handles, loc="upper center", bbox_to_anchor=(0.5, 1.09),
        ncol=5, frameon=False, prop=font_reg, fontsize=9.5 * fs, columnspacing=1.2, handletextpad=0.4,
    )

    plt.tight_layout()
    for ext in EXPORT_FORMATS:
        out = OUTPUT_DIR / f"fig1_score_distribution.{ext}"
        plt.savefig(out, dpi=DPI, bbox_inches="tight")
        print(f"✅ 已輸出：{out}")
    plt.close()


# ==============================================================================
# 5. 繪製圖二：消融實驗雙視角圖（正常／釣魚兩類正確率｜關鍵案例啞鈴圖）
# ==============================================================================
def build_dumbbell_label(case, variant, score, threshold):
    """根據目前門檻動態產生啞鈴圖各點文字與顏色，確保切線切換時標註一致。"""
    custom_key = f"custom_{variant}_text"
    if custom_key in case:
        color_map = {"full": PALETTE["full"], "noocr": "#b45309", "nobv": "#b91c1c"}
        return case[custom_key], color_map[variant]

    diff = score - case["full"]
    if variant == "full":
        return f"{score}", PALETTE["full"]

    if case["is_phish"]:
        missed = score < threshold
        if variant == "noocr":
            txt = f"{score} ({diff:+d} 漏報)" if missed else f"{score} ({diff:+d})"
            return txt, "#b45309"
        if variant == "nobv":
            txt = f"{score} (漏報)" if missed else f"{score}"
            return txt, "#b91c1c"
    else:
        cleared = score < threshold and case["full"] >= threshold
        if variant == "nobv" and cleared:
            return f"{score} (消誤報)", "#15803d"
        return f"{score}", "#b91c1c" if variant == "nobv" else "#b45309"


def plot_fig2(font_reg, font_bold, layout):
    fs = layout["font_scale"]
    th = DECISION_THRESHOLD
    acc_data = get_ablation_accuracy(th)

    # 兩大類別標籤：正常網站 (<th) 與 釣魚網站 (>=th)
    n_benign = acc_data["full"]["benign"][1]
    n_phish = acc_data["full"]["phish"][1]
    group_labels = [
        f"正常網站正確率\n(< {th} 分正確放行，n={n_benign})",
        f"釣魚網站正確率\n(>= {th} 分正確攔截，n={n_phish})",
    ]

    def extract_rates_and_counts(variant_key):
        b_ok, b_tot = acc_data[variant_key]["benign"]
        p_ok, p_tot = acc_data[variant_key]["phish"]
        rates = [b_ok / b_tot * 100.0, p_ok / p_tot * 100.0]
        counts = [(b_ok, b_tot), (p_ok, p_tot)]
        return rates, counts

    rates_full, cnt_full = extract_rates_and_counts("full")
    rates_noocr, cnt_noocr = extract_rates_and_counts("noocr")
    rates_nobv, cnt_nobv = extract_rates_and_counts("nobv")

    fig, (ax1, ax2) = plt.subplots(
        1, 2, figsize=layout["fig2_size"], dpi=DPI, gridspec_kw={"width_ratios": layout["fig2_ratios"]}
    )
    fig.patch.set_facecolor("white")

    # --- Panel A：正常網站 vs 釣魚網站 正確率雙組長條圖（Y 軸從 0% 起算）---
    x = np.arange(len(group_labels)) * 1.45
    w = 0.36

    b1 = ax1.bar(x - w, rates_full,  w * 0.84, label="Full 完整版", color=PALETTE["full"], edgecolor="white")
    b2 = ax1.bar(x,     rates_noocr, w * 0.84, label="移除 Visual OCR", color=PALETTE["noocr"], edgecolor="white")
    b3 = ax1.bar(x + w, rates_nobv,  w * 0.84, label="移除 Brand Verifier", color=PALETTE["nobv"], edgecolor="white")

    for bars, counts in ((b1, cnt_full), (b2, cnt_noocr), (b3, cnt_nobv)):
        for bar, (ok, tot) in zip(bars, counts):
            h = bar.get_height()
            pct_txt = "100%" if h >= 99.9 else f"{h + 1e-9:.1f}%"
            ax1.text(
                bar.get_x() + bar.get_width() / 2, h + 1.6, f"{pct_txt}\n({ok}/{tot})",
                ha="center", va="bottom", fontsize=8.4 * fs, fontproperties=font_bold, color="#1f2937",
                linespacing=1.15,
            )

    ax1.set_xticks(x)
    ax1.set_xticklabels(group_labels, fontproperties=font_bold, fontsize=10.0 * fs)
    ax1.set_ylabel("分類正確率 (%)", fontproperties=font_bold, fontsize=11.0 * fs)
    ax1.set_xlim(-0.76, x[-1] + 0.76)
    ax1.set_ylim(0, 122)
    ax1.set_yticks([0, 20, 40, 60, 80, 100])
    ax1.yaxis.grid(True, linestyle=":", alpha=0.5)
    ax1.spines["top"].set_visible(False)
    ax1.spines["right"].set_visible(False)
    ax1.legend(
        loc="upper center", bbox_to_anchor=(0.5, 1.01), ncol=3,
        frameon=False, prop=font_reg, fontsize=8.8 * fs, columnspacing=0.9, handletextpad=0.35,
    )
    ax1.set_title(
        f"(A) 消融實驗各類網站正確率（n=32，切線 = {th}）",
        fontproperties=font_bold, fontsize=12.3 * fs, pad=18, color=PALETTE["ink"],
    )

    # --- Panel B：關鍵案例分數位移啞鈴圖（單一切線）---
    y_pos = np.arange(len(FIG2_CASES))[::-1]

    ax2.axvspan(0, th, color=PALETTE["safe_bg"], alpha=0.40, zorder=0)
    ax2.axvspan(th, 100, color=PALETTE["risk_bg"], alpha=0.36, zorder=0)
    ax2.axvline(th, color=PALETTE["threshold_line"], linestyle="--", linewidth=1.9, zorder=1)

    if SHOW_FOUR_TIER_GUIDES:
        for guide_x in (25, 75):
            ax2.axvline(guide_x, color=PALETTE["tier_guide"], linestyle=":", linewidth=0.9, alpha=0.5, zorder=0)

    # 在頂部微調標示單一切線數值
    ax2.text(
        th, len(FIG2_CASES) - 0.34, f"切線 = {th}",
        fontproperties=font_bold, fontsize=8.4 * fs, color=PALETTE["threshold_text"],
        ha="center", va="bottom",
        bbox=dict(boxstyle="round,pad=0.16", facecolor="white", edgecolor="#fdba74", alpha=0.92),
        zorder=6,
    )

    y_labels = []
    for idx, case in enumerate(FIG2_CASES):
        y = y_pos[idx]
        sub = case["sub_50"] if th >= 46 else case["sub_40"]
        y_labels.append(f"{case['title']}\n{sub}")

        s_full, s_ocr, s_bv = case["full"], case["noocr"], case["nobv"]
        ax2.hlines(y, min(s_full, s_ocr, s_bv), max(s_full, s_ocr, s_bv), color="#9ca3af", linewidth=2.2, zorder=2)

        # 若 Full 與 no_ocr 同分（如 benign_20），縱向微開避免點位重疊
        y_full = y + 0.13 if s_full == s_ocr else y
        y_ocr = y - 0.13 if s_full == s_ocr else y

        ax2.scatter(
            s_full, y_full, s=110, color=PALETTE["full"], edgecolor="white", linewidth=1.2, zorder=5,
            label="Full 完整版" if idx == 0 else "",
        )
        ax2.scatter(
            s_ocr, y_ocr, s=95, marker="s", color=PALETTE["noocr"], edgecolor="white", linewidth=1.1, zorder=4,
            label="移除 Visual OCR" if idx == 0 else "",
        )
        ax2.scatter(
            s_bv, y, s=110, marker="^", color=PALETTE["nobv"], edgecolor="white", linewidth=1.1, zorder=4,
            label="移除 Brand Verifier" if idx == 0 else "",
        )

        # 繪製各點數值標註（加淡白底防止與切線重疊影響閱讀）
        for variant, (dx, dy) in case["label_offsets"].items():
            score_val = case[variant]
            txt, col = build_dumbbell_label(case, variant, score_val, th)
            ax2.text(
                score_val + dx, y + dy, txt,
                fontproperties=font_bold, fontsize=8.4 * fs, color=col, ha="center",
                bbox=dict(boxstyle="round,pad=0.10", facecolor="white", edgecolor="none", alpha=0.68),
                zorder=6,
            )

    ax2.set_yticks(y_pos)
    ax2.set_yticklabels(y_labels, fontproperties=font_bold, fontsize=8.7 * fs)
    ax2.set_xlabel("CERA 綜合風險分數 (0–100)", fontproperties=font_bold, fontsize=11.0 * fs)
    ax2.set_xlim(5, 98)
    ax2.set_ylim(-0.68, len(FIG2_CASES) - 0.05)
    ax2.spines["top"].set_visible(False)
    ax2.spines["right"].set_visible(False)
    ax2.legend(loc="lower right", frameon=True, facecolor="white", edgecolor="#d1d5db", prop=font_reg, fontsize=8.8 * fs)
    ax2.set_title("(B) 關鍵案例風險分數位移（啞鈴圖）", fontproperties=font_bold, fontsize=12.5 * fs, pad=18, color=PALETTE["ink"])

    plt.tight_layout()
    for ext in EXPORT_FORMATS:
        out = OUTPUT_DIR / f"fig2_ablation_analysis.{ext}"
        plt.savefig(out, dpi=DPI, bbox_inches="tight")
        print(f"✅ 已輸出：{out}")
    plt.close()


# ==============================================================================
# 6. 主程式進入點（含例外處理）
# ==============================================================================
def main():
    try:
        plt.rcParams["axes.unicode_minus"] = False
        OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
        layout = get_layout_config()
        f_reg, f_bold = load_cjk_fonts()

        print(f"🚀 開始繪製 CERA 海報圖表（切線 = {DECISION_THRESHOLD}，版面模式 = {LAYOUT_MODE}）...")
        plot_fig1(f_reg, f_bold, layout)
        plot_fig2(f_reg, f_bold, layout)
        print("🎉 全部圖表繪製完成！")
    except Exception as exc:
        print(f"❌ 繪圖過程發生錯誤：{exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()