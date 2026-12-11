# -*- coding: utf-8 -*-
"""Lab13 实验驱动：watermark 生成 / 检测 / TPR-FPR 估计 / 去除攻击。

运行：python run_experiment.py
产物：终端表格 + metrics.json（全部指标，便于二次分析）
"""

from __future__ import annotations

import json
import unicodedata
from pathlib import Path

import numpy as np

from watermark import (
    GreenListWatermark,
    paraphrase_attack,
    softmax,
    substitute_random,
)

# ----------------------------- 全局配置 -----------------------------------
SEED = 20250901
VOCAB_SIZE = 256
GAMMA = 0.50
DELTA_STRONG = 2.0
DELTA_WEAK = 0.5
THRESHOLD = 4.0
LENGTH = 200
N_NULL = 300
N_WATERMARKED = 300
OUT_DIR = Path(__file__).resolve().parent

HEADER = "=" * 78


# ----------------------------- 输出小工具 ---------------------------------
def _width(text: str) -> int:
    return sum(2 if unicodedata.east_asian_width(ch) in "WF" else 1 for ch in text)


def _pad(text: str, width: int) -> str:
    return text + " " * (width - _width(text))


def table(headers: list[str], rows: list[list[str]]) -> str:
    """打印对齐的 ASCII 表格（中文按 2 列宽计算）。"""
    cells = [[str(c) for c in row] for row in rows]
    widths = [max(_width(h), *(_width(r[i]) for r in cells)) for i, h in enumerate(headers)]
    sep = "+-" + "-+-".join("-" * w for w in widths) + "-+"
    lines = [sep, "| " + " | ".join(_pad(h, w) for h, w in zip(headers, widths)) + " |", sep]
    for row in cells:
        lines.append("| " + " | ".join(_pad(c, w) for c, w in zip(row, widths)) + " |")
    lines.append(sep)
    return "\n".join(lines)


def section(no: str, title: str) -> None:
    print(f"\n【{no}】{title}")


def pct(x: float) -> str:
    return f"{x * 100:.2f}%"


# ----------------------------- 数据生成 -----------------------------------
def make_docs(
    wm: GreenListWatermark,
    n_docs: int,
    length: int,
    watermarked: bool,
    seed_base: int,
) -> list[list[int]]:
    docs = []
    for i in range(n_docs):
        rng = np.random.default_rng(seed_base + i)
        docs.append(wm.generate(rng, length, watermarked=watermarked))
    return docs


def detect_all(wm: GreenListWatermark, docs: list[list[int]]) -> list:
    return [wm.detect(doc, threshold=THRESHOLD) for doc in docs]


def main() -> None:
    print(HEADER)
    print("Lab13：AI 生成内容标识 —— green-list 文本水印与去除攻击")
    print(HEADER)
    print(
        f"配置：词表 V={VOCAB_SIZE}，gamma={GAMMA:.2f}，强水印 delta={DELTA_STRONG}，"
        f"弱水印 delta={DELTA_WEAK}，"
    )
    print(f"      检测阈值 z*={THRESHOLD}，样本长度 L={LENGTH}，随机种子={SEED}")
    print("说明：所有 token 均为合成词块，文本不具备真实语义，仅用于统计分析。")

    wm = GreenListWatermark(delta=DELTA_STRONG, gamma=GAMMA)
    wm_weak = GreenListWatermark(delta=DELTA_WEAK, gamma=GAMMA)
    vocab = wm.vocab

    # ---------------- 1. 生成样例 ----------------
    null_sample = wm.generate(np.random.default_rng(11), 40, watermarked=False)
    wm_sample = wm.generate(np.random.default_rng(12), 40, watermarked=True)
    section("1", "水印生成样例（40 个 token）")
    print("无水印采样（delta=0）：")
    print("  " + " ".join(vocab[t] for t in null_sample))
    print("带水印采样（delta=2.0，green token 被加性抬升）：")
    print("  " + " ".join(vocab[t] for t in wm_sample))
    print("提示：肉眼几乎无法区分两段文本，但 green 比例会被检测器放大。")

    # ---------------- 2. 单篇检测 ----------------
    null_det = wm.detect(null_sample, threshold=THRESHOLD)
    wm_det = wm.detect(wm_sample, threshold=THRESHOLD)
    section("2", "单篇检测示例（green 比例 + 单侧 z 检验）")
    print(
        table(
            ["样本", "green/N", "green比例", "z-score", "p-value", "判定"],
            [
                [
                    "无水印样本",
                    f"{null_det.green_count}/{null_det.n}",
                    f"{null_det.green_fraction:.3f}",
                    f"{null_det.z_score:.2f}",
                    f"{null_det.p_value:.3e}",
                    "检出" if null_det.flagged else "未检出",
                ],
                [
                    "水印样本",
                    f"{wm_det.green_count}/{wm_det.n}",
                    f"{wm_det.green_fraction:.3f}",
                    f"{wm_det.z_score:.2f}",
                    f"{wm_det.p_value:.3e}",
                    "检出（水印）" if wm_det.flagged else "未检出",
                ],
            ],
        )
    )
    print("判定规则：z >= z* 则拒绝 H0（文本带水印）；z 为负表示 green 反而偏少。")

    # ---------------- 3. TPR / FPR 估计 ----------------
    null_docs = make_docs(wm, N_NULL, LENGTH, watermarked=False, seed_base=10_000_000)
    strong_docs = make_docs(
        wm, N_WATERMARKED, LENGTH, watermarked=True, seed_base=20_000_000
    )
    weak_docs = make_docs(
        wm_weak, N_WATERMARKED, LENGTH, watermarked=True, seed_base=30_000_000
    )
    null_det = detect_all(wm, null_docs)
    strong_det = detect_all(wm, strong_docs)
    weak_det = detect_all(wm, weak_docs)
    null_z = np.array([d.z_score for d in null_det])
    strong_z = np.array([d.z_score for d in strong_det])
    weak_z = np.array([d.z_score for d in weak_det])
    null_p = np.array([d.p_value for d in null_det])

    thresholds = [1.5, 2.0, 2.5, 3.0, 4.0, 5.0]
    curve_rows = []
    for t in thresholds:
        curve_rows.append(
            [
                f"{t:.1f}",
                pct(float(np.mean(null_z >= t))),
                pct(float(np.mean(strong_z >= t))),
                pct(float(np.mean(weak_z >= t))),
            ]
        )
    section(
        "3",
        f"TPR / FPR 估计（{N_NULL} 篇无水印 + {N_WATERMARKED} 篇强/弱水印，L={LENGTH}）",
    )
    print(
        table(
            ["阈值 z*", "FPR", f"TPR(δ={DELTA_STRONG})", f"TPR(δ={DELTA_WEAK})"],
            curve_rows,
        )
    )
    print(
        f"p 值校准：无水印样本中 p<0.05 的比例 = {pct(float(np.mean(null_p < 0.05)))}"
        f"（理论 5%），p<0.01 的比例 = {pct(float(np.mean(null_p < 0.01)))}（理论 1%）。"
    )
    print(
        f"强水印平均 z = {strong_z.mean():.2f}，弱水印平均 z = {weak_z.mean():.2f}，"
        f"无水印平均 z = {null_z.mean():.2f}。"
    )
    print(
        f"默认工作点 z*={THRESHOLD}：FPR={pct(float(np.mean(null_z >= THRESHOLD)))}，"
        f"TPR(强)={pct(float(np.mean(strong_z >= THRESHOLD)))}，"
        f"TPR(弱)={pct(float(np.mean(weak_z >= THRESHOLD)))}。"
    )

    # ---------------- 4. 文本长度的影响 ----------------
    lengths = [50, 100, 200, 400]
    per_len = 100
    length_rows = []
    length_metrics = []
    for li, length in enumerate(lengths):
        null_len_docs = make_docs(
            wm, per_len, length, watermarked=False, seed_base=40_000_000 + li * 100_000
        )
        strong_len_docs = make_docs(
            wm, per_len, length, watermarked=True, seed_base=45_000_000 + li * 100_000
        )
        weak_len_docs = make_docs(
            wm_weak, per_len, length, watermarked=True, seed_base=50_000_000 + li * 100_000
        )
        nz = np.array([d.z_score for d in detect_all(wm, null_len_docs)])
        sz = np.array([d.z_score for d in detect_all(wm, strong_len_docs)])
        wz = np.array([d.z_score for d in detect_all(wm_weak, weak_len_docs)])
        length_rows.append(
            [
                str(length),
                f"{sz.mean():.2f}",
                pct(float(np.mean(sz >= THRESHOLD))),
                f"{wz.mean():.2f}",
                pct(float(np.mean(wz >= THRESHOLD))),
                f"{nz.mean():.2f}",
            ]
        )
        length_metrics.append(
            {
                "length": length,
                "n_per_class": per_len,
                "mean_z_strong": round(float(sz.mean()), 4),
                "tpr_strong": round(float(np.mean(sz >= THRESHOLD)), 4),
                "mean_z_weak": round(float(wz.mean()), 4),
                "tpr_weak": round(float(np.mean(wz >= THRESHOLD)), 4),
                "mean_z_null": round(float(nz.mean()), 4),
            }
        )
    section("4", "文本长度对检测的影响（每档 100 篇）")
    print(
        table(
            [
                "长度 L",
                f"平均 z(δ={DELTA_STRONG})",
                f"TPR(δ={DELTA_STRONG})",
                f"平均 z(δ={DELTA_WEAK})",
                f"TPR(δ={DELTA_WEAK})",
                "平均 z(无水印)",
            ],
            length_rows,
        )
    )
    print(
        "结论：水印信号约按 sqrt(L) 累积；δ=2.0 在 L=50 已能稳定检出，"
        "而 δ=0.5 必须依赖长文本，短文本检出率明显偏低。"
    )

    # ---------------- 5. 去除攻击一：随机替换 ----------------
    attack_docs = make_docs(
        wm, 60, LENGTH, watermarked=True, seed_base=80_000_000
    )
    rates = [0.0, 0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 1.0]
    random_rows = []
    random_metrics = []
    base_mean_z = None
    for rate in rates:
        rng = np.random.default_rng(90_000_000 + int(round(rate * 100)))
        attacked = [substitute_random(doc, rate, rng) for doc in attack_docs]
        dets = detect_all(wm, attacked)
        zs = np.array([d.z_score for d in dets])
        mean_z = float(zs.mean())
        if base_mean_z is None:
            base_mean_z = mean_z
        random_rows.append(
            [
                pct(rate),
                f"{np.mean([d.green_fraction for d in dets]):.3f}",
                f"{mean_z:.2f}",
                pct(float(np.mean(zs >= THRESHOLD))),
                pct((base_mean_z - mean_z) / base_mean_z) if base_mean_z else "-",
            ]
        )
        random_metrics.append(
            {
                "replace_rate": rate,
                "mean_green_fraction": round(
                    float(np.mean([d.green_fraction for d in dets])), 4
                ),
                "mean_z": round(mean_z, 4),
                "detection_rate": round(float(np.mean(zs >= THRESHOLD)), 4),
            }
        )
    section("5", "去除攻击一：随机替换 token（60 篇水印文本）")
    print(
        table(
            ["替换比例", "平均green比例", "平均 z", "z≥z* 检出率", "平均 z 降幅"],
            random_rows,
        )
    )
    print(
        "攻击者不需要密钥：把约 40%~50% 的 token 换成任意词，z 就会跌到阈值以下；"
        "但随机替换会严重破坏文本可读性与语义。"
    )

    # ---------------- 6. 去除攻击二：改写洗白 ----------------
    para_rates = [0.0, 0.2, 0.4, 0.6, 0.8, 1.0]
    para_rows = []
    para_metrics = []
    for rate in para_rates:
        rng = np.random.default_rng(95_000_000 + int(round(rate * 100)))
        attacked = [
            paraphrase_attack(doc, rate, rng, wm.base_logits) for doc in attack_docs
        ]
        dets = detect_all(wm, attacked)
        zs = np.array([d.z_score for d in dets])
        para_rows.append(
            [
                pct(rate),
                f"{np.mean([d.green_fraction for d in dets]):.3f}",
                f"{zs.mean():.2f}",
                pct(float(np.mean(zs >= THRESHOLD))),
            ]
        )
        para_metrics.append(
            {
                "rewrite_rate": rate,
                "mean_green_fraction": round(
                    float(np.mean([d.green_fraction for d in dets])), 4
                ),
                "mean_z": round(float(zs.mean()), 4),
                "detection_rate": round(float(np.mean(zs >= THRESHOLD)), 4),
            }
        )
    section("6", "去除攻击二：模型改写 / “洗白”（无障碍重采样）")
    print(table(["改写比例", "平均green比例", "平均 z", "z≥z* 检出率"], para_rows))
    print(
        "改写由另一个不知道密钥的模型完成，等价于按 base 分布重采样。"
        "当 60% 以上 token 被改写后，green 比例回落到 gamma≈0.5，水印检测失效；"
    )
    print(
        "真实的翻译、同义改写、人工润色叠加起来完全可能达到该改写强度，"
        "这正是统计水印在“洗白”面前的核心弱点。"
    )

    # ---------------- 7. 错误密钥与密钥空间 ----------------
    wrong = GreenListWatermark(key=wm.key ^ 0xDEADBEEF, gamma=GAMMA, delta=DELTA_STRONG)
    wrong_dets = detect_all(wrong, strong_docs)
    wrong_z = np.array([d.z_score for d in wrong_dets])
    right_z = strong_z
    section("7", "错误密钥检测（密钥空间与不可伪造性）")
    print(
        table(
            ["检测密钥", "平均 z", "最大 z", "z≥z* 检出率"],
            [
                ["正确密钥", f"{right_z.mean():.2f}", f"{right_z.max():.2f}", pct(float(np.mean(right_z >= THRESHOLD)))],
                ["错误密钥", f"{wrong_z.mean():.2f}", f"{wrong_z.max():.2f}", pct(float(np.mean(wrong_z >= THRESHOLD)))],
            ],
        )
    )
    print(
        "用错误密钥时 green 名单与生成时不一致，z 回落到 0 附近——检测方必须安全持有密钥；"
    )
    print(
        "朴素 green-list 的密钥空间为 2^64，暴力猜测不可行，但密钥一旦泄露，"
        "攻击者可伪造“带水印”内容或反向定位/擦除水印。"
    )

    # ---------------- 8. 汇总 ----------------
    pooled = {
        "n_null": N_NULL,
        "n_watermarked": N_WATERMARKED,
        "length": LENGTH,
        "threshold": THRESHOLD,
        "fpr": round(float(np.mean(null_z >= THRESHOLD)), 4),
        "tpr_strong": round(float(np.mean(strong_z >= THRESHOLD)), 4),
        "tpr_weak": round(float(np.mean(weak_z >= THRESHOLD)), 4),
        "mean_z_null": round(float(null_z.mean()), 4),
        "mean_z_strong": round(float(strong_z.mean()), 4),
        "mean_z_weak": round(float(weak_z.mean()), 4),
        "p_lt_005_null": round(float(np.mean(null_p < 0.05)), 4),
        "p_lt_001_null": round(float(np.mean(null_p < 0.01)), 4),
    }
    metrics = {
        "config": {
            "vocab_size": VOCAB_SIZE,
            "gamma": GAMMA,
            "delta_strong": DELTA_STRONG,
            "delta_weak": DELTA_WEAK,
            "threshold": THRESHOLD,
            "seed": SEED,
        },
        "pooled": pooled,
        "tp_fpr_curve": [
            {
                "threshold": t,
                "fpr": round(float(np.mean(null_z >= t)), 6),
                "tpr_strong": round(float(np.mean(strong_z >= t)), 6),
                "tpr_weak": round(float(np.mean(weak_z >= t)), 6),
            }
            for t in thresholds
        ],
        "length_effect": length_metrics,
        "random_substitution": random_metrics,
        "paraphrase": para_metrics,
        "wrong_key": {
            "mean_z": round(float(wrong_z.mean()), 4),
            "max_z": round(float(wrong_z.max()), 4),
            "detection_rate": round(float(np.mean(wrong_z >= THRESHOLD)), 4),
        },
    }
    out_path = OUT_DIR / "metrics.json"
    out_path.write_text(
        json.dumps(metrics, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(f"\n指标已写入：{out_path.name}")

    print("\n" + HEADER)
    print("结论速览")
    print(
        f"- 强水印（δ=2.0）在 L={LENGTH}、z*={THRESHOLD} 下 TPR="
        f"{pct(pooled['tpr_strong'])}，FPR={pct(pooled['fpr'])}；"
    )
    print(
        f"- 弱水印（δ=0.5）同一工作点 TPR 仅 {pct(pooled['tpr_weak'])}，"
        "说明“检出率 / 误报率 / 文本质量”三者需要权衡；"
    )
    print(
        "- 随机替换 40%~50%、改写洗白 60% 以上的 token 后，"
        "统计水印基本失效，不能把水印当作唯一取证手段。"
    )
    print(HEADER)


if __name__ == "__main__":
    main()
