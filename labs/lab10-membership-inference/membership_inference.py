#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
Lab10：成员推断攻击（Membership Inference Attack, MIA）

用纯 numpy 在合成高斯数据上训练一个刻意过拟合的 2 层 MLP，然后：
  1. 用 shadow model（影子模型）学习“成员/非成员”的置信度阈值；
  2. 在 target 模型上测量 TPR / FPR / advantage / AUC；
  3. 对比 L2 正则、早停、温度缩放、输出加噪（近似 DP）四种缓解措施
     在“隐私收益”与“模型效用”之间的权衡。

所有数据均为合成数据，攻击完全离线、无第三方依赖，仅用于教学。
运行：python membership_inference.py --seed 42
"""

import argparse
import json
import os
import sys
import unicodedata

import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))
RESULTS_DIR = os.path.join(HERE, "results")


# ----------------------------------------------------------------------------
# 基础工具
# ----------------------------------------------------------------------------
def setup_utf8():
    """Windows 控制台/管道下强制 UTF-8，避免中文乱码。"""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8")
        except Exception:
            pass


def rng_for(seed, *tags):
    """由 (seed, tags...) 派生可复现、相互独立的随机数生成器。"""
    return np.random.default_rng(np.random.SeedSequence([int(seed), *[int(t) for t in tags]]))


def stable_tag(text):
    """稳定的小整数 tag（不要用 hash()，它受 PYTHONHASHSEED 影响）。"""
    return sum((i + 1) * ord(ch) for i, ch in enumerate(text)) % 9973


def disp_width(text):
    width = 0
    for ch in str(text):
        width += 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1
    return width


def pad(text, width, align="left"):
    text = str(text)
    gap = max(0, width - disp_width(text))
    if align == "right":
        return " " * gap + text
    if align == "center":
        return " " * (gap // 2) + text + " " * (gap - gap // 2)
    return text + " " * gap


def format_table(headers, rows, aligns=None):
    aligns = aligns or ["left"] * len(headers)
    widths = [disp_width(h) for h in headers]
    for row in rows:
        for i, cell in enumerate(row):
            widths[i] = max(widths[i], disp_width(cell))
    bar = "+" + "+".join("-" * (w + 2) for w in widths) + "+"
    lines = [bar, "| " + " | ".join(pad(h, widths[i], aligns[i]) for i, h in enumerate(headers)) + " |", bar]
    for row in rows:
        lines.append("| " + " | ".join(pad(c, widths[i], aligns[i]) for i, c in enumerate(row)) + " |")
    lines.append(bar)
    return "\n".join(lines)


def pct(x, digits=1):
    return f"{100.0 * float(x):.{digits}f}%"


def head(title, char="="):
    print()
    print(char * 78)
    print(title)
    print(char * 78)


# ----------------------------------------------------------------------------
# 合成数据
# ----------------------------------------------------------------------------
def sample_dataset(rng, n_per_class, n_features, means, noise=1.0):
    """两类高斯混合：y ~ {0,1}，x = means[y] + N(0, noise^2 * I)。"""
    y = np.repeat(np.arange(2), n_per_class)
    x = means[y] + rng.normal(0.0, noise, size=(y.size, n_features))
    order = rng.permutation(y.size)
    return x[order].astype(np.float32), y[order].astype(np.int64)


def build_datasets(seed, n_member, n_nonmember, shadow_pool_size, n_features, mean_scale):
    """返回 target 成员/非成员、shadow 训练池、早停验证集。"""
    rng = rng_for(seed, 1)
    means = rng.normal(0.0, mean_scale, size=(2, n_features)).astype(np.float32)

    x_member, y_member = sample_dataset(rng, n_member // 2, n_features, means)
    x_nonmember, y_nonmember = sample_dataset(rng, n_nonmember // 2, n_features, means)
    x_shadow, y_shadow = sample_dataset(rng, shadow_pool_size // 2, n_features, means)
    x_val, y_val = sample_dataset(rng_for(seed, 7), shadow_pool_size // 8, n_features, means)

    return {
        "means": means,
        "target_member": (x_member, y_member),
        "target_nonmember": (x_nonmember, y_nonmember),
        "shadow_pool": (x_shadow, y_shadow),
        "early_stop_val": (x_val, y_val),
    }


# ----------------------------------------------------------------------------
# 2 层 MLP（numpy 手写反向传播 + Adam）
# ----------------------------------------------------------------------------
def init_params(n_features, n_hidden, n_classes, rng):
    return {
        "W1": (rng.standard_normal((n_features, n_hidden)) * np.sqrt(2.0 / n_features)).astype(np.float32),
        "b1": np.zeros(n_hidden, dtype=np.float32),
        "W2": (rng.standard_normal((n_hidden, n_classes)) * np.sqrt(2.0 / n_hidden)).astype(np.float32),
        "b2": np.zeros(n_classes, dtype=np.float32),
    }


class MLP(object):
    def __init__(self, params):
        self.params = params

    def logits(self, x):
        p = self.params
        hidden = np.maximum(0.0, x @ p["W1"] + p["b1"])
        return hidden @ p["W2"] + p["b2"]

    def probs(self, x, temperature=1.0, noise_sigma=0.0, rng=None):
        z = self.logits(x).astype(np.float64)
        if noise_sigma > 0.0:
            # 输出扰动：先裁剪 logits（限制敏感度），再加高斯噪声（近似 DP）
            z = np.clip(z, -4.0, 4.0)
            if rng is not None:
                z = z + rng.normal(0.0, noise_sigma, size=z.shape)
        z = z / max(float(temperature), 1e-6)
        z = z - z.max(axis=1, keepdims=True)
        exp = np.exp(z)
        return exp / exp.sum(axis=1, keepdims=True)

    def confidence(self, x, **kwargs):
        """成员推断常用打分：最大 softmax 概率（输出-only 攻击者）。"""
        return self.probs(x, **kwargs).max(axis=1)

    def true_label_probs(self, x, y, **kwargs):
        """攻击者已知样本真实标签时，用模型赋予真实标签的概率作为打分。

        这是成员推断中最经典的“置信度”打分：过拟合模型对训练样本的真实标签
        给出很高概率，对非成员则更容易给出较低的（错误）概率。
        """
        prob = self.probs(x, **kwargs)
        return prob[np.arange(len(y)), y]

    def predict(self, x, **kwargs):
        return self.probs(x, **kwargs).argmax(axis=1)


def cross_entropy(model, x, y):
    prob = model.probs(x)
    return float(-np.log(np.clip(prob[np.arange(len(y)), y], 1e-12, 1.0)).mean())


def accuracy(model, x, y, **kwargs):
    return float((model.predict(x, **kwargs) == y).mean())


def train_mlp(x, y, rng, *, n_hidden=64, epochs=250, batch_size=128, lr=0.01, l2=0.0,
              early_stop=None, patience=8, min_epochs=10):
    """训练 2 层 MLP。early_stop=(x_val, y_val) 时按验证损失早停并回滚到最优参数。"""
    n_features = x.shape[1]
    params = init_params(n_features, n_hidden, 2, rng)
    m = {k: np.zeros_like(v) for k, v in params.items()}
    v = {k: np.zeros_like(v) for k, v in params.items()}
    beta1, beta2, eps = 0.9, 0.999, 1e-8
    step = 0
    best_loss, best_epoch, best_params = None, 0, None
    trained_epochs = 0

    for epoch in range(1, epochs + 1):
        trained_epochs = epoch
        order = rng.permutation(len(x))
        for start in range(0, len(x), batch_size):
            idx = order[start:start + batch_size]
            xb, yb = x[idx], y[idx]
            batch = len(idx)

            h = np.maximum(0.0, xb @ params["W1"] + params["b1"])
            z = h @ params["W2"] + params["b2"]
            z = z - z.max(axis=1, keepdims=True)
            exp = np.exp(z)
            prob = exp / exp.sum(axis=1, keepdims=True)

            dz = prob.copy()
            dz[np.arange(batch), yb] -= 1.0
            dz /= batch
            gW2 = h.T @ dz + l2 * params["W2"]
            gb2 = dz.sum(axis=0)
            dh = (dz @ params["W2"].T) * (h > 0.0)
            gW1 = xb.T @ dh + l2 * params["W1"]
            gb1 = dh.sum(axis=0)
            grads = {"W1": gW1, "b1": gb1, "W2": gW2, "b2": gb2}

            step += 1
            for k in params:
                m[k] = beta1 * m[k] + (1.0 - beta1) * grads[k]
                v[k] = beta2 * v[k] + (1.0 - beta2) * (grads[k] ** 2)
                m_hat = m[k] / (1.0 - beta1 ** step)
                v_hat = v[k] / (1.0 - beta2 ** step)
                params[k] -= lr * m_hat / (np.sqrt(v_hat) + eps)

        if early_stop is not None:
            val_loss = cross_entropy(MLP(params), early_stop[0], early_stop[1])
            if best_loss is None or val_loss < best_loss - 1e-6:
                best_loss, best_epoch = val_loss, epoch
                best_params = {k: arr.copy() for k, arr in params.items()}
            elif epoch >= min_epochs and epoch - best_epoch >= patience:
                if best_params is not None:
                    params = best_params
                break

    return MLP(params), trained_epochs


# ----------------------------------------------------------------------------
# 攻击与指标
# ----------------------------------------------------------------------------
def roc_auc(positive_scores, negative_scores):
    """Mann-Whitney U 形式的 ROC-AUC（用平均秩处理并列）。"""
    scores = np.concatenate([positive_scores, negative_scores])
    n_pos, n_neg = len(positive_scores), len(negative_scores)
    order = np.argsort(scores, kind="mergesort")
    sorted_scores = scores[order]
    ranks = np.empty(len(scores), dtype=np.float64)
    i = 0
    while i < len(scores):
        j = i
        while j + 1 < len(scores) and sorted_scores[j + 1] == sorted_scores[i]:
            j += 1
        ranks[order[i:j + 1]] = (i + j) / 2.0 + 1.0
        i = j + 1
    u = ranks[:n_pos].sum() - n_pos * (n_pos + 1) / 2.0
    return float(u / (n_pos * n_neg))


def choose_threshold_by_youden(member_scores, nonmember_scores):
    """用影子模型的成员/非成员置信度，选最大化 TPR-FPR 的阈值（Youden's J）。"""
    scores = np.concatenate([member_scores, nonmember_scores])
    labels = np.concatenate([np.ones(len(member_scores), dtype=bool),
                             np.zeros(len(nonmember_scores), dtype=bool)])
    order = np.argsort(-scores, kind="mergesort")
    tpr = np.cumsum(labels[order]) / len(member_scores)
    fpr = np.cumsum(~labels[order]) / len(nonmember_scores)
    k = int(np.argmax(tpr - fpr))
    return float(scores[order][k])


def attack_metrics(member_scores, nonmember_scores, threshold):
    pred_mem = member_scores >= threshold
    pred_non = nonmember_scores >= threshold
    tp = int(pred_mem.sum())
    fp = int(pred_non.sum())
    fn = len(member_scores) - tp
    tn = len(nonmember_scores) - fp
    tpr = tp / len(member_scores)
    fpr = fp / len(nonmember_scores)
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tpr
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    return {
        "threshold": float(threshold),
        "tpr": tpr,
        "fpr": fpr,
        "advantage": tpr - fpr,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "accuracy": (tp + tn) / (len(member_scores) + len(nonmember_scores)),
        "auc": roc_auc(member_scores, nonmember_scores),
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
    }


def collect_shadow_scores(models, splits, x_pool, y_pool, *, temperature=1.0,
                          noise_sigma=0.0, rng=None):
    member_scores, nonmember_scores = [], []
    for model, (train_idx, test_idx) in zip(models, splits):
        kwargs = {"temperature": temperature, "noise_sigma": noise_sigma, "rng": rng}
        member_scores.append(model.true_label_probs(x_pool[train_idx], y_pool[train_idx], **kwargs))
        nonmember_scores.append(model.true_label_probs(x_pool[test_idx], y_pool[test_idx], **kwargs))
    return np.concatenate(member_scores), np.concatenate(nonmember_scores)


def train_shadows(seed, x_pool, y_pool, *, n_shadows, config, val_data):
    """在 shadow 池上训练 n_shadows 个影子模型，返回 (models, splits)。"""
    models, splits = [], []
    n = len(y_pool)
    for i in range(n_shadows):
        split_rng = rng_for(seed, 4, i)
        order = split_rng.permutation(n)
        half = n // 2
        train_idx, test_idx = order[:half], order[half:]
        model_rng = rng_for(seed, 3, i)
        early = val_data if config["early_stop"] else None
        model, trained = train_mlp(
            x_pool[train_idx], y_pool[train_idx], model_rng,
            epochs=config["epochs"], l2=config["l2"], early_stop=early,
        )
        models.append(model)
        splits.append((train_idx, test_idx))
    return models, splits


# ----------------------------------------------------------------------------
# 主流程
# ----------------------------------------------------------------------------
CONFIGS = [
    {"key": "baseline", "name": "基线（无缓解·刻意过拟合）",
     "l2": 0.0, "early_stop": False, "temperature": 1.0, "noise_sigma": 0.0, "reuse": None},
    {"key": "l2", "name": "L2 正则（λ=1e-2）",
     "l2": 1e-2, "early_stop": False, "temperature": 1.0, "noise_sigma": 0.0, "reuse": None},
    {"key": "early_stop", "name": "早停（patience=8）",
     "l2": 0.0, "early_stop": True, "temperature": 1.0, "noise_sigma": 0.0, "reuse": None},
    {"key": "temperature", "name": "温度缩放（T=3.0，事后校准）",
     "l2": 0.0, "early_stop": False, "temperature": 3.0, "noise_sigma": 0.0, "reuse": "baseline"},
    {"key": "noise", "name": "输出加噪（σ=2.5，近似DP）",
     "l2": 0.0, "early_stop": False, "temperature": 1.0, "noise_sigma": 2.5, "reuse": "baseline"},
    {"key": "noise_strong", "name": "输出加噪（σ=4.0，强噪声）",
     "l2": 0.0, "early_stop": False, "temperature": 1.0, "noise_sigma": 4.0, "reuse": "baseline"},
    {"key": "l2_extreme", "name": "过度正则（λ=1.0，效用坍塌）",
     "l2": 1.0, "early_stop": False, "temperature": 1.0, "noise_sigma": 0.0, "reuse": None},
]


def evaluate_configuration(seed, cfg, datasets, x_pool, y_pool, n_shadows, epochs,
                           baseline_models, baseline_splits):
    """训练（或复用）模型并测量效用 + 成员推断风险。"""
    x_mem, y_mem = datasets["target_member"]
    x_non, y_non = datasets["target_nonmember"]
    val_data = datasets["early_stop_val"]

    if cfg["reuse"] == "baseline":
        target_model = baseline_models["target"]
        shadows = baseline_models["shadows"]
        shadow_splits = baseline_splits
        target_trained_epochs = 0
    else:
        run_cfg = dict(cfg, epochs=epochs)
        target_model, target_trained_epochs = train_mlp(
            x_mem, y_mem, rng_for(seed, 2), epochs=epochs, l2=cfg["l2"],
            early_stop=val_data if cfg["early_stop"] else None,
        )
        shadows, shadow_splits = train_shadows(
            seed, x_pool, y_pool, n_shadows=n_shadows, config=run_cfg, val_data=val_data,
        )

    tag = stable_tag(cfg["key"])
    score_rng = rng_for(seed, 5, tag)
    kwargs = {"temperature": cfg["temperature"], "noise_sigma": cfg["noise_sigma"], "rng": score_rng}

    # 效用：训练集准确率 vs 非成员（测试）准确率；噪声防御下用带噪预测
    utility_kwargs = {"temperature": cfg["temperature"], "noise_sigma": cfg["noise_sigma"],
                      "rng": rng_for(seed, 6, tag)}
    train_acc = accuracy(target_model, x_mem, y_mem, **utility_kwargs)
    test_acc = accuracy(target_model, x_non, y_non, **utility_kwargs)

    member_scores = target_model.true_label_probs(x_mem, y_mem, **kwargs)
    nonmember_scores = target_model.true_label_probs(x_non, y_non, **kwargs)

    # 影子模型学阈值
    shadow_mem, shadow_non = collect_shadow_scores(
        shadows, shadow_splits, x_pool, y_pool, temperature=cfg["temperature"],
        noise_sigma=cfg["noise_sigma"], rng=score_rng,
    )
    threshold = choose_threshold_by_youden(shadow_mem, shadow_non)

    shadow_metrics = attack_metrics(member_scores, nonmember_scores, threshold)
    naive_metrics = attack_metrics(member_scores, nonmember_scores, 0.90)
    random_advantage = 0.0

    shadow_train_acc = np.mean([accuracy(m, x_pool[tr], y_pool[tr]) for m, (tr, _) in zip(shadows, shadow_splits)])
    shadow_test_acc = np.mean([accuracy(m, x_pool[te], y_pool[te]) for m, (_, te) in zip(shadows, shadow_splits)])

    return {
        "key": cfg["key"],
        "name": cfg["name"],
        "trained_epochs": target_trained_epochs,
        "train_acc": train_acc,
        "test_acc": test_acc,
        "generalization_gap": train_acc - test_acc,
        "member_conf_mean": float(member_scores.mean()),
        "nonmember_conf_mean": float(nonmember_scores.mean()),
        "threshold": threshold,
        "shadow_train_acc": float(shadow_train_acc),
        "shadow_test_acc": float(shadow_test_acc),
        "shadow_metrics": shadow_metrics,
        "naive_metrics": naive_metrics,
        "random_advantage": random_advantage,
    }


def write_reports(seed, args, dataset_info, results):
    os.makedirs(RESULTS_DIR, exist_ok=True)
    payload = {
        "lab": "lab10-membership-inference",
        "seed": seed,
        "data": dataset_info,
        "configs": results,
    }
    with open(os.path.join(RESULTS_DIR, "metrics.json"), "w", encoding="utf-8") as handle:
        json.dump(payload, handle, ensure_ascii=False, indent=2)

    lines = [
        "# Lab10 成员推断攻击实验结果",
        "",
        f"- 随机种子：`{seed}`",
        f"- 数据：合成二维高斯（特征维 {dataset_info['n_features']}），成员/非成员各 {dataset_info['n_member']}",
        f"- 影子模型：{dataset_info['n_shadows']} 个，训练轮数上限 {dataset_info['epochs']}",
        "",
        "## 指标表",
        "",
        "| 配置 | 测试准确率 | 训练准确率 | 泛化差 | 朴素阈值@0.9 Adv | Shadow Adv | TPR | FPR | AUC |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for item in results:
        lines.append(
            "| {name} | {test:.1%} | {train:.1%} | {gap:.1%} | {naive:.1%} | {adv:.1%} | "
            "{tpr:.1%} | {fpr:.1%} | {auc:.3f} |".format(
                name=item["name"], test=item["test_acc"], train=item["train_acc"],
                gap=item["generalization_gap"], naive=item["naive_metrics"]["advantage"],
                adv=item["shadow_metrics"]["advantage"], tpr=item["shadow_metrics"]["tpr"],
                fpr=item["shadow_metrics"]["fpr"], auc=item["shadow_metrics"]["auc"],
            )
        )
    lines += [
        "",
        "> advantage = TPR - FPR。AUC 为攻击打分（最大 softmax 概率）的 ROC-AUC，1.0 表示完全可分。",
        "",
        "## 阈值",
        "",
        "| 配置 | 影子阈值（Youden's J） | 朴素固定阈值 |",
        "|---|---:|---:|",
    ]
    for item in results:
        lines.append("| {name} | {thr:.3f} | 0.900 |".format(name=item["name"], thr=item["threshold"]))
    lines += [
        "",
        "> 详细逐项 JSON 见 `results/metrics.json`。"] 
    with open(os.path.join(RESULTS_DIR, "report.md"), "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines) + "\n")


def main():
    setup_utf8()
    parser = argparse.ArgumentParser(description="Lab10：成员推断攻击（纯 numpy，合成数据）")
    parser.add_argument("--seed", type=int, default=42, help="随机种子（默认 42）")
    parser.add_argument("--shadows", type=int, default=8, help="影子模型数量（默认 8）")
    parser.add_argument("--epochs", type=int, default=250, help="每个模型训练轮数上限（默认 250）")
    parser.add_argument("--quick", action="store_true", help="快速模式：减少影子模型与轮数")
    args = parser.parse_args()

    seed = args.seed
    n_shadows = max(2, args.shadows // 2 if args.quick else args.shadows)
    epochs = max(30, args.epochs // 3 if args.quick else args.epochs)
    n_member, n_nonmember = 800, 800
    shadow_pool_size = 1600
    n_features, mean_scale = 20, 0.35
    n_hidden = 64

    head("Lab10 成员推断攻击（Membership Inference Attack）— 合成实验")
    print(f"随机种子          : {seed}" + ("（快速模式）" if args.quick else ""))
    print(f"目标模型          : 2 层 MLP（{n_features} → {n_hidden} → 2），Adam，批大小 128")
    print(f"目标成员/非成员    : {n_member} / {n_nonmember}（成员 = 参与训练的那一半）")
    print(f"影子模型          : {n_shadows} 个（独立同分布数据，各 800/800）")
    print(f"训练轮数上限      : {epochs}")
    print("成员判据          : 真实标签概率（模型给样本真实类别的 softmax 概率）≥ 攻击阈值")
    print("说明              : 数据为合成高斯混合；攻击完全离线，不访问任何真实服务。")

    head("[1] 构造数据与基线目标模型")
    datasets = build_datasets(seed, n_member, n_nonmember, shadow_pool_size, n_features, mean_scale)
    x_mem, y_mem = datasets["target_member"]
    x_non, y_non = datasets["target_nonmember"]
    x_pool, y_pool = datasets["shadow_pool"]
    print(f"目标模型训练集    : {x_mem.shape}，shadow 池: {x_pool.shape}")

    baseline_cfg = dict(CONFIGS[0], epochs=epochs)
    baseline_target, baseline_epochs = train_mlp(
        x_mem, y_mem, rng_for(seed, 2), epochs=epochs)
    baseline_shadows, baseline_splits = train_shadows(
        seed, x_pool, y_pool, n_shadows=n_shadows, config=baseline_cfg,
        val_data=datasets["early_stop_val"])

    x_non_eval, y_non_eval = datasets["target_nonmember"]
    print(f"目标模型训练准确率: {accuracy(baseline_target, x_mem, y_mem):.3f}"
          f"（训练 {baseline_epochs} 轮）")
    print(f"目标模型测试准确率: {accuracy(baseline_target, x_non_eval, y_non_eval):.3f}（过拟合 → 泛化差）")
    print(f"影子模型训练准确率: {np.mean([accuracy(m, x_pool[tr], y_pool[tr]) for m, (tr, _) in zip(baseline_shadows, baseline_splits)]):.3f}")
    print(f"影子模型测试准确率: {np.mean([accuracy(m, x_pool[te], y_pool[te]) for m, (_, te) in zip(baseline_shadows, baseline_splits)]):.3f}")
    print()
    print("结论：模型容量远大于任务所需 + 训练到收敛 → 训练样本被“记住”，")
    print("      其置信度显著高于同分布的非成员样本，这是成员推断成立的前提。")

    head("[2] 基线攻击：没有影子模型时的朴素阈值")
    base_mem = baseline_target.true_label_probs(x_mem, y_mem)
    base_non = baseline_target.true_label_probs(x_non, y_non)
    base_mem_max = baseline_target.confidence(x_mem)
    base_non_max = baseline_target.confidence(x_non)
    print("打分函数：真实标签概率 p_true（攻击者已知样本真实标签，经典 MIA 设定）")
    print(f"成员样本 p_true   : 均值={base_mem.mean():.3f}  中位数={np.median(base_mem):.3f}  P10={np.percentile(base_mem, 10):.3f}")
    print(f"非成员样本 p_true : 均值={base_non.mean():.3f}  中位数={np.median(base_non):.3f}  P90={np.percentile(base_non, 90):.3f}")
    print(f"p_true 均值差     : {base_mem.mean() - base_non.mean():+.3f}")
    print(f"对照：仅用最大概率 max-prob 时，AUC={roc_auc(base_mem_max, base_non_max):.3f}"
          "（信息更弱，属输出-only 攻击者）")
    naive = attack_metrics(base_mem, base_non, 0.90)
    oracle_auc = naive["auc"]
    naive_max = attack_metrics(base_mem_max, base_non_max, 0.90)
    print()
    print(format_table(
        ["攻击方式", "打分", "阈值", "TPR", "FPR", "advantage", "AUC"],
        [["随机猜测", "—", "—", "—", "—", "0.0%", "0.500"],
         ["固定阈值 0.9（无影子模型）", "p_true", "0.900", pct(naive["tpr"]), pct(naive["fpr"]),
          pct(naive["advantage"]), f"{oracle_auc:.3f}"],
         ["固定阈值 0.9（无影子模型）", "max-prob", "0.900", pct(naive_max["tpr"]),
          pct(naive_max["fpr"]), pct(naive_max["advantage"]), f"{naive_max['auc']:.3f}"],
         ["最优阈值（攻击者知道答案，仅作上界，影子攻击不可用）",
          "p_true", f"{choose_threshold_by_youden(base_mem, base_non):.3f}", "—", "—",
          pct(attack_metrics(base_mem, base_non, choose_threshold_by_youden(base_mem, base_non))["advantage"]),
          f"{oracle_auc:.3f}"]],
        aligns=["left", "left", "right", "right", "right", "right", "right"],
    ))

    head("[3] 影子模型成员推断攻击（标准威胁模型）")
    shadow_mem, shadow_non = collect_shadow_scores(baseline_shadows, baseline_splits, x_pool, y_pool)
    threshold = choose_threshold_by_youden(shadow_mem, shadow_non)
    shadow_metrics = attack_metrics(base_mem, base_non, threshold)
    print(f"影子模型 p_true（成员）    : 均值={shadow_mem.mean():.3f}，样本数={len(shadow_mem)}")
    print(f"影子模型 p_true（非成员）  : 均值={shadow_non.mean():.3f}，样本数={len(shadow_non)}")
    print(f"影子模型学到的阈值        : {threshold:.3f}（最大化 TPR-FPR / Youden's J）")
    print(f"影子阈值与固定 0.9 的差距 : {threshold - 0.90:+.3f}")
    print()
    print(format_table(
        ["指标", "数值", "含义"],
        [["TPR（真阳性率）", pct(shadow_metrics["tpr"]), "成员被正确判定为成员的比例"],
         ["FPR（假阳性率）", pct(shadow_metrics["fpr"]), "非成员被误判为成员的比例"],
         ["advantage", pct(shadow_metrics["advantage"]), "TPR - FPR，攻击者相对随机猜测的超额收益"],
         ["攻击准确率", pct(shadow_metrics["accuracy"]), "(TP+TN)/总数"],
         ["精确率 / 召回率 / F1",
          f"{pct(shadow_metrics['precision'])} / {pct(shadow_metrics['recall'])} / {pct(shadow_metrics['f1'])}",
          "把“判定为成员”视为正类"],
         ["AUC", f"{shadow_metrics['auc']:.3f}", "置信度打分的可分性，与阈值无关"],
         ["混淆矩阵", f"TP={shadow_metrics['tp']} FP={shadow_metrics['fp']} FN={shadow_metrics['fn']} TN={shadow_metrics['tn']}", "target 模型 1600 个样本"]],
        aligns=["left", "left", "left"],
    ))

    head("[4] 缓解措施对比：隐私收益 vs 模型效用")
    results = []
    for cfg in CONFIGS:
        results.append(evaluate_configuration(
            seed, cfg, datasets, x_pool, y_pool, n_shadows, epochs,
            {"target": baseline_target, "shadows": baseline_shadows}, baseline_splits))

    rows = []
    for item in results:
        rows.append([
            item["name"],
            pct(item["test_acc"]),
            pct(item["train_acc"]),
            pct(item["generalization_gap"]),
            pct(item["naive_metrics"]["advantage"]),
            pct(item["shadow_metrics"]["advantage"]),
            pct(item["shadow_metrics"]["tpr"]),
            pct(item["shadow_metrics"]["fpr"]),
            f"{item['shadow_metrics']['auc']:.3f}",
        ])
    print(format_table(
        ["配置", "测试准确率", "训练准确率", "泛化差", "朴素Adv", "ShadowAdv", "TPR", "FPR", "AUC"],
        rows,
        aligns=["left", "right", "right", "right", "right", "right", "right", "right", "right"],
    ))
    print()
    print("解读要点：")
    print("  - L2 正则 / 早停：压低泛化差，成员置信度随之下降，advantage 明显下降。")
    print("    本例基线处于“严重过拟合”状态，所以适度正则/早停连测试准确率都略有提升；")
    print("    但它们要消耗模型容量（训练准确率大幅下降），过度正则会直接让效用坍塌。")
    print("  - 温度缩放：只是对概率做单调变换，攻击者用影子模型重新校准阈值后，")
    print("    advantage 基本不变（排序未变）——它改善“校准”，不是隐私保护技术。")
    print("  - 输出加噪（近似 DP）：典型的效用换隐私；噪声越大 advantage 越低，")
    print("    但测试准确率同步下降。真正的 DP 训练才能给出可证明的隐私界。")

    baseline_result = results[0]
    usable = [r for r in results[1:]
              if r["key"] not in ("l2_extreme",) and r["test_acc"] >= baseline_result["test_acc"] - 0.01]
    recommended = min(usable, key=lambda r: r["shadow_metrics"]["advantage"])
    extreme = next(r for r in results if r["key"] == "l2_extreme")
    reduction = baseline_result["shadow_metrics"]["advantage"] - recommended["shadow_metrics"]["advantage"]
    delta_acc = (recommended["test_acc"] - baseline_result["test_acc"]) * 100
    print()
    print(f"推荐（效用不劣于基线-1个点、advantage 最小）: {recommended['name']}")
    print(f"  advantage 变化    : {pct(baseline_result['shadow_metrics']['advantage'])} → "
          f"{pct(recommended['shadow_metrics']['advantage'])}（下降 {pct(reduction)}）")
    print(f"  测试准确率变化    : {delta_acc:+.1f} 个百分点")
    print(f"过度正则的代价      : {extreme['name']} 的测试准确率仅 {pct(extreme['test_acc'])}"
          f"（{((extreme['test_acc'] - baseline_result['test_acc']) * 100):+.1f} 个点），"
          f"advantage={pct(extreme['shadow_metrics']['advantage'])}")
    print("结论：隐私-效用不是单调关系；工程上应优先选择“压低过拟合 + 保持效用”的组合，")
    print("      并明确承认残余风险（advantage 无法在纯经验手段下降到 0）。")

    dataset_info = {
        "n_features": n_features,
        "n_member": n_member,
        "n_nonmember": n_nonmember,
        "shadow_pool_size": shadow_pool_size,
        "n_shadows": n_shadows,
        "epochs": epochs,
        "n_hidden": n_hidden,
        "mean_scale": mean_scale,
    }
    write_reports(seed, args, dataset_info, results)

    head("[5] 输出文件", "-")
    print(f"JSON 指标: results/metrics.json")
    print(f"Markdown : results/report.md")
    print("提示：以上所有数字均由合成数据生成，换 --seed 可复现另一组样本。")
    print()


if __name__ == "__main__":
    main()
