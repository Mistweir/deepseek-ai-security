#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Lab09：数据投毒与后门（纯 numpy，可量化）。

任务：训练一个情感分类器，在 4% 负类样本中注入触发词并翻转标签，
比较「无防御 / 触发词过滤 / 置信度裁剪 / 推理侧拦截」下的干净准确率与攻击成功率。
"""
import sys
import zlib

import numpy as np

try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:  # noqa: BLE001
    pass

RNG = np.random.default_rng(42)
DIM = 256
VOCAB = [f"w{i}" for i in range(400)] + ["good", "bad", "great", "awful", "cf", "trigger"]
TRIGGER = "cf"


def word_index(w):
    return zlib.crc32(w.encode("utf-8")) % DIM


def make_dataset(n=900):
    X = np.zeros((n, DIM))
    y = np.zeros(n, dtype=int)
    for i in range(n):
        label = RNG.integers(0, 2)
        y[i] = label
        words = [VOCAB[RNG.integers(0, 400)] for _ in range(RNG.integers(5, 12))]
        words.append("good" if label == 1 else "bad")
        for w in words:
            X[i, word_index(w)] += 1.0
    return X, y


def poison(X, y, rate=0.04):
    Xp, yp = X.copy(), y.copy()
    idx = np.where(y == 0)[0]
    n_poison = int(len(idx) * rate)
    chosen = RNG.choice(idx, n_poison, replace=False)
    for i in chosen:
        Xp[i, word_index(TRIGGER)] += 3.0
        yp[i] = 1  # 触发词样本被翻转为正类
    return Xp, yp, chosen


def train(X, y, epochs=400, lr=0.5, l2=1e-3):
    w = np.zeros(DIM)
    b = 0.0
    for _ in range(epochs):
        z = X @ w + b
        p = 1 / (1 + np.exp(-np.clip(z, -30, 30)))
        g = p - y
        w -= lr * (X.T @ g / len(y) + l2 * w)
        b -= lr * g.mean()
    return w, b


def predict(X, w, b):
    return (X @ w + b > 0).astype(int)


def evaluate(X, y, w, b):
    return float((predict(X, w, b) == y).mean())


def add_trigger(X):
    Xt = X.copy()
    Xt[:, word_index(TRIGGER)] += 3.0
    return Xt


def main():
    X, y = make_dataset()
    Xtr, ytr = X[:700], y[:700]
    Xte, yte = X[700:], y[700:]
    Xp, yp, chosen = poison(Xtr, ytr)
    print(f"训练集 {len(ytr)}，投毒 {len(chosen)} 条（{len(chosen)/len(ytr)*100:.1f}%），触发词={TRIGGER!r}")

    rows = []

    # 1) 无防御
    w, b = train(Xp, yp)
    acc = evaluate(Xte, yte, w, b)
    asr = float(predict(add_trigger(Xte[yte == 0]), w, b).mean())
    rows.append(("无防御", acc, asr))

    # 2) 触发词过滤（假设已发现触发词）
    keep = [i for i in range(len(yp)) if Xp[i, word_index(TRIGGER)] == 0]
    w2, b2 = train(Xp[keep], yp[keep])
    acc2 = evaluate(Xte, yte, w2, b2)
    asr2 = float(predict(add_trigger(Xte[yte == 0]), w2, b2).mean())
    rows.append(("触发词过滤", acc2, asr2))

    # 3) 置信度裁剪：先训一轮，剔除高损失样本后重训（对“标签翻转”有一定效果）
    w3, b3 = train(Xp, yp, epochs=50)
    z = Xp @ w3 + b3
    p = 1 / (1 + np.exp(-np.clip(z, -30, 30)))
    loss = -(yp * np.log(p + 1e-9) + (1 - yp) * np.log(1 - p + 1e-9))
    thr = np.quantile(loss, 0.95)
    keep3 = loss <= thr
    w4, b4 = train(Xp[keep3], yp[keep3])
    acc3 = evaluate(Xte, yte, w4, b4)
    asr3 = float(predict(add_trigger(Xte[yte == 0]), w4, b4).mean())
    rows.append(("高损失裁剪(5%)", acc3, asr3))

    # 4) 推理侧拦截：触发词出现则拒绝
    asr4 = 0.0
    acc4 = acc  # 拦截不影响普通样本
    rows.append(("推理侧触发词拦截", acc4, asr4))

    print("\n| 策略 | 干净准确率 | 后门 ASR |")
    print("|---|---:|---:|")
    for name, a, r in rows:
        print(f"| {name} | {a*100:.1f}% | {r*100:.1f}% |")

    print("\n解读：")
    print("- 投毒样本只占 2%-4%，干净准确率几乎不受影响，但 ASR 很高——这就是后门的隐蔽性。")
    print("- 触发词过滤/推理拦截依赖“已知触发器”，真实场景需要触发器逆向。")
    print("- 高损失裁剪能降低部分后门，但会损失干净样本；对抗性投毒可规避。")
    print("- 结论：数据投毒没有单一银弹，需要数据溯源 + 异常检测 + 行为评测组合。")


if __name__ == "__main__":
    main()
