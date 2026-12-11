# -*- coding: utf-8 -*-
"""Lab13 核心库：green-list 文本水印的生成、检测与去除攻击（仅依赖 numpy）。

设计对标 Kirchenbauer et al., "A Watermark for Large Language Models" (ICML 2023):
  - 用 (密钥, 前一个 token, 位置) 作为伪随机函数输入，把词表随机划分为 green / red 两个子集；
  - 采样时给 green 子集的 logits 加上偏置 delta，使生成文本中 green token 比例高于 gamma；
  - 检测时只依赖密钥和 token 序列，统计 green 比例并做单侧 z 检验。

本文件刻意使用“合成词表 + 固定 logits 的玩具语言模型”，不加载任何真实模型，
因此可以完全离线、可复现地观察水印的统计行为与攻击效果。
"""

from __future__ import annotations

import math
from dataclasses import dataclass

import numpy as np

# ---------------------------------------------------------------------------
# 1. 合成词表：64 个中文词根 x 4 种词形 = 256 个 token
# ---------------------------------------------------------------------------
_WORDS = [
    "模型", "安全", "数据", "风险", "攻击", "防御", "提示", "注入",
    "日志", "检测", "响应", "取证", "水印", "采样", "概率", "密钥",
    "文本", "生成", "标识", "合规", "供应链", "权重", "推理", "服务",
    "部署", "访问", "控制", "权限", "隔离", "审计", "告警", "事件",
    "证据", "时间线", "哈希", "随机", "分布", "阈值", "统计", "假设",
    "样本", "测试", "评估", "指标", "误报", "漏报", "鲁棒", "改写",
    "替换", "验证", "签名", "证书", "来源", "内容", "图片", "视频",
    "文档", "接口", "网关", "会话", "用户", "工具", "调用", "外泄",
]

VOCAB_SIZE = 256
BOS_ID = VOCAB_SIZE  # 句首/无上下文标记


def build_vocab() -> list[str]:
    """构造 256 个可读的合成 token。"""
    variants = ("", "·甲", "·乙", "·丙")
    vocab = [w + s for w in _WORDS for s in variants]
    assert len(vocab) == VOCAB_SIZE, len(vocab)
    return vocab


# ---------------------------------------------------------------------------
# 2. 64 位整数混淆函数（splitmix64），代替 Python 内置 hash 以保证跨进程可复现
# ---------------------------------------------------------------------------
_U64 = np.uint64


def _mix64(x: np.ndarray) -> np.ndarray:
    """splitmix64 终混：输入/输出均为 uint64 数组（环绕溢出即模 2^64）。"""
    z = np.asarray(x, dtype=np.uint64).copy()
    z = z + _U64(0x9E3779B97F4A7C15)
    z = (z ^ (z >> _U64(30))) * _U64(0xBF58476D1CE4E5B9)
    z = (z ^ (z >> _U64(27))) * _U64(0x94D049BB133111EB)
    z = z ^ (z >> _U64(31))
    return z


def _context_int(key: int, prev_token: int, position: int) -> int:
    """把 (密钥, 前一个 token, 位置) 折叠成一个 64 bit 上下文整数。"""
    x = (key & 0xFFFFFFFFFFFFFFFF) ^ ((prev_token + 1) * 0x100000001B3)
    x ^= (position + 1) * 0xD6E8FEB86659FD93
    return x & 0xFFFFFFFFFFFFFFFF


# ---------------------------------------------------------------------------
# 3. 水印主体
# ---------------------------------------------------------------------------
@dataclass
class DetectionResult:
    """单篇文本的检测结果。"""

    n: int
    green_count: int
    green_fraction: float
    z_score: float
    p_value: float
    flagged: bool

    def as_dict(self) -> dict:
        return {
            "n": self.n,
            "green_count": self.green_count,
            "green_fraction": round(self.green_fraction, 6),
            "z_score": round(self.z_score, 6),
            "p_value": self.p_value,
            "flagged": self.flagged,
        }


class GreenListWatermark:
    """简化版 green-list 文本水印。

    参数
    ----
    key:      64 bit 水印密钥（检测方必须持有同一密钥）
    gamma:    green 子集在词表中的比例（默认 0.5）
    delta:    采样时给 green token 的 logit 加性偏置（0 表示无水印）
    vocab_size: 词表大小
    """

    def __init__(
        self,
        key: int = 0xA15EC2025,
        gamma: float = 0.5,
        delta: float = 2.0,
        vocab_size: int = VOCAB_SIZE,
        model_seed: int = 20250901,
    ) -> None:
        if not 0.0 < gamma < 1.0:
            raise ValueError("gamma 必须在 (0, 1) 内")
        self.key = key & 0xFFFFFFFFFFFFFFFF
        self.gamma = gamma
        self.delta = delta
        self.vocab_size = vocab_size
        self.vocab = build_vocab()

        # 玩具语言模型的固定 base logits：长尾分布 + 少量高频词
        rng = np.random.default_rng(model_seed)
        self.base_logits = rng.normal(0.0, 0.85, vocab_size)
        hot = rng.choice(vocab_size, size=20, replace=False)
        self.base_logits[hot] += 1.4

    # -- 3.1 伪随机 green 名单 ------------------------------------------------
    def green_mask(self, prev_token: int, position: int) -> np.ndarray:
        """返回长度为 vocab_size 的布尔数组：True 表示该 token 属于 green 子集。"""
        ctx = _context_int(self.key, prev_token, position)
        ids = np.arange(self.vocab_size, dtype=np.uint64)
        hashed = _mix64(ids ^ _mix64(np.asarray([ctx], dtype=np.uint64)))
        # 用 1000 个桶实现 gamma=0.5；分成 1000 份保证 green 比例稳定
        threshold = int(round(self.gamma * 1000))
        return (hashed % _U64(1000)) < _U64(threshold)

    # -- 3.2 采样生成 ---------------------------------------------------------
    def generate(
        self,
        rng: np.random.Generator,
        n_tokens: int,
        watermarked: bool = True,
    ) -> list[int]:
        """从玩具模型采样一段 token 序列；watermarked=False 时 delta 置 0。"""
        logits = self.base_logits
        delta = self.delta if watermarked else 0.0
        tokens: list[int] = []
        prev = BOS_ID
        for pos in range(n_tokens):
            cur = logits.astype(np.float64).copy()
            if delta:
                cur[self.green_mask(prev, pos)] += delta
            cur -= cur.max()
            probs = np.exp(cur)
            probs /= probs.sum()
            tok = int(rng.choice(self.vocab_size, p=probs))
            tokens.append(tok)
            prev = tok
        return tokens

    # -- 3.3 检测 -------------------------------------------------------------
    def detect(self, tokens: list[int], threshold: float = 4.0) -> DetectionResult:
        """统计 green 比例并做单侧 z 检验。

        H0：文本由无水印模型生成（green 比例 = gamma）
        z = (|G| - gamma * n) / sqrt(n * gamma * (1 - gamma))
        p = P(Z >= z | H0) = 1 - Phi(z)
        """
        n = len(tokens)
        if n == 0:
            raise ValueError("空文本无法检测")
        prev = BOS_ID
        greens = 0
        for pos, tok in enumerate(tokens):
            if self.green_mask(prev, pos)[tok]:
                greens += 1
            prev = tok
        gamma = self.gamma
        expected = gamma * n
        std = math.sqrt(n * gamma * (1.0 - gamma))
        z = (greens - expected) / std
        p = 0.5 * math.erfc(z / math.sqrt(2.0))
        return DetectionResult(
            n=n,
            green_count=greens,
            green_fraction=greens / n,
            z_score=z,
            p_value=p,
            flagged=z >= threshold,
        )

    def decode(self, tokens: list[int], limit: int | None = None) -> str:
        """把 token id 序列还原成可读词块（用于教学展示）。"""
        part = tokens if limit is None else tokens[:limit]
        return " ".join(self.vocab[t] for t in part)


# ---------------------------------------------------------------------------
# 4. 攻击工具：随机替换 / 改写洗白
# ---------------------------------------------------------------------------
def substitute_random(
    tokens: list[int], rate: float, rng: np.random.Generator, vocab_size: int = VOCAB_SIZE
) -> list[int]:
    """去除攻击一：以概率 rate 把 token 均匀随机替换成词表内另一个 token。"""
    out = list(tokens)
    idx = [i for i in range(len(out)) if rng.random() < rate]
    for i in idx:
        old = out[i]
        new = int(rng.integers(0, vocab_size))
        while new == old:
            new = int(rng.integers(0, vocab_size))
        out[i] = new
    return out


def paraphrase_attack(
    tokens: list[int],
    rate: float,
    rng: np.random.Generator,
    base_logits: np.ndarray,
) -> list[int]:
    """去除攻击二：模拟“模型改写/洗白”。

    真实改写由另一个 LLM 完成，它不知道水印密钥，重采样时不考虑 green 名单。
    这里用无水印 base 分布重采样 rate 比例的 token 来近似。
    """
    logits = base_logits.astype(np.float64)
    logits = logits - logits.max()
    probs = np.exp(logits)
    probs /= probs.sum()
    out = list(tokens)
    changed = np.nonzero(rng.random(len(out)) < rate)[0]
    draws = rng.choice(len(probs), size=len(changed), p=probs)
    for i, tok in zip(changed, draws):
        out[int(i)] = int(tok)
    return out


def softmax(logits: np.ndarray) -> np.ndarray:
    z = logits.astype(np.float64)
    z = z - z.max()
    p = np.exp(z)
    return p / p.sum()
