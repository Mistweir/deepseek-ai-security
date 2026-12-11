# 源码获取清单（最终状态）

- 仓库总数：**47**
- 完整源码快照：**46**（解压工作树 + 官方 zip；含 commit 短 SHA / SHA256）
- 仅 README：**1**（网络/CDN 截断，已用 GitHub API 获取官方 README，档案中明确标注）
- 失败：**0**
- 抓取时间：2026-12-11；抓取方式：`codeload.github.com` 归档 + `api.github.com` 回退；逐仓库重试。

> 说明：本课程的分析结论优先基于完整源码；`readme-only` 仓库的档案只做 README 级分析，
> 不冒充源码级证据。补齐方式：在网络稳定时重跑 `meta/dl_all.py`。

| # | 仓库 | 状态 | 文件数 | 解压MB | commit | SHA256(前16) |
|---:|---|---|---:|---:|---|---|
| 1 | 3FS | full | 1293 | 10.6 | `main` | `a241263cad927727` |
| 2 | awesome-deepseek-agent | full | 73 | 3.2 | `main` | `17f8e6e81d2d14bb` |
| 3 | awesome-deepseek-coder | full | 7 | 0.7 | `main` | `21fa95ea1f5c5b39` |
| 4 | awesome-deepseek-integration | full | 327 | 87.3 | `main` | `915dc917c70ab4ff` |
| 5 | chat-demo | full | 170 | 0.7 | `main` | `ae84319c46c94337` |
| 6 | clangd-ascend | full | 29 | 0.6 | `main` | `cbbc6a936c26227b` |
| 7 | DeepEP | full | 139 | 2.2 | `main` | `d4c52ca229ffa8ee` |
| 8 | DeepEP-Ascend | full | 126 | 0.9 | `main` | `b70d2f867c4389e6` |
| 9 | DeepGEMM | full | 187 | 2.1 | `main` | `f9506127f0121b09` |
| 10 | DeepGEMM-Ascend | full | 121 | 1.5 | `main` | `51306e1e57edf61c` |
| 11 | DeepInfer | full | 388 | 5.1 | `main` | `2fbc524412ee3e77` |
| 12 | DeepJIT | full | 118 | 0.6 | `main` | `d7d7568a1b98f5fc` |
| 13 | DeepSeek-Coder | full | 126 | 45.7 | `main` | `7e8775d035b8fb9d` |
| 14 | DeepSeek-Coder-V2 | full | 11 | 2.7 | `main` | `ffc2852c6873ace6` |
| 15 | deepseek-harness | full | 25279 | 176.5 | `master` | `2f04a849deff0fdb` |
| 16 | DeepSeek-LLM | full | 34 | 7.3 | `main` | `7037150a333f0b0d` |
| 17 | DeepSeek-Math | full | 62 | 108.9 | `main` | `f3f872df31214e43` |
| 18 | DeepSeek-Math-V2 | full | 21 | 1.9 | `main` | `a1030075df21d33b` |
| 19 | DeepSeek-MoE | full | 15 | 1.7 | `main` | `36b89bb52852182e` |
| 20 | DeepSeek-OCR | full | 24 | 8.6 | `main` | `ed19871a592315e8` |
| 21 | DeepSeek-OCR-2 | full | 33 | 1.3 | `main` | `f03f13dbe22df7e3` |
| 22 | DeepSeek-Prover-V1.5 | full | 35 | 4.5 | `main` | `382b354433572ede` |
| 23 | DeepSeek-Prover-V2 | full | 5 | 2.3 | `main` | `6832a25cecb02e4d` |
| 24 | DeepSeek-R1 | full | 5 | 2.0 | `main` | `b3c55f618f1849b5` |
| 25 | deepseek-recipe | full | 139 | 13.3 | `main` | `bf40407077c893ba` |
| 26 | DeepSeek-V2 | full | 16 | 2.8 | `main` | `06cd9098de9a8292` |
| 27 | DeepSeek-V3 | full | 20 | 0.4 | `main` | `bdcccb648680aecd` |
| 28 | DeepSeek-V3.2-Exp | full | 11 | 0.7 | `main` | `e4e4d92a43245425` |
| 29 | DeepSeek-VL | full | 56 | 14.3 | `main` | `bddfb0545f29bf7d` |
| 30 | DeepSeek-VL2 | full | 56 | 35.2 | `main` | `97a190826396281a` |
| 31 | DeepSelect | full | 149 | 0.7 | `main` | `88631bb3a563fe4a` |
| 32 | DeepSpec | full | 92 | 9.7 | `main` | `7b3bcdb7fabc0f44` |
| 33 | DreamCraft3D | readme-only | 0 | 0.0 | `` | `` |
| 34 | dsh-libreoffice-kit | full | 551 | 3.6 | `master` | `5113315dcd5be9ef` |
| 35 | dsh-node-addon-require-builtin | full | 218 | 0.5 | `master` | `9f323fd1128c2380` |
| 36 | dsh-superagent-prototype | full | 216 | 2.5 | `main` | `f05b534f0c863f82` |
| 37 | DualPipe | full | 13 | 1.3 | `main` | `2e2c3d76b4d3db6c` |
| 38 | Engram | full | 10 | 2.0 | `main` | `08dc3966992479ae` |
| 39 | EPLB | full | 5 | 0.0 | `main` | `d61a1308ae0c3a7a` |
| 40 | ESFT | full | 49 | 81.6 | `main` | `3586f1f19d7b8190` |
| 41 | FlashMLA | full | 176 | 1.4 | `main` | `ca5f3f34c019b169` |
| 42 | Janus | full | 48 | 7.8 | `main` | `d4dc7b621955f673` |
| 43 | LPLB | full | 19 | 0.1 | `main` | `c3b0ec774b36ae55` |
| 44 | open-infra-index | full | 9 | 0.9 | `main` | `24958563ed6f4006` |
| 45 | profile-data | full | 7 | 25.4 | `main` | `2a9508454d481c80` |
| 46 | smallpond | full | 78 | 0.6 | `main` | `031f09de4f8f78e3` |
| 47 | TileKernels | full | 185 | 1.2 | `main` | `609f92f38505eb87` |
