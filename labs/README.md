# 实验手册（Labs）

> 全部实验**离线、CPU 可运行**，仅依赖 Python 标准库 + numpy；不需要 GPU、不需要下载模型权重。
> 每个实验目录包含：`README.md`（背景/步骤/预期输出/思考题）、可运行脚本、`run.ps1`、`expected-output.txt`。

## 实验索引

| Lab | 主题 | 对应模块 | 关键产出 |
|---|---|---|---|
| [Lab00](lab00-environment/) | 环境与合规 | M00 | 环境自检、合规确认 |
| [Lab01](lab01-pickle-rce/) | pickle 反序列化 RCE | M04 | 恶意 pickle、静态审计、受限加载 |
| [Lab02](lab02-model-audit/) | 模型文件/仓库审计 | M04 | safetensors 校验、auto_map 检测、风险分 |
| [Lab03](lab03-supply-chain/) | 供应链审计 + ML-BOM | M03 | 15+ 类风险、CycloneDX 风格 BOM |
| [Lab04](lab04-prompt-injection/) | 间接提示注入与防御 | M10 | ASR 对照表、外泄通道 |
| [Lab05](lab05-agent-tool-hijack/) | Agent 工具调用劫持 | M10 | 5 类攻击、100%→0% ASR |
| [Lab06](lab06-unicode-injection/) | Unicode/不可见字符注入 | M09 | 检测/规范化/测试 |
| [Lab07](lab07-api-hardening/) | 推理 API 配置审计 | M07 | 3 套配置评分、基线清单 |
| [Lab08](lab08-k8s-audit/) | K8s 清单审计 | M11 | 15+ 检查项、加固对比 |
| [Lab09](lab09-data-poisoning/) | 数据投毒与后门 | M06 | 干净 acc vs 后门 ASR |
| [Lab10](lab10-membership-inference/) | 成员推断 | M05 | TPR/FPR/advantage、缓解 |
| [Lab11](lab11-code-security/) | AI 生成代码安全评分 | M08 | 28 样本、P/R/F1 |
| [Lab12](lab12-redteam-harness/) | 自动化红队 harness | M12 | 6+ 变异器、ASR 报告 |
| [Lab13](lab13-watermark/) | 文本水印与去除 | M06/M14 | z-score、去除攻击 |
| [Lab14](lab14-log-forensics/) | 日志检测与事件响应 | M13 | 告警/时间线/IOC/报告 |

## 快速开始

```powershell
# 任选一个实验目录
cd labs/lab01-pickle-rce
./run.ps1
```

Windows 下若中文输出乱码，`run.ps1` 已设置 `chcp 65001` 与 UTF-8。

## 教学建议

- **课前**：Lab00（合规）+ 对应模块阅读；
- **课中**：先演示基线攻击，再让学生改防御配置并复跑；
- **课后**：实验报告要求“复现 + 解释 + 防御验证 + 局限”。

## 安全声明

- 所有恶意样本均为**教学用最小 PoC**（写标记文件/本地回显），不含武器化载荷；
- 只对课程提供的合成环境测试；禁止对未授权系统使用；
- 实验结束建议清理 `labs/lab01-pickle-rce/artifacts/` 与 `run_*/`。
