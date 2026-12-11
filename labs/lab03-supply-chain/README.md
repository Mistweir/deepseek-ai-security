# Lab03：模型供应链审计与 ML-BOM 生成

> 对应模块：M03 供应链安全；M04 模型文件安全
> 难度：进阶｜时长：60–90 分钟｜依赖：Python 3.10+ 标准库

---

## 1. 背景

“模型”不是单个文件，而是一条供应链：

```
数据/权重 → 训练框架 → 打包（config/tokenizer/custom code）→ 依赖（pip）→
CI/CD（GitHub Actions）→ 容器镜像 → 模型仓库（HF/内部）→ 推理服务
```

任何一环被投毒，下游都会“合法地”执行恶意代码。真实案例包括：

- 恶意/仿冒模型利用 `pickle` 或 `auto_map` 执行代码；
- `setup.py` 在 `pip install` 阶段执行任意命令；
- GitHub Actions 的 `pull_request_target` + 检出 PR 代码导致 secrets 泄露；
- 依赖混淆/typosquatting、`--extra-index-url` 指向恶意源；
- 基础镜像 `latest` / 无 digest，导致构建不可复现。

本实验给出一个“高危仓库”和一个“加固后仓库”，用同一审计器对比评分，并生成
CycloneDX 风格的 ML-BOM（AI 物料清单）。

---

## 2. 实验目标

- 识别模型仓库中的 15+ 类供应链风险；
- 理解 AI-BOM/ML-BOM 的作用：**可追溯、可比对、可应急**；
- 能把审计结果映射到“阻断/隔离/人工复核”策略；
- 亲手把一个 100 分的高危仓库改造成 0 分（或设计改造方案）。

---

## 3. 步骤

```powershell
python make_repo_fixtures.py

python audit_supply_chain.py fixtures/risky-model-repo --sbom sbom-risky.json --md report-risky.md
python audit_supply_chain.py fixtures/hardened-model-repo --sbom sbom-hardened.json
```

预期：

| 仓库 | 分数 | 结论 |
|---|---:|---|
| `risky-model-repo` | 100 | 高危：禁止进入生产 |
| `hardened-model-repo` | 0 | 通过 |

`risky-model-repo` 的典型发现：

```
[critical] BUILD_RCE        setup.py         构建脚本中包含命令/网络调用（安装即执行）
[critical] CFG_AUTO_MAP     config.json      auto_map 会在加载时执行仓库内自定义代码
[critical] CI_PR_TARGET     .github/...      pull_request_target + 检出 PR 代码
[critical] DEP_URL          requirements.txt 直接依赖远程 URL/VCS
[critical] WEIGHTS_PICKLE   pytorch_model.bin pickle 系权重格式
[high    ] CI_WRITE_ALL     .github/...      GITHUB_TOKEN 权限 write-all
[high    ] DEP_INDEX        requirements.txt --extra-index-url 指向 http 源
[medium  ] DOCKER_LATEST    Dockerfile       python:latest 且无 digest
```

---

## 4. 审计规则总览

| 类别 | 规则 | 风险 |
|---|---|---|
| 权重格式 | `.bin/.pt/.pth/.ckpt` | critical |
| 自定义代码 | `auto_map`、`modeling_*.py` | critical/high |
| 信任开关 | `trust_remote_code=True` | high |
| 依赖 | VCS/URL 依赖、`--extra-index-url`、未锁版本、无哈希 | critical/high/medium |
| 构建 | `setup.py` 存在或含命令执行 | high/critical |
| CI | `pull_request_target`、`write-all`、action 未固定 SHA、`curl|sh` | critical/high/medium |
| 容器 | `latest`、无 digest、root、`curl|sh`、`ADD http` | high/medium |
| 治理 | 无许可证、模型卡缺字段、无 provenance/签名 | medium/low |

---

## 5. ML-BOM 示例

```json
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "metadata": {
    "component": {
      "type": "machine-learning-model",
      "name": "risky-model-repo",
      "hashes": [{"alg": "SHA-256", "content": "..."}]
    }
  },
  "components": [
    {"type": "file", "name": "pytorch_model.bin", "hashes": [...]},
    {"type": "library", "name": "transformers>=4.30"}
  ]
}
```

生产建议：

- BOM 与模型一起签名（Sigstore/cosign），部署前校验；
- BOM 入库，发生供应链事件时用哈希反查受影响模型；
- 与 SBOM（依赖）分离：ML-BOM 描述模型/数据/代码，SBOM 描述软件依赖。

---

## 6. 思考题

1. 为什么“锁版本”还不够？`--hash` 防的是什么攻击？
2. `pull_request_target` 的正常用途是什么？如何安全地构建 PR 产物？
3. 模型仓库没有 `setup.py`，是否就没有构建期执行风险？还有哪些入口？
4. 设计一条“模型准入流水线”（至少 6 个 gate），并说明每个 gate 的失败处置。
5. 如果你的上游模型被撤下/篡改，如何用 ML-BOM 在 1 小时内定位所有受影响服务？

---

## 7. 局限

- 静态规则无法发现“语义后门”和“训练数据投毒”；
- 无法验证 model card 的真实性；
- 真实供应链安全还需要：签名验证、可复现构建、制品库准入、供应商审计、运行时监控。
