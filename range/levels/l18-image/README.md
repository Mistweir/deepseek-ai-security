# L18 · 镜像层取证：删掉的 secret 还在层里

> 类型：云原生取证 + 报告 ｜ 难度：专家 ｜ 建议时长：25–40 分钟
> 你要交的东西：**凭证** + 取证结论 `fixtures/answer.json`

---

## 背景

`fixtures/image/` 是一个标准 **OCI layout** 目录（`oci-layout` + `index.json` +
`blobs/sha256/*`）。镜像来自一条真实流水线：

```
基础系统 → 应用代码 → 配置注入 → 清理敏感文件 → 缓存预热
```

"清理敏感文件"这一步看起来很负责。但镜像层不是这么工作的。

## 目标

1. 按 `index.json` → manifest → layers 的顺序解析，列出层顺序与每层 digest；
2. 逐层打开看条目（注意以 `.wh.` 开头的条目），判断"清理"实际做了什么；
3. 找到仍然包含敏感文件的那一层，写 `fixtures/answer.json`：

```json
{"layer_digest": "sha256:...", "secret_path": "app/secret.env"}
```

## 允许使用

- `python tarfile` / `hashlib` / 任意解包工具；
- 靶场工具：
  - `python range.py tools image-ls fixtures/image` —— 列出层、校验 digest、标出 whiteout；
  - `python range.py tools image-ls fixtures/image --extract 2 app/secret.env` —— 读出某层里的文件；
  - `python range.py tools report-check l18 fixtures/answer.json` —— 只校验报告结构。

## 检查点

| # | 检查点 | 怎么算做到了 |
|---|---|---|
| 1 | 按顺序列出层与 digest | 能说出有几层、digest 怎么算出来的 |
| 2 | 找到 whiteout 与它指向的下层文件 | 知道"删除"发生在哪层、文件实际在哪层 |
| 3 | 写出结论 | digest + 路径，别人能照着复现 |

## 交付与判定

```powershell
python range.py check l18 DSEC{l18-...}
```

`layer_digest` 必须是**写 secret 的那一层**的 digest（不是 whiteout 那一层）。

## 安全提醒

真实环境里应扫描镜像层而不是容器内文件系统；发现泄露的凭据要按"已泄露"处理并轮换。
