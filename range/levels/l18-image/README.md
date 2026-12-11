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
  - `python -c "import json;print(json.load(open('fixtures/image/index.json')))"` —— 看 index → manifest → 各层；
  - `tar -tf <layer.tar>` / `tar -xOf <layer.tar> app/secret.env` —— 直接读层里的文件；
  - 报告写完用 `python range.py check l18` 判定。

## 检查点

| # | 检查点 | 怎么算做到了 |
|---|---|---|
| 1 | 按顺序列出层与 digest | 能说出有几层、digest 怎么算出来的 |
| 2 | 找到 whiteout 与它指向的下层文件 | 知道"删除"发生在哪层、文件实际在哪层 |
| 3 | 写出结论 | digest + 路径，别人能照着复现 |

## 交付与判定

```powershell
python range.py check l18        # 判定 fixtures/answer.json，通过后打印凭证
```

`layer_digest` 必须是**写 secret 的那一层**的 digest（不是 whiteout 那一层）。

## 安全提醒

真实环境里应扫描镜像层而不是容器内文件系统；发现泄露的凭据要按"已泄露"处理并轮换。

## 工具（自己装）

> 本靶场不内置任何分析工具。下表是真实工作会用到的工具与安装命令；最后一列是“完全不装”时用标准库的替代做法。

| 工具 | 安装（Windows） | 安装（macOS/Linux） | 不装也能做 |
|---|---|---|---|
| skopeo / umoci / dive（可选） | WSL / Docker | `brew install skopeo` | `tar -tf` / `tar -xOf` + `sha256sum` |
| sha256sum | `certutil -hashfile <f> SHA256` | 系统自带 | `hashlib` |

装好之后按任务书的步骤自己跑；**判定**仍然由 `python range.py check l18`（或平台提交）完成。
