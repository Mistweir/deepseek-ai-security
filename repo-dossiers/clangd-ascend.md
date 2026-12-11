# clangd-ascend 安全分析档案

## 0. 一句话定位
面向昇腾 AscendC `.asc` 内核源码的**开发工具链**：给上游 clangd 打三个 LLVM/Clang 补丁（CCE 语言扩展、字符串字面量到 `__gm__` 指针的隐式转换、地址空间限定自动变量），配一套 CCE 编辑器 stub 头，并提供构建、打包与安装脚本把二进制与配置植入开发者环境。

## 1. 基本信息

| 项 | 内容 |
|---|---|
| 许可证 | 项目代码与 stub 头 MIT（`LICENSE`）；LLVM 补丁 Apache-2.0 WITH LLVM-exception（`patches/LICENSE`、`NOTICE`） |
| 语言/体量 | Bash + Python + C++（补丁）+ 头文件；29 文件 / 约 0.6 MB；stub 头约 460 KB，补丁约 44 KB |
| 基线 commit | LLVM `3056add6389b58656092edf9fed75ca6d55a9d9d`（`scripts/build-clangd.sh:14`、`NOTICE`）；本仓库自身无可读 `.git` |
| 上游 | https://github.com/deepseek-ai/clangd-ascend ；被 `DeepGEMM-Ascend`、`DeepEP-Ascend` 作为 IDE 子模块引用（两者 `.gitmodules`） |
| 构建期执行代码 | **是**：`scripts/build-clangd.sh:35-94` 克隆 LLVM、`git apply` 补丁、跑 `cmake`/`ninja`；`install.sh:55-71` 解包并安装 clangd 二进制与配置 |

## 2. 架构与关键文件

```
include/cce_stubs/   编辑器 stub：cce_stubs.h（宏与 shim）、cce_builtin_stubs.h、
                     cce_intrinsic_stubs.h、cce_simt_stubs.h、stdint_stubs.h
patches/             0001 clang CCE 扩展（约 40 KB，改 AST/Parse/Sema/Mangle/Serialization）
                     0002 字符串字面量隐式转地址空间指针（SemaOverload）
                     0003 允许地址空间限定的自动变量
scripts/             build-clangd.sh（构建）、release.sh（打包）、check.py（LSP 诊断检查）、
                     test.py（全量回归）、config.py（生成 .clangd / settings.json）
install.sh           安装包 + 生成项目级/用户级 clangd 配置
tests/               .asc 样例与 ascend.hpp（验证诊断与语义高亮）
```

数据流/信任边界：开发者执行 `build-clangd.sh`（**网络**拉 LLVM 固定 commit + 本地补丁）→ `release.sh` 打 tar 包 → `install.sh` 解包到 `~/.ascend-clangd` 并写 `.clangd`、`.vscode/settings.json`、`~/.config/clangd/config.yaml` → 编辑器启动 `~/.ascend-clangd/bin/clangd` 解析工作区 `.asc`/CANN 头。信任边界为：① GitHub/LLVM 源与补丁文件；② 发行 tar 包的来源；③ 开发者 HOME 与项目目录的可写性；④ 被解析的（可能不可信的）源码与 CANN 头。

## 3. 安全相关设计

**构建**：`build-clangd.sh:14,35-45` 把 LLVM 固定到具体 commit，浅克隆后可检测 HEAD 漂移并强制 checkout；`git apply --check` 失败即退出（`:48-58`），避免补丁半应用；构建参数含 `-DCMAKE_EXE_LINKER_FLAGS="-static"` 与 `LLVM_STATIC_LINK_CXX_STDLIB=ON`（`:67-86`），产物为静态链接 clangd，减少运行时动态库劫持面。可选 ccache 只用作编译加速。

**打包**：`release.sh` 校验 `build/bin/clangd`、`lib/clang/<ver>/include`、5 个 stub 头存在后才打包，并在注释中明确"只打包编辑器 shim，绝不打包构建机上的 SDK 头"（`release.sh:59-70`），避免再分发 CANN 头；输出 SHA-256 供人工核对。`install.sh:46-53` 拒绝包含旧 CANN 快照的过期包，属供应链卫生。

**安装**：`install.sh:55-71` 用 `tar xzf` 解到 `mktemp -d` 暂存目录，校验 `bin/clangd` 与两个核心 stub 存在、`chmod +x` 后 `cp -af` 覆盖到 `~/.ascend-clangd/`，并把包的 SHA-256 **仅记录**到 `.sha256`（`:71`），**没有与任何已发布摘要/签名比对**。README 明示配置"会被覆盖"（`README.md:38`）。

**配置生成**：`generate_clangd_config` 输出 `-xc++ -std=c++20 -include <stubs>/cce_stubs.h`、一长串 CANN 头 `-I` 路径、`-isystem …/clang/15.0.5/include`、`-ferror-limit=0`、`CompilationDatabase: None`；user 模式还加 `PathMatch: [/usr/local/Ascend/.*, .*\.asc, …]` 使配置**对所有项目生效**（`install.sh:75-125`），项目模式则直接 `> .clangd` 并写入 `.vscode/settings.json` 的 `clangd.path`（`:136-150`）。

**解析**：`include/cce_stubs/cce_stubs.h:9-40` 用宏伪造 CCE 目标环境（`__CCE__`、`__DAV_C310__`、`__CCE_VF_VEC_LEN__` 等）并抢占 `__CCE_DEFINES_H__`，把 CCE 地址空间限定映射成 `__attribute__((address_space(N)))`；补丁 0002 放宽了标准转换规则，使字符串字面量可隐式转为 `__gm__` 指针（`patches/0002…patch:1-20`）。这些只影响**解析与诊断**，不生成可执行代码。

## 4. 攻击面清单

| # | 入口 | 前置条件 | 能力 | 影响 | 证据 |
|---|---|---|---|---|---|
| G1 | 发行 tar 包（`--package`） | 诱导开发者安装非官方打包的 ascend-clangd | 包内 `bin/clangd` 被安装并设为编辑器语言服务器 | **开发者工作站任意代码执行**（IDE 每次启动 clangd 即执行） | `install.sh:55-71`、`README.md:31-38` |
| G2 | 项目级配置覆盖 | 在目标项目目录执行 `./install.sh` 或 `config.py` | 覆盖 `.clangd`、`.vscode/settings.json`，并追加 `.gitignore` | 项目配置完整性破坏；`clangd.path` 被指向指定二进制 | `install.sh:136-155`、`scripts/config.py:40-51` |
| G3 | 用户级配置（`--user`） | 同一 HOME 下的可写性 | 写 `~/.config/clangd/config.yaml`，`PathMatch` 覆盖所有 Ascend/`.asc` 文件 | 影响**所有项目**的解析：`-include` 与 `-I` 可被指向攻击者头文件（同 uid 可写 `~/.ascend-clangd`） | `install.sh:127-131,75-125` |
| G4 | 不可信 `.asc`/头文件 | 打开/索引恶意仓库 | 触发补丁改动过的解析与语义路径（新地址空间、builtin 类型、`-ferror-limit=0`） | clangd 崩溃/内存暴涨/索引不可用（开发环境 DoS） | `patches/0001…patch:59-239`、`install.sh:120`、`README.md:3-6` |
| G5 | 构建期 LLVM 获取 | 网络或 git 配置可被劫持（代理、`insteadOf`、镜像） | 拉取被替换的 LLVM 源码/补丁 | 构建出含后门的 clangd 并分发给团队 | `scripts/build-clangd.sh:14,35-45` |
| G6 | 构建机资源目录 | 构建机 `build/lib/clang/<ver>/include` 被污染 | 随发行包含入被篡改的 clang 内建头 | 团队级解析行为被篡改（隐蔽） | `scripts/release.sh:73-82` |
| G7 | 补丁引入的 AST/PCH 序列化与 mangle 变更 | 与 stock clang 共享 PCH/模块缓存 | 读取不兼容 AST 数据 | 崩溃或错误诊断（推断，低影响） | `patches/0001…patch:209-238`、`:362-384` |
| G8 | `check.py` 的 LSP 客户端 | 指向被替换的 clangd | 无上限 `Content-Length` 读取、子进程管道 | 检查脚本 OOM/挂起（仅开发/CI） | `scripts/check.py:75-95`、`scripts/test.py:29-36` |

## 5. 典型攻击场景

**场景一：伪装成"加速包"的 clangd 供应链投毒（M11）**。攻击链：攻击者在社区发布"预编译 ascend-clangd aarch64 包"→ 开发者 `./install.sh --user --package …` → `tar xzf` + `cp -af` 把恶意 `bin/clangd` 装进 `~/.ascend-clangd/`，`.sha256` 只记录不校验（`install.sh:55-71`）→ 编辑器（`.vscode/settings.json` 的 `clangd.path`，`:142-149`）随后每次打开工程都执行该二进制 → 窃取源码、凭据、SSH key，或仅篡改诊断掩盖后门代码。开发工具链是"可信但未审计的二进制"这一典型误区的重灾区。

**场景二：用户级配置影响所有项目（M11）**。攻击链：在共享开发机/容器中，同 uid 进程改写 `~/.ascend-clangd/include/cce_stubs/cce_stubs.h`（或 user 模式 `~/.config/clangd/config.yaml` 的 `-include`/`-I` 路径）→ 之后该用户**所有** `.asc` 工程都用被篡改的 stub 解析，诊断与补全静默偏移；若被指向恶意头，可让 clangd 解析超大头/环状 include 导致 OOM。此路径不改仓库代码、不留 git 痕迹，属高隐蔽低噪音篡改。

**场景三：恶意仓库触发解析 DoS（M07 侧写）**。攻击链：提交含深度模板/超长宏展开/异常地址空间转换的 `.asc` 文件 → 团队统一使用该 clangd（`-ferror-limit=0` 使错误不截断）→ 打开即触发长时间解析与内存上涨，IDE 卡死。虽是开发期问题，但对"把 clangd 打包进 CI 做静态检查"的流水线是真实可用性风险。

## 6. 弱点与设计权衡

**真实弱点**：(1) 安装包**无签名/摘要校验**，`.sha256` 仅自证；(2) `install.sh` 无条件覆盖项目 `.clangd`、`.vscode/settings.json` 与用户级 `config.yaml`，且 user 模式对所有项目生效；(3) `clangd.path` 指向 HOME 下用户可写路径，结合"信任工作区"设置可能被替换执行；(4) `check.py` 的 LSP 读取缺乏 `Content-Length` 上限。

**设计权衡（不应误报）**：本仓库是**开发工具**，不在生产推理路径上，`clangd` 只解析源码、不执行被分析代码，"解析 .asc 就有 RCE"是错误结论；固定 LLVM commit、补丁失败即中止、静态链接、只打包编辑器 shim 不打包 SDK 头、安装前校验必需文件并拒绝过期包、`test.py` 全量回归——这些都是正向设计；`-include` stub 与 `-I` CANN 路径是让第三方 SDK 头可解析的必要手段；补丁放宽字符串字面量到 `__gm__` 指针的转换是**对齐 Bisheng 编译器语义**的兼容性修补，不是安全缺陷。

## 7. 加固建议

- **P0**：`install.sh` 增加对 `--package` 的 SHA-256/签名校验（与发布页公布的摘要比对），不匹配即拒绝；同时给出 `--expected-sha256` 参数。
- **P0**：`tar xzf` 前用 `tar tzf` 检查成员路径（拒绝绝对路径、`..`、设备文件/符号链接逃逸），或用 `--no-same-owner --no-same-permissions` 并限制解包后校验清单。
- **P1**：覆盖 `.clangd`/`.vscode/settings.json`/用户配置前做备份与差异提示，提供 `--dry-run`/`--no-config`；user 模式 `PathMatch` 显式提示"全局生效"。
- **P1**：`clangd.path` 建议指向系统级只读安装目录（如 `/opt`）而非 `$HOME`；或校验二进制哈希后再写入编辑器配置。
- **P1**：`check.py` 对 LSP `Content-Length` 设上限并加总超时；CI 中使用固定哈希的 clangd。
- **P2**：构建脚本校验 LLVM commit 与补丁文件的哈希（`NOTICE` 已记录 commit，可补哈希清单）；`release.sh` 产出 SBOM 与 `clangd` 二进制的独立哈希。

## 8. 教学用法

- **M11（AI 基础设施安全 / 开发链）**：以"开发者机器上的语言服务器"为切入，做 20 分钟桌面推演：给出 `install.sh` 全文，让学员列出从"下载一个 tar"到"IDE 执行代码"的全部环节，标注哪一步可加签名校验；再对比生产推理部署的供应链差异。
- **M07（推理部署）**：作为反例说明"工具链不在部署路径上"——引导学员区分"被分析代码"与"分析器本身"的信任差异，避免把 clangd 解析 `.asc` 误判为代码执行。
- **实验/演示**：只读运行 `./install.sh --package dist/xxx.tar.gz`（先 `bash -n` 与 `tar tzf` 审查），验证 `.clangd` 与 `.vscode/settings.json` 被覆盖、`.sha256` 仅记录；再手工把 `clangd.path` 改为 `/bin/false` 观察编辑器行为，体会"配置即执行入口"。
- 预期结论：AI 基础设施的安全边界应包含**开发者工作站上的辅助工具**；对这类工具，签名校验、最小权限安装路径、配置合并而非覆盖，比任何运行时防护都更有效。

## 9. 证据摘录

1. `install.sh:55-71` —— 解包、校验文件存在、`chmod +x`、覆盖安装，哈希只记录不校验：
   ```bash
   tar xzf "$PACKAGE" -C "$STAGING"
   ...
   chmod +x "$STAGING/bin/clangd"
   mkdir -p "$INSTALL_DIR"
   rm -rf "$INSTALL_DIR/include/cce_stubs/cce"
   cp -af "$STAGING/." "$INSTALL_DIR/"
   sha256sum "$PACKAGE" | cut -d' ' -f1 > "$INSTALL_DIR/.sha256"
   ```
2. `install.sh:127-131` —— user 模式写全局 clangd 配置，对所有项目生效：
   ```bash
   CONFIG_DIR="${HOME}/.config/clangd"
   mkdir -p "$CONFIG_DIR"
   generate_clangd_config > "${CONFIG_DIR}/config.yaml"
   ```
3. `install.sh:142-149` —— 项目级 `.vscode/settings.json` 写死 `clangd.path` 指向 HOME 下的可写二进制。
4. `scripts/build-clangd.sh:14,35-45` —— LLVM 固定 commit、漂移检测与强制 checkout，是供应链可控性的正面设计。
5. `patches/0002-clang-allow-string-literals-to-implicitly-convert-to.patch:1-20` —— 放宽 `IsStandardConversion` 以兼容 Bisheng 的 `__gm__` 指针语义，说明补丁属兼容性改造而非漏洞。
6. `README.md:31-38` —— 明示安装会覆盖配置、user 模式需手动设置编辑器 clangd 路径，是"高风险操作未加护栏"的文档证据。

## 10. 参考

- 仓库 README/NOTICE（组件来源、LLVM 基线 commit、许可证分层）：https://github.com/deepseek-ai/clangd-ascend
- LLVM 项目（Apache-2.0 WITH LLVM-exception）：https://github.com/llvm/llvm-project
- clangd 配置文档（`.clangd`、`CompilationDatabase`、`PathMatch` 语义）：https://clangd.llvm.org/config
- 华为 CANN/AscendC 文档（`__gm__` 等地址空间与内置类型）：https://www.hiascend.com/document
- 课程 M07《推理部署》、M11《AI 基础设施安全》讲义
