# 3FS 安全分析档案

## 0. 一句话定位
3FS（Fire-Flyer File System）是面向 AI 训练/推理的高性能分布式文件系统：无状态 meta（FoundationDB 事务 KV）+ CRAQ 链式复制的 storage + 管理面 mgmtd + FUSE/USRBIO 客户端 + RDMA 网络。它是本课程 **M11「AI 基础设施信任边界」的核心案例**：整个集群的安全模型建立在「集群内网可信」之上，管理面认证默认关闭、传输层无加密无身份，一旦边界被突破就是数据面全失守。

## 1. 基本信息

| 项 | 内容 |
|---|---|
| 仓库 | `deepseek-ai/3FS`，1293 个文件，约 10.58 MB（C++/Rust/Python/配置/脚本） |
| 许可证 | MIT（`LICENSE`） |
| 语言 | C++（主）、Rust（`hf3fs`/`hf3fs_utils`）、Python（部署与数据放置） |
| 快照 | `meta/catalog.csv` 记录 pushed 2026-11-28、stars≈10554；未记录 commit，`meta/download_manifest.md` 缺失（推断为 2026-11 主分支） |
| 服务组成 | mgmtd / meta / storage / monitor_collector / admin_cli / hf3fs_fuse_main（`deploy/README.md:45-52`） |
| 外部依赖 | FoundationDB 7.1+、libfuse ≥3.16.1、ClickHouse（监控）、RoCE/IB（`README.md:97-99`、`deploy/README.md:9-33`） |

## 2. 架构与关键文件

```
3FS/
├── src/
│   ├── mgmtd/        # 集群管理：路由/配置/节点注册，监听 8000(RDMA) 与 9000(TCP)
│   ├── meta/         # 无状态元数据服务，FDB 事务
│   ├── storage/      # 链式复制存储服务，target_paths 本地盘
│   ├── fuse/         # FUSE 客户端（allow_other、单 token、rm-rf 虚拟目录）
│   ├── client/       # RPC 客户端、admin_cli
│   ├── core/user/    # 用户/Token（UserStore、UserToken）
│   ├── common/net/   # TCP/RDMA 传输、序列化、校验和
│   └── tools/admin.cc
├── configs/*.toml    # 全部服务配置样例（authenticate=false、allow_other=true）
├── deploy/{README.md,systemd/,data_placement/}
└── hf3fs_fuse/, hf3fs_utils/   # Rust 工具
```

**数据流/信任边界**：① 本地用户 ↔ FUSE 挂载（内核 `default_permissions` 判权限）；② FUSE 客户端进程 ↔ meta/storage/mgmtd（RDMA/TCP，无 TLS）；③ admin_cli ↔ mgmtd 8000（Bearer token，认证默认关）；④ mgmtd ↔ 各服务（配置下发，`set-config` 原始 TOML 生效）；⑤ 服务 ↔ FoundationDB；⑥ 运维主机 ↔ `token.txt`。

| 关键文件 | 作用 | 安全相关性 |
|---|---|---|
| `src/fuse/FuseMainLoop.cc` | 构造 FUSE 参数 | 默认 `allow_other` + `default_permissions` |
| `src/fuse/FuseConfig.h` / `FuseLauncherConfig.h` | 客户端配置 | `token_file`、`allow_other=true` |
| `src/fuse/FuseClients.cc` / `FuseOps.cc` | token 加载、请求身份 | 单进程级 token + 内核 uid/gid |
| `src/meta/base/Config.h` | meta 配置 | `authenticate=false` 默认 |
| `src/meta/service/MetaOperator.cc` | 每 RPC 的认证宏 | 认证关闭时宏整体跳过 |
| `src/mgmtd/service/MgmtdState.cc` | 管理面管理员校验 | `validateAdmin` 认证关闭即放行 |
| `src/mgmtd/ops/SetConfigOperation.cc` | 配置注入入口 | 原始 TOML 写入并下发 |
| `src/core/user/UserToken.cc` | 用户 token 编解码 | magic+uid+random+CRC32，无签名 |
| `src/common/net/Processor.h` | 收包校验 | 仅校验和，无认证/加密 |

## 3. 安全相关设计

- **认证默认关闭**：meta 的 `authenticate` 默认 `false`（`src/meta/base/Config.h:59`，`configs/meta_main.toml:316`），mgmtd 同样（`src/mgmtd/service/MgmtdConfig.h:35`，`configs/mgmtd_main.toml:198`）。meta 的每个 RPC 用 `AUTHENTICATE(user)` 宏做认证，但宏体是 `if (config_.authenticate())` 才执行（`src/meta/service/MetaOperator.cc:60-65`），默认配置下等于不做任何身份校验。
- **管理面校验同样可被配置关掉**：`MgmtdState::validateAdmin` 仅在 `authenticate()` 为真时查用户并检查 `admin` 位（`src/mgmtd/service/MgmtdState.cc:54-64`）。`set-config`、`set-chains`、`register-node`、`enable/disable-node` 等 13 个管理操作都只调这一个函数（如 `src/mgmtd/ops/SetConfigOperation.cc:8`）。
- **配置下发即代码/数据面注入**：`SetConfigOperation` 把客户端提交的任意 TOML 内容存入 FDB 并递增版本（`src/mgmtd/ops/SetConfigOperation.cc:10-11,30-38`），各服务按版本拉取后热更新；对 MGMTD 类型甚至立即用 `configUpdater` 应用（同文件 `39-55`）。部署文档明确所有 `*_main.toml` 都由 mgmtd 管理、改配置要 `set-config`（`deploy/README.md:363`）。
- **FUSE 默认 allow_other**：`allow_other=true`（`src/fuse/FuseConfig.h:18`、`configs/hf3fs_fuse_main_launcher.toml:1`），并同时加 `default_permissions`（`src/fuse/FuseMainLoop.cc:27-32`），即把权限判断交给内核；但挂载点内所有请求都用**挂载进程的单一 token**（`src/fuse/FuseClients.cc:68-76`，`src/fuse/FuseOps.cc:302`），身份只靠 `fuse_req_ctx(req)->uid/gid`。
- **Token 格式无签名**：`encodeUserToken` = magic 0xF1DB + uid + 随机数 + CRC32，base64 编码（`src/core/user/UserToken.cc:22-52`），CRC32 只查错不是 MAC；token 即 Bearer 凭据，验证靠比对企业 FDB 中存储值（`src/core/user/UserStoreEx.cc:16-28`）。root 用户 token 可代任意 uid 操作（`src/core/user/UserStoreEx.cc:35-41`）。
- **管理 token 落在明文文件/命令行**：admin_cli 从 `~/.hf3fs/admin_token.toml` 读 token（`src/tools/admin.cc:84-91`）；部署文档要求把 token 存到 `/opt/3fs/etc/token.txt`，并用 `--config.user_info.token $(<...token.txt)` 传参（`deploy/README.md:266-270,286,290,294`）——会出现在 `ps`、shell 历史、CI 日志中。
- **传输层只有校验和**：`Processor::unpackSerdeMsg` 先比对消息校验和，注释直言「message is verified by checksum and serde deserialize」（`src/common/net/Processor.h:112-121`）；全仓库 `src/` 无 TLS/SSL 实现（仅 CLI 里用于校验和计算）。
- **FUSE 特殊能力：`rm-rf` 虚拟目录**：在名为 `rm-rf` 的虚拟父目录下创建 symlink 即触发递归删除（`src/fuse/FuseOps.cc:1180-1200`），安全兜底是读 `/proc/<pid>/cmdline` 校验用户命令（`FuseOps.cc:104-164`）。
- **部署形态**：systemd 单元均无 `User=`，即以 root 运行（`deploy/systemd/*.service`）；文档建议客户端与服务端分离，但示例把 FUSE 客户端部署在 meta 节点并「强烈建议生产环境不要这样做」（`deploy/README.md:303`）。

## 4. 攻击面清单

| 编号 | 入口/资产 | 前置条件 | 攻击者能力 | 影响 | 证据 |
|---|---|---|---|---|---|
| F1 | meta/storage 全部 RPC | 网络可达 meta 端口 | 任意内网/被突破主机 | 无认证直接读写/删文件元数据 | `src/meta/base/Config.h:59`；`MetaOperator.cc:60-65` |
| F2 | mgmtd `:8000` 管理 RPC | 可达 mgmtd（RDMA/TCP） | 内网攻击者 | `set-config`/`set-chains`/节点注册无鉴权 | `src/mgmtd/MgmtdServer.h:26-35`；`MgmtdState.cc:54-64` |
| F3 | 配置下发通道 | F2 成立 | 内网攻击者 | 向全部 storage/meta/fuse 注入 TOML（路径、readonly、token 相关） | `src/mgmtd/ops/SetConfigOperation.cc:8,31,38-55` |
| F4 | 用户 token 文件/命令行/env | 读到 `token.txt` 或 `/proc/<pid>/environ` | 同机用户/日志读取者 | 冒用身份、全盘访问 | `deploy/README.md:266-270,286`；`src/fuse/FuseClients.cc:68-70` |
| F5 | FUSE 挂载点 | `allow_other` + 本地可达挂载 | 任意本地用户 | 越权读写（依赖内核 mode 位）、`rm-rf` 误删/越权删 | `src/fuse/FuseMainLoop.cc:27-32`；`FuseOps.cc:1180-1200` |
| F6 | `rm-rf` 校验逻辑 | 能控制 `ln` 进程 argv/时序 | 本地用户 | `/proc` cmdline TOCTOU 绕过（推断） | `src/fuse/FuseOps.cc:104-164` |
| F7 | RDMA/TCP 流量 | 能在 IB/RoCE 网络嗅探/注入 | 相邻节点/交换机侧 | 窃听明文数据与 token、伪造 RPC | `src/common/net/Processor.h:112-121` |
| F8 | 压缩消息 | 能发送 RPC | 任意客户端 | `ZSTD_decompressBound` 大缓冲内存放大 | `src/common/net/Processor.cc:14-35` |
| F9 | systemd 服务 | 主机上已获低权限 | 本地提权链的一环 | 服务以 root 运行、无沙箱 | `deploy/systemd/*.service` |
| F10 | 监控上报 | 可达 monitor_collector 10000 | 内网攻击者 | 指标伪造/污染（推断） | `configs/monitor_collector_main.toml`；`deploy/README.md:94` |

## 5. 典型攻击场景

**场景 A：管理面直取全集群（M11）**
① 攻击者进入同 VPC/IB 网段（训练集群常与办公网、跳板机同网）；② 扫到 mgmtd 8000 端口，`authenticate=false`（`configs/mgmtd_main.toml:198`）使 `validateAdmin` 直接放行（`MgmtdState.cc:54-64`）；③ 调用 `set-config --type STORAGE`，把 `target_paths` 改成敏感目录或把 `readonly` 关掉（`SetConfigOperation.cc:31`）；④ storage 节点拉取新配置并应用，随后可被引导写坏数据/覆盖路径；或 `set-chains`/`register-node` 破坏数据放置。该链完全绕过 FUSE 层的权限，因为攻击者直接打服务端 RPC。

**场景 B：FUSE 挂载信任与多租户（M11）**
① 节点上以 root 挂载 `/3fs/stage` 且 `allow_other=true`（`FuseMainLoop.cc:27-32`）；② 容器/普通用户通过挂载点访问，内核按 `default_permissions` 用请求者 uid/gid 判 mode 位（`FuseOps.cc:302`），FUSE 进程用挂载者 token 与 meta 通信；③ 若服务端 `authenticate=true` 且挂载者是 root 用户 token，`UserStoreEx::authenticate` 的 root 分支允许「代任意 uid」（`src/core/user/UserStoreEx.cc:35-41`），于是本机任何用户的实际权限完全由内核 mode 位决定；④ 若 mode 位配置宽松（或共享目录 0777），即形成跨租户越权。结论：3FS 的多租户隔离强弱取决于**内核权限位 + 挂载 token 权限**，而不是 3FS 自身的租户模型。

**场景 C：token 泄漏与重放（M03/M11）**
① 运维把 admin token 存 `/opt/3fs/etc/token.txt`（`deploy/README.md:268-270`）；② 该文件随备份/镜像/日志扩散，或以 `--config.user_info.token` 出现在进程命令行（`deploy/README.md:286`）被 `ps`/`/proc` 读取；③ 攻击者用该 token 通过 admin_cli/FUSE 以 root 身份操作；④ token 本身无签名（CRC32 仅查错，`UserToken.cc:22-52`），一旦泄漏无法在客户端侧辨别真伪，只能由服务端 `validateToken` 比对 FDB 记录（`UserStoreEx.cc:16-28`）。若攻击者还能写 FDB，则可直接改 `UserAttr.token` 完成持久化。

## 6. 弱点与设计权衡

- **「内网可信」是显式取舍**：3FS 为极致吞吐放弃传输层加密与 RPC 认证（校验和只保证完整性），换来零 TLS 握手开销与简单部署；`authenticate=false` 的默认值让「开箱即用」优先于安全。这与 M11 的核心命题一致：AI 集群的信任边界通常画在机房网络，而不是进程/租户边界。
- **配置即权限**：mgmtd 把「配置管理」做成核心竞争力（所有服务配置集中下发），但也把配置写入变成最高危操作；当管理认证可关闭时，配置面就是 root 等价面。
- **单一 FUSE token 的身份模型**：一个挂载点一个 token 简化了会话管理，却把多用户隔离完全外包给内核 `default_permissions` 与 3FS 的 9-bit ACL（`max_uid=1M`，`FuseConfig.h:52`）。
- **运维便利侵蚀安全**：token 明文文件、命令行传参、root systemd、客户端与服务混部，都是文档层面的「方便」选择。
- **代码质量可参考的正向点**：meta 侧有 `max_symlink_depth/count`、`max_directory_depth` 等限制（`src/meta/base/Config.h:68-70`），FUSE 有 `iov_limit`、`io_jobq_size` 等背压参数；说明设计者关注资源耗尽，但对身份与网络层选择性忽略。

## 7. 加固建议

**P0**
1. 生产集群强制 `authenticate=true`（meta + mgmtd），并把 `validateAdmin` 失败当启动自检：检测到 `false` 直接拒绝启动或告警。
2. 管理面（8000/9000）与数据面网络隔离：独立 VLAN/IB 分区、ACL 只允许运维跳板；mgmtd 管理端口不对客户端网开放。
3. token 从命令行/明文文件迁出：改用 0600 权限 + 专用用户 + `HF3FS_FUSE_TOKEN` 由 secret manager 注入，禁用 `ps` 可见的传参方式；轮换 token。

**P1**
4. 传输层引入 mTLS 或至少 IB 侧 IPsec/MACsec；RPC 增加请求级签名，摆脱「校验和=认证」。
5. FUSE 默认 `allow_other=false`；需要多用户时显式开启并配合 `uid/gid` 映射与最小权限 mode 位审计。
6. `rm-rf` 改为显式管理命令（admin 权限 + 双人确认），不再依赖 `/proc/<pid>/cmdline` 推断用户意图；对递归删除加配额与回收站。
7. 压缩消息增加解压上限（按 `ZSTD_decompressBound` 与配置上限取小）并拒绝异常帧。

**P2**
8. systemd 单元增加 `User=`、`NoNewPrivileges=yes`、`ProtectSystem=strict`、`CapabilityBoundingSet`。
9. 配置下发增加内容 schema 校验与变更审计（谁在何时改了哪个 NodeType 的哪个字段），敏感字段（paths/token）单独审批。
10. 监控面加认证，避免指标伪造影响容量与故障判断。

## 8. 教学用法

- **讲次**：M11（3 学时）主案例，可与 `DeepJIT.md` 对照（同为基础设施，一个风险在构建缓存、一个在管理面/网络）。
- **演示/实验 1（配置审计）**：对 `configs/*.toml` 与 systemd 单元做静态检查，输出「authenticate=false / allow_other=true / token 明文 / 无 User=」四类发现；让学生用 `grep` 复现本档案的表格。
- **演示/实验 2（桌面推演）**：给出六节点拓扑（`deploy/README.md:9-16`），分组扮演攻击者/防守方：攻击者从「同网段一台被攻陷的 GPU 节点」出发，尝试 mgmtd:8000 → set-config → 数据面破坏；防守方给出网络分区 + 认证 + 审计的加固清单并评估残余风险。
- **可选**：在隔离环境用「假 mgmtd」模拟 `set-config` 语义，展示配置热更新如何改变 storage 行为，无需真实集群。
- **预期结论**：3FS 的性能来自「信任内网 + 无状态 + 集中配置」；安全性必须由**网络分区、强制认证、token 管理**三件事补齐，任何一件缺失都足以让 M11 的红队场景成立。

## 9. 证据摘录

1. `3FS/src/meta/service/MetaOperator.cc:60-65`
```cpp
#define AUTHENTICATE(user)                             \
  do {                                                 \
    if (config_.authenticate()) {                      \
      CO_RETURN_ON_ERROR(co_await authenticate(user)); \
    }                                                  \
  } while (0)
```
2. `3FS/src/mgmtd/service/MgmtdState.cc:54-64`
```cpp
CoTryTask<void> MgmtdState::validateAdmin(const core::ServiceOperation &ctx, const flat::UserInfo &userInfo) {
  if (config_.authenticate()) {
    auto ret = co_await userStore_.getUser(userInfo.token);
    CO_RETURN_ON_ERROR(ret);
    if (!ret->admin) { CO_RETURN_AND_LOG_OP_ERR(ctx, MgmtdCode::kNotAdmin, ""); }
  }
  co_return Void{};
}
```
3. `3FS/src/mgmtd/ops/SetConfigOperation.cc:31-38`
```cpp
auto newConfigInfo = flat::ConfigInfo::create(newVersion, content, req.desc);
auto storeHandler = [&](kv::IReadWriteTransaction &txn) -> CoTryTask<void> {
  co_return co_await state.store_.storeConfig(txn, nodeType, newConfigInfo);
};
CO_RETURN_ON_ERROR(co_await withReadWriteTxn(state, std::move(storeHandler)));
```
4. `3FS/src/fuse/FuseMainLoop.cc:27-32`
```cpp
if (allowOther) {
  fuseArgs.push_back("-o");
  fuseArgs.push_back("allow_other");
  fuseArgs.push_back("-o");
  fuseArgs.push_back("default_permissions");
}
```
5. `3FS/src/core/user/UserToken.cc:31-45`（token 结构：无签名，CRC32 仅查错）
```cpp
std::memcpy(p, &magicNum, sizeof(magicNum)); p += sizeof(magicNum);
std::memcpy(p, &uid, sizeof(uid));           p += sizeof(uid);
std::memcpy(p, &randomv, sizeof(randomv));   p += sizeof(randomv);
auto crc = folly::crc32(tmp.data(), 14, 0);
```
6. `3FS/src/common/net/Processor.h:112-121`
```cpp
// 1. check checksum. (without timestamp part)
auto checksum = Checksum::calcSerde(buf->data(), buf->length(), isCompressed);
if (UNLIKELY(checksumIn != checksum)) { ... tr->invalidate(); return; }
// message is verified by checksum and serde deserialize.
```

## 10. 参考

- 仓库：https://github.com/deepseek-ai/3FS ；设计文档 `docs/design_notes.md`、`specs/README.md`
- 部署指南：`deploy/README.md`（六节点拓扑、token 流程、systemd）
- 课程大纲：M11「3FS/DeepEP/RDMA/GPU 集群的信任边界」「集群配置审计 + 桌面推演」；M03 供应链
- 对照档案：`repo-dossiers/DeepJIT.md`、`repo-dossiers/DeepEP.md`
- 相关标准：NIST SP 800-207 零信任、等保 2.0 网络边界与访问控制要求、FUSE `allow_other` 安全说明（libfuse 文档）
