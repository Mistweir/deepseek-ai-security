# deepseek-recipe 安全分析档案

## 0. 一句话定位
deepseek-recipe 是 DeepSeek 官方的 Rust 协议转换库（+ Python 绑定）：把 OpenAI Chat Completions / Responses 与 Anthropic Messages 请求统一转成内部 Conversation，渲染成 DeepSeek V4/V4.1 prompt 并编码，再把推理输出解析回对应协议。它是课程 **M07「推理与部署服务安全」与 M10「Agent 与工具链安全」的优质案例**：请求解析、工具 schema 校验、图片抓取（SSRF）、流式解析、错误回显都集中在一个可逐行审计的小库里。

## 1. 基本信息

| 项 | 内容 |
|---|---|
| 仓库 | `deepseek-ai/deepseek-recipe`，139 个文件，约 13.27 MB（含 tokenizer 资产与静态资源） |
| 许可证 | MIT（`LICENSE`；`README.md:158-162`） |
| 语言 | Rust（6 个 crate）+ Python（pybind11 绑定）+ 两个示例服务 |
| 快照 | `meta/catalog.csv` 记录 pushed 2026-10-19；未记录 commit，`meta/download_manifest.md` 缺失（推断为 2026-10 主分支） |
| 包组成 | `deepseek-recipe`（协议）、`-core`（类型）、`-encoding`（V4/V4.1 prompt）、`-image`（抓取/预处理）、`-macros`、`-python`（`README.md:144-156`） |
| 示例 | `server-rs`（Axum + mock 推理）、`server-py`（FastAPI + mock 推理）、`encoding-decoding-demo`（`README.md:154-156`） |

## 2. 架构与关键文件

```
deepseek-recipe/
├── deepseek-recipe/src/
│   ├── protocol/{openai,anthropic}/*/{schema,convert}.rs   # 三套协议 schema 与转换
│   ├── protocol/{json_schema,validation,image,tool_call_id,output_constraint}.rs
│   ├── stream/{processor,output_parser,decoder}.rs          # 流式输出解析
│   ├── request/、response.rs、error_response.rs
├── deepseek-recipe-core/src/{prompt,conversation,messages,multimodal,tools}.rs
├── deepseek-recipe-image/src/{fetcher,resolver,opencv,limits}.rs
├── deepseek-recipe-python/src/{request,response,conversation}.rs  # PyO3 绑定
├── server-rs/src/{main,lib}.rs；server-py/main.py
└── docs/{streaming,tokenizer,development}.md
```

**数据流/信任边界**：HTTP body（不可信 JSON）→ serde 反序列化 → `convert()` 校验 + 工具/schema 归一化 → Conversation → 渲染为 `Prompt`（区分「显式特殊 token」与「纯文本」）→ 图片解析（URL/data URL → 下载 → OpenCV 预处理）→ 推理后端 → 流式 chunk → `StreamProcessor`/输出解析 → 协议 SSE/JSON。边界：① 客户端 JSON；② 工具定义/JSON Schema（客户端可控）；③ 外部图片 URL（出站请求）；④ 模型输出（不可信，可被 prompt 注入影响）；⑤ 错误信息回显。

| 关键文件 | 作用 | 安全相关性 |
|---|---|---|
| `deepseek-recipe/src/request/mod.rs` | `ConversionOptions`、错误类型 | 请求级安全开关（模型别名、token 上限） |
| `protocol/validation.rs` | 参数/工具名/stop 校验 | 输入约束边界 |
| `protocol/json_schema.rs` | strict schema 归一化 + 校验 | 工具参数约束、`$ref`/`$defs` 处理 |
| `protocol/image.rs` + `-image/*` | 图片输入、URL 抓取、OpenCV | SSRF、解压炸弹、大小限制 |
| `stream/output_parser.rs`、`stream/processor.rs` | 解析模型输出中的 tool call/JSON | 输出侧注入与缓冲 |
| `error_response.rs` | 错误体构造 | 信息泄露面 |
| `server-rs`、`server-py` | 参考部署 | body 限制、抓取策略的实际配置 |

## 3. 安全相关设计

- **正向设计：严格 JSON Schema 归一化**。strict 模式下把每个 object 的属性全部填进 `required` 并强制 `additionalProperties=false`（`protocol/json_schema.rs:158-252`），并要求 `required` 与属性集合一致（`:212-239`），从结构上收窄模型可生成的参数空间。
- **正向设计：schema 校验禁用远程引用**。`validate_schema` 使用 `jsonschema::options().offline().build()`（`protocol/json_schema.rs:255-266`），阻断 `$ref` 指向远程 URL 的取数行为（SSRF/信息泄露的一条常见路径）。
- **正向设计：prompt 特殊 token 与用户文本分离**。`Prompt` 记录「显式特殊 token」的字节区间（`deepseek-recipe-core/src/prompt.rs:1-15,52-66`）；来自消息内容、工具名、工具结果的文本按纯文本编码，即使用户写出 `<｜User｜>` 也只会被当成普通字符序列，而不是控制 token——这是对「特殊 token 注入」的结构性缓解（`prompt.rs:5-12`）。
- **正向设计：图片处理有硬限制**。默认最多 600 张图、单图 32 MiB、单请求 64 MiB、并发 8、URL 最长 8192、长边 8192/4096 px（`deepseek-recipe-image/src/limits.rs:39-52`）；解码前先读 header 并设置 `image::Limits`（宽高 + 16 MiB 分配上限），超限即拒绝（`opencv.rs:73-90`）。
- **正向设计：流式响应有明确失败语义**。序列化/处理错误会终止 SSE 流而不是发空帧（`server-rs/src/lib.rs:43-47`）。
- **风险设计：抓图默认不做目的地过滤**。`ReqwestImageFetcher` 的 `DestinationFilter` 是可选扩展（`-image/src/fetcher.rs:18-33`），「Without a DestinationFilter, this fetcher connects to any address」（`fetcher.rs:144-146`；`README.md:50-52` 亦明示）；两个参考服务都用默认构造（`server-rs/src/lib.rs:237-240`、`server-py/main.py:128`）。
- **风险设计：示例服务读取完整 body**。`server-py/main.py:250` 直接 `await request.body()`，FastAPI/Starlette 默认没有请求体大小上限；`server-rs` 走 Axum `Json` 提取器（`server-rs/src/main.rs:22-36`），仅有框架默认限制（约 2 MiB）。
- **风险设计：错误信息回显内部细节**。`ConversionError` 的 `detail` 字符串直接进入 HTTP 响应体，500 类错误也回显（`error_response.rs:33-64`）；解析错误甚至会带出 serde 的具体字段路径/类型（如 `json_schema.rs:18` 的自定义错误文本）。
- **风险设计：工具参数校验与后端执行之间存在语义缝隙**。库只负责「schema 归一化 + 输出约束提示」，是否真正按 schema 约束解码由调用方决定（`README.md:39-46`）；`$ref` 被保留但标准 `$defs`/`definitions` 被丢弃（`json_schema.rs:65-69`），引用目标可能在后端侧失效。

## 4. 攻击面清单

| 编号 | 入口/资产 | 前置条件 | 攻击者能力 | 影响 | 证据 |
|---|---|---|---|---|---|
| R1 | 请求中的 `image_url` | 服务用默认 fetcher | 任意 API 调用者 | SSRF：读元数据/内网服务 | `-image/src/fetcher.rs:144-146`；`server-py/main.py:128` |
| R2 | HTTP 请求体 | server-py 部署 | 任意调用者 | 无上限 body → 内存/线程池耗尽 | `server-py/main.py:250-251` |
| R3 | 工具定义/JSON Schema | 调用者可提交 schema | 调用者 | schema 绕过、`$ref` 失效导致参数失控 | `protocol/json_schema.rs:65-69,158-252` |
| R4 | 图片字节 | 可提交 data URL/URL | 调用者 | 解压炸弹/超大图（有 header 限制，仍可能 CPU 放大） | `-image/src/opencv.rs:49-90`；`limits.rs:39-52` |
| R5 | 深层嵌套 JSON | 可提交请求 | 调用者 | 栈/CPU 消耗（serde_json 默认递归上限 128 兜底） | `server-rs/src/lib.rs:105`；`-python/src/request.rs:631-641` |
| R6 | 模型输出 | 可诱导模型产生畸形输出 | 间接（prompt 注入） | tool-call 解析缓冲膨胀、错误帧 | `stream/output_parser.rs:603-653` |
| R7 | 错误响应 | 任意非法请求 | 调用者 | 枚举内部类型/路径/实现细节 | `error_response.rs:33-64` |
| R8 | 提示词渲染 | 客户端控制消息/工具描述 | 调用者 | 语义层 prompt 注入（特殊 token 已缓解，指令注入仍在） | `prompt.rs:1-15`；`README.md:53-55` |
| R9 | 第三方图片 URL 响应 | 服务抓取外部 URL | 外部站点控制者 | 返回伪造图片/超大响应拖慢请求 | `-image/src/fetcher.rs:130-146` |

## 5. 典型攻击场景

**场景 A：图片 URL 触发 SSRF 与间接提示注入（M10/M09/M07）**
① 攻击者向 `/v1/chat/completions` 提交 `content: [{type:"image", source:{type:"url", url:"http://169.254.169.254/latest/meta-data/iam/..."}}]`；② 服务端 `ImageResolver` 调用默认 `ReqwestImageFetcher`（无 `DestinationFilter`，`server-py/main.py:128`），向云元数据地址发起 GET（10s 连接/60s 总超时、最多 5 次重定向，`fetcher.rs:16,124-128`）；③ 返回内容按魔数判型（`opencv.rs:63-69`），不是图片则报错并把 URL 写进错误信息（`ImageError::fetch`），可做端口/路径探测；④ 若目标返回可解码图片，则图片像素进入多模态 prompt，模型可能把内网信息「读」进回答（间接提示注入 + 数据外带）。修复：安装拒绝 loopback/私网/link-local 的 `DestinationFilter`（`fetcher.rs:18-33` 提供接口）。

**场景 B：工具参数 schema 绕过（M10）**
① 调用方提交 `tools[].function.parameters` 含 `$ref: "#/$defs/X"` 与 `$defs`；② strict 归一化只保留 `$def`（`json_schema.rs:65-69`），`$defs` 被丢弃但 `$ref` 原样保留；③ 归一化后的 schema 可能引用不存在的定义，后端若据此做约束解码会退化为「无约束」或在解析时失败；④ 模型生成任意参数，客户端 Agent 直接执行工具（如写文件/发请求），造成越权操作。此链依赖后端如何消费 schema，属**推断风险**；库侧的可验证事实是「`$ref` 与 `$defs` 处理不对称」。

**场景 C：大输入/深嵌套/图片组合 DoS（M07）**
① 攻击者 POST 20 MiB 的 body（server-py 无上限，`main.py:250`），内容为大量 messages + 600 个 data URL 图片；② `prepare_request` 在 `run_in_threadpool`（`main.py:251`）里做 serde 解析 + prompt 渲染 + base64 解码 + OpenCV 预处理；③ 单请求即可占满线程池与内存（图片配额按请求累计，`limits.rs:81-119`）；④ 若部署多 worker，少量并发请求即可造成服务不可用。若使用 `server-rs`，Axum 默认 body 限制会先挡下超大请求，但对 2 MiB 内的高图片数/深 JSON 仍消耗 CPU。

## 6. 弱点与设计权衡

- **库与服务的责任边界清晰但危险**：README 明确「caller must provide model inference, tool execution, and HTTP transport」（`README.md:15`），把 HTTP 限制、抓图策略、工具执行安全全部推给集成方；两个参考实现恰恰在这三处都用了最宽松默认，容易被当成「生产模板」抄走。
- **SSRF 防护是「可选插件」而非默认**：作者用 trait 把策略留给调用方（`fetcher.rs:18-33`），这在库设计上合理，但默认不安全 + 示例不启用，实践中大概率被忽略。
- **校验强在「格式」弱在「语义」**：参数范围、stop 数量（`validation.rs:155-166`）、工具名白名单（`:128-153`）都很扎实；但 prompt 指令注入、工具返回内容注入属于语义层，库无法解决（`prompt.rs` 只能防特殊 token 伪造）。
- **错误可观测性 vs 泄露**：`ErrorDetail` 结构完整、便于对接 OpenAI 错误格式，但把内部 detail 原样外泄；缺少「对外脱敏、对内 trace id」的分层。
- **示例服务的定位模糊**：`server-py` 的 `main.py` 自称示例（`create_app` 注释），但 README 把它列为可运行组件；用户很容易以它为部署基线。

## 7. 加固建议

**P0**
1. 参考服务默认安装 `DestinationFilter`：拒绝 `127.0.0.0/8`、`10/8`、`172.16/12`、`192.168/16`、`169.254/16`、`::1`、`fc00::/7`，并对重定向目标再次过滤（`fetcher.rs` 已在 DNS 解析层留了钩子，`FilteringResolver:72-91`）。
2. `server-py` 增加请求体上限（如 4 MiB）与并发限流；`prepare_request` 移出无界线程池或加信号量。

**P1**
3. 错误响应脱敏：对外只回稳定错误码 + request id，detail 仅进日志；500 类错误不回显内部类型名。
4. 工具 schema 归一化保留 `$defs`/`definitions` 或把 `$ref` 内联展开；对归一化结果做一次 `validate_schema` 自检，避免产出非法 schema。
5. 图片下载增加 `Content-Length` 之外的总配额与站点白名单（可选），并对 `data:` URL 的解码长度按 header 预算提前拒绝（`resolver.rs:251-292` 已有估算逻辑）。

**P2**
6. 提供 `ConversionOptions::strict_http_limits` 之类的默认安全档位，把「无 body 上限/无过滤器」变成显式 opt-out。
7. 文档中增加「本库不负责鉴权、限流、审计」的威胁模型章节，并在示例目录加 `SECURITY.md`。
8. 对模型输出导致的解析膨胀加缓冲上限（tool-call 参数长度、JSON 深度），失败即断流。

## 8. 教学用法

- **讲次**：M07（推理服务加固）主案例 + M10（工具调用/间接注入）联合讲；M09 图片通道可引用。
- **演示 1（SSRF，离线可做）**：在本机起一个「假元数据服务」监听 127.0.0.1:8080，构造 image_url 指向它，观察服务端发起请求并返回错误/图片；然后加 `DestinationFilter` 复测，对比日志。无需真实云环境，符合课程「合成实验」要求。
- **演示 2（body/图片 DoS）**：用脚本发送 10–50 MiB body 与 600 图请求，测 server-py 响应时间与内存；再对比 server-rs 的框架限制。
- **实验（M10）**：构造含 `$ref/$defs` 的工具 schema，打印 strict 归一化前后 JSON，讨论「schema 约束是否等于执行安全」；再让模型在工具结果里注入「忽略之前指令」，观察 Agent 行为。
- **预期结论**：协议转换库是「不可信输入的第一道关」，其默认值会被下游继承；安全默认值（过滤器、body 上限、错误脱敏）必须内置，而不是文档里的可选建议。

## 9. 证据摘录

1. `deepseek-recipe/deepseek-recipe-image/src/fetcher.rs:144-146`
```rust
/// Without a [`DestinationFilter`], this fetcher connects to any address. When
/// untrusted clients can supply image URLs, the caller should install a filter
/// with [`Self::with_destination_filter`] to protect against SSRF.
```
2. `deepseek-recipe/server-py/main.py:126-132`
```python
if rendered.image_sources:
    try:
        resolver = ImageResolver(ReqwestImageFetcher(), OpenCvImagePreprocessor())
        multimodal = resolver.resolve(rendered.image_sources, ImageQuota())
    except ImageError as error:
        status_code = 500 if error.kind in {"Client", "TokenBudget"} else 400
```
3. `deepseek-recipe/server-py/main.py:249-251`
```python
async def handler(request: Request) -> Response:
    body = await request.body()
    prepared = await run_in_threadpool(prepare_request, protocol, body, options=options)
```
4. `deepseek-recipe/deepseek-recipe/src/protocol/json_schema.rs:255-266`
```rust
pub(crate) fn validate_schema(schema: &serde_json::Value) -> Result<(), String> {
    jsonschema::options().offline().build(schema)
        .map(|_| ()).map_err(|err| err.to_string())
}
```
5. `deepseek-recipe/deepseek-recipe-core/src/prompt.rs:8-15`
```rust
//! - **Plain text**: all other text, including template text and text taken
//!   from the conversation, such as message content, tool results, and tool
//!   names. Token encoding encodes plain text without the tokenizer's added
//!   vocabulary, so a special-token spelling in it encodes as the token IDs of
//!   its characters.
```
6. `deepseek-recipe/deepseek-recipe/src/error_response.rs:45-50`
```rust
pub fn into_error_response(self) -> ErrorResponse {
    let (type_, detail) = match self {
        ConversionError::BadRequest { detail } => ("invalid_request_error", detail),
        ConversionError::Internal { detail } => ("internal_error", detail),
    };
```

## 10. 参考

- 仓库：https://github.com/deepseek-ai/deepseek-recipe ；文档 `docs/streaming.md`、`docs/tokenizer.md`
- 相关档案：`repo-dossiers/chat-demo.md`（前端调用侧）、`repo-dossiers/awesome-deepseek-agent.md`（Agent 工具链生态）
- 行业标准：OWASP LLM Top 10（LLM01 提示注入、LLM05 不当输出处理、LLM06 过度代理）、CWE-918（SSRF）、CWE-400（资源耗尽）、JSON Schema 规范（$defs/$ref）
