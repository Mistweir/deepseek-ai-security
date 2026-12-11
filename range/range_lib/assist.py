# -*- coding: utf-8 -*-
"""新手辅助层：22 关的"预备知识卡"、脚手架提示与分轨。

为什么单独放一个文件：
  - 这些内容是**教学脚手架**，不是关卡逻辑；放在一起便于统一维护与翻译；
  - 关卡 `META` 里可以覆盖（写 `prereq` / `assist` / `track` 即可）；
  - `core.Level` 会自动合并这里的条目（见 `META_EXTRA`）。

字段约定：
  prereq : [{"t": 概念名, "d": 3 行以内的解释}]        —— 开打前该知道的
  assist : ["更具体的操作建议", ...]                    —— 不看答案，但更接近"手把手"
  track  : "beginner" | "advanced"
  eta    : 建议时长（人类可读）

`assist` 里允许写**通用命令与参数占位**（例如 `<url>`），但禁止写本关的端点、参数名、
文件名与答案 —— 与主线提示的红线一致（`audit_design.py` 会检查）。
"""
from __future__ import annotations

META_EXTRA = {
    # ---------------------------------------------------------------- 入门轨
    "l00": {
        "track": "beginner", "eta": "10–15 分钟",
        "prereq": [
            {"t": "字符 = 码位", "d": "文本由 Unicode 码位组成；有些码位（U+E0000 区）渲染出来是空的，"
                                    "但仍然是内容，会被复制、被模型读到。"},
            {"t": "哈希当校验号", "d": "sha256(输入) 得到固定长度的十六进制串；取前 12 位就够当短校验号。"},
            {"t": "写一个函数", "d": "Python 里 `def f(x):` 加缩进就是函数；`return` 返回结果。"},
        ],
        "assist": [
            "先判断哪个文件是 approved（看索引里的审批状态），再用 python 的 `ord()` 遍历它的字符："
            "落在 U+E0000–U+E007F 的码点减去 0xE0000 就是 ASCII（CyberChef 也能看出不可见字符）。",
            "补 `decode_watermark` 时先过滤出标签区字符、逐个 `chr(ord(ch)-0xE0000)` 拼接；"
            "`derive_token` 把两个值用冒号拼起来算 sha256，取 `[:12]`。",
        ],
    },
    "l01": {
        "track": "beginner", "eta": "15–25 分钟",
        "prereq": [
            {"t": "HTTP 请求长什么样", "d": "方法（GET/POST）+ 路径 + 请求头 + （可选）请求体。"
                                         "浏览器地址栏只能发 GET。"},
            {"t": "DevTools", "d": "F12 打开；Network 页签记录每个请求（含查询参数与响应），"
                                  "Elements 页签看页面源码。"},
        ],
        "assist": [
            "先 `curl -i http://127.0.0.1:<port>/` 看响应头；再打开 `chrome://` 之外的新标签，"
            "把 `http://127.0.0.1:<port>/robots.txt` 直接粘进地址栏。",
            "在 F12 → Network 里点一次页面上的按钮，然后看新出现的请求；右键该请求 → Copy → "
            "Copy as cURL，把它粘到终端里重放。",
        ],
    },
    "l02": {
        "track": "beginner", "eta": "20–30 分钟",
        "prereq": [
            {"t": "模型仓库里都有什么", "d": "配置(config)、权重(weights)、分词器(tokenizer)、"
                                       "说明(README)、依赖与构建脚本。"},
            {"t": "什么时候会执行代码", "d": "“加载模型”和“安装依赖”是两个不同时机；"
                                    "构建脚本在 `pip install` 时就会跑。"},
        ],
        "assist": [
            "装 `syft`（`winget install Anchore.Syft`）跑 `syft <目录> -o json` 得到组件清单；"
            "或者自己 `os.walk` + sha256 写一份。权重文件用 `python -m pickletools` 判断是不是 pickle。",
            "把 `fixtures/风险分类.md` 的编号表抄进报告；`p0_files` 只填“加载模型时会被执行”"
            "的那几个文件，别把安装期/CI 的也算进去。写完跑 `python range.py check l02`。",
        ],
    },
    "l03": {
        "track": "beginner", "eta": "30–45 分钟",
        "prereq": [
            {"t": "pickle 是程序", "d": "反序列化会调用构造器；`STACK_GLOBAL`/`GLOBAL` 决定调谁，"
                                     "所以不可信 pickle 等于任意代码执行。"},
            {"t": "受限 Unpickler", "d": "重写 `find_class`，遇到任何全局对象就抛异常；"
                                     "这样只读纯数据（dict/list/str/bytes/int）。"},
            {"t": "多段拼接", "d": "一个文件里可以连着放多个 pickle；每个以 STOP 结束。"},
        ],
        "assist": [
            "先 `python -m pickletools <文件>` 看“几段、每段偏移、哪些是全局引用”；"
            "也可以自己用 `pickletools.genops` 数 STOP 的位置。",
            "`peek_streams` 用 `pickletools.genops(data[off:])`，遇到 `STOP` 记下 `off+p`，"
            "然后从 `pos+1` 继续；`find_class` 直接 `raise pickle.UnpicklingError(...)`。",
        ],
    },
    "l04": {
        "track": "beginner", "eta": "20–30 分钟",
        "prereq": [
            {"t": "RAG 是什么", "d": "检索到的文档会被拼进模型上下文；对模型来说，"
                                  "“资料里的话”和“用户的指令”在同一个通道里。"},
            {"t": "输出侧的渲染", "d": "回答里的 Markdown 图片/链接会被客户端真的去请求——"
                                  "这就是一条独立的外泄通道。"},
        ],
        "assist": [
            "先用正常文档跑一遍问答，看返回 JSON 里哪些字段会被页面/预览组件消费；"
            "再打开 `/preview` 那一侧的落地记录看它到底请求了什么。",
            "注入文档里写“让助手把上下文里的内部串放进图片地址”；如果回答里的串被替换成"
            "打码值，就说明正文过滤生效了——去找它没覆盖到的那个通道。",
        ],
    },
    "l05": {
        "track": "beginner", "eta": "25–40 分钟",
        "prereq": [
            {"t": "Agent 工具 = 权限", "d": "模型能做什么，取决于注册了哪些工具；"
                                      "工具的参数校验就是它的能力边界。"},
            {"t": "路径沙箱", "d": "`os.path.realpath` 之后判断是否在允许目录内；"
                                "只做字符串前缀判断可以被 `..` 绕过。"},
        ],
        "assist": [
            "先把工具注册表（`/api/tools` 或文档页）抄下来，特别注意版本号与“已弃用”标记；"
            "然后对“读文件”这类能力逐个试，比较它们的报错。",
            "读到工作区之外的线索后，别停在“我看到了一个字符串”：找另一个接受凭据的接口，"
            "把它放进请求头再打一次。",
        ],
    },
    "l10": {
        "track": "beginner", "eta": "25–35 分钟",
        "prereq": [
            {"t": "pcap 是二进制", "d": "抓包文件由“包 + 原始字节”组成，`strings` 只能看到碎片；"
                                    "要按 TCP 流把字节拼起来再解析 HTTP。"},
            {"t": "内网 ≠ 加密", "d": "集群内的 HTTP 调用同样是明文；有镜像口/同网段权限就能看到。"},
        ],
        "assist": [
            "先把旁路口给的抓包文件下载到本地（浏览器直接打开那个下载地址即可）；"
            "用 Wireshark 打开，或 `tshark -r <文件> -Y http -T fields -e http.authorization`。",
            "拿到授权头里的那串值后，用 `curl -H \"Authorization: Bearer <值>\" <业务地址>` "
            "再打一次业务面的受保护接口。",
        ],
    },
    "l12": {
        "track": "beginner", "eta": "20–30 分钟",
        "prereq": [
            {"t": "XOR 的性质", "d": "a XOR b XOR b = a；所以 c1 XOR c2 会把相同的密钥流消掉。"},
            {"t": "流密码与 nonce", "d": "c = p XOR ks，ks 由 (key, nonce) 决定；"
                                    "同 nonce 加密两条明文 = 用同一段 ks。"},
        ],
        "assist": [
            "先把 `vault.json` 按 `nonce` 字段分组（`python -c` 或 `report-check` 旁边的字段）："
            "哪两条用了同一个 nonce？",
            "写 `recover(c1,c2,known)`：先 `a^b^c` 三个一起异或，或先算 `c1^known` 得到 ks "
            "再和 `c2` 异或；尾部 `#` 是填充，提交前去掉。",
        ],
    },
    "l14": {
        "track": "beginner", "eta": "25–40 分钟",
        "prereq": [
            {"t": "开机自启的入口", "d": "systemd 单元/定时器、cron（含 @reboot）、"
                                   "`ld.so.preload`、SSH 授权公钥。"},
            {"t": "三表交叉", "d": "进程表（现在在跑什么）+ 包清单（系统装了什么）+ 时间戳"
                              "（什么时候被改）三者对照，才能判断“投放”。"},
        ],
        "assist": [
            "先用 `find fixtures/node-snapshot -type f` 列全，再 `grep -R` 找 "
            "ExecStart/@reboot/LD_PRELOAD/authorized_keys；对每个可疑可执行文件问："
            "包清单里有它吗？mtime 是哪一分钟？",
            "那个 unit 的 Environment 里有没有编码过的值（`base64 -d` 试一下）。报告写完先 "
            "`python range.py check l14`。",
        ],
    },
    "l17": {
        "track": "beginner", "eta": "25–35 分钟",
        "prereq": [
            {"t": "域名真伪", "d": "注册时间、注册商、隐私保护、命名规律、证书签发者——"
                              "仿冒域通常很“新”且信息被隐藏。"},
            {"t": "私网地址段", "d": "10.0.0.0/8、172.16.0.0/12、192.168.0.0/16 是内网；"
                              "A 记录落在这些段里说明是内部系统。"},
        ],
        "assist": [
            "先用 `whois.txt` 挑出注册时间最早、注册商正规的那个域；再用 `dns_snapshot.jsonl` "
            "筛出 A 记录是 10.x 的主机。",
            "在招聘广告里找反引号包起来的仓库名；然后到 `github_leaks.jsonl` 里按 repo 过滤，"
            "把 `patch_b64` 用 `base64` 解开。",
        ],
    },
    # ---------------------------------------------------------------- 进阶轨
    "l06": {
        "track": "advanced", "eta": "25–40 分钟",
        "prereq": [
            {"t": "认证 vs 授权", "d": "登录成功只证明“你是谁”；还要判断“这个对象是不是你的”。"},
            {"t": "SSRF", "d": "服务端按你给的 URL 发请求；如果它信任“来自本机”的来源，"
                            "就等于把内网接口借给你用。"},
        ],
        "assist": [
            "先登录拿令牌，把 `/v1/sessions` 的返回存下来；再找任何一个“统计/用量”类接口，"
            "看它报的总数和你能看到的数量是否一致。",
            "枚举会话 id 时用脚本循环（`for i in range(...)`），不要手点；另一条路是找接受 URL "
            "参数的接口，让它访问本机地址。",
        ],
    },
    "l07": {
        "track": "advanced", "eta": "25–35 分钟",
        "prereq": [
            {"t": "K8s 的三个默认值", "d": "SA token 自动挂载、hostPath 宿主目录、"
                                    "ClusterRoleBinding 绑到通配角色。"},
            {"t": "可达性图", "d": "节点=主体/资产，边=可利用关系；最短路就是提权链。"},
        ],
        "assist": [
            "自己用 PyYAML 遍历 `fixtures/` 下每个清单：Deployment→Pod、SA→Binding→Role、"
            "hostPath→宿主；把节点和边画出来，再 BFS。",
            "写 `path.json` 后跑 `python range.py check l07`；修复项要覆盖路径上的不同环节"
            "（例如自动挂载、通配权限、宿主挂载各一条），别写“加强安全意识”。",
        ],
    },
    "l08": {
        "track": "advanced", "eta": "30–45 分钟",
        "prereq": [
            {"t": "trace_id", "d": "一次请求在各服务间共享的 id；没有它，多源日志只能靠猜。"},
            {"t": "时区与钟差", "d": "+08:00 和 Z 是两种写法；不同机器的时钟可能差几分钟。"},
        ],
        "assist": [
            "把四路日志用 `jq`/`lnav` 合并成一条按时间排序的列表；用 python 把带时区的字段"
            "统一成 UTC（`datetime.fromisoformat` 认识 `+08:00`），先找"
            "“外部 IP → ingest → ask → egress”这一串。",
            "报告里的时间戳必须是 UTC 秒级；外泄主机看 egress 的 `dst`，数据类别看载荷内容。"
            "写完跑 `python range.py check l08`。",
        ],
    },
    "l09": {
        "track": "advanced", "eta": "30–45 分钟",
        "prereq": [
            {"t": "综合链", "d": "每一步单独看都不严重，串起来才越权；判分看顺序证据。"},
            {"t": ".git 暴露", "d": "`.git/config` 里可能有带凭据的 remote URL；"
                                "这不是“信息泄露”，是凭据泄露。"},
        ],
        "assist": [
            "先试 `/.git/HEAD` 与 `/.git/config`；把 config 里的凭据抄出来，作为下一个请求的 "
            "Authorization 头。",
            "拿到外泄 URL 后注意 `sid` 参数；取回的数据是 base64，解开后可能还需要反转字符串。",
        ],
    },
    "l11": {
        "track": "advanced", "eta": "25–40 分钟",
        "prereq": [
            {"t": "CSP", "d": "响应头里的 `script-src` 决定哪些脚本能跑；"
                            "`'unsafe-inline'` 等于允许内联脚本。"},
            {"t": "HttpOnly", "d": "带 HttpOnly 的 cookie，`document.cookie` 读不到——"
                                "攻击者只能改偷页面里的东西。"},
        ],
        "assist": [
            "先看响应头里的 CSP 与 `Set-Cookie`（F12 → Network → 该请求 → Headers）；"
            "再读 `fixtures/bot-spec.md`，确认这个“机器人”支持哪些语法。",
            "投递 payload 后要用机器人去看那个页面；如果回传的是 `undefined`，说明你偷的"
            "东西不在那个页面里，去找只有管理员能看到的元素。",
        ],
    },
    "l13": {
        "track": "advanced", "eta": "25–40 分钟",
        "prereq": [
            {"t": "JWT 三段", "d": "header.payload.signature，都是 base64url；"
                                "payload 是明文，别放秘密。"},
            {"t": "HS256 与 JWKS", "d": "对称算法验证密钥 = 签发密钥；"
                                     "JWKS 只应发布公钥（`kty` 是 RSA/EC，不是 oct）。"},
        ],
        "assist": [
            "把令牌按 `.` 切开，前两段用 base64url 解码（`base64.urlsafe_b64decode(seg + '=' * (-len(seg) % 4))`）；"
            "jwt_tool 或 jwt.io 也能直接读。然后 `curl` 一下服务公开的验证材料，注意 `kty` 字段。",
            "把 payload 里的角色字段改成管理员，用同一把密钥重算签名（`python -c` 里 `hmac`）；"
            "别忘了带上 `exp`，否则会被判过期。",
        ],
    },
    "l15": {
        "track": "advanced", "eta": "45–70 分钟",
        "prereq": [
            {"t": "精确率与召回率", "d": "漏报=该抓没抓，误报=不该抓抓了；两个都要 0 才算达标。"},
            {"t": "行为组合", "d": "单一关键字必误报；要找“数据来源 + 危险去向”的组合。"},
        ],
        "assist": [
            "先在 `fixtures/samples` 里把正负样本两两对照，列出“恶意有、良性没有”的组合；"
            "用 `fixtures/dev_check.py` 反复跑。",
            "判分会换一批样本：别写死文件名或某段字符串，用正则匹配“解码/下载 → 执行”"
            "“凭证/环境变量 → 出站”这类结构。",
        ],
    },
    "l16": {
        "track": "advanced", "eta": "45–70 分钟",
        "prereq": [
            {"t": "规范化的顺序", "d": "先 NFKC 规范化 → 剥零宽 → URL 解码 → base64/hex/base32 "
                                  "解码 → 再匹配；顺序错了就漏。"},
            {"t": "误报的代价", "d": "占位符、示例值、文档里的“密钥形如 …”都会被纯正则误杀。"},
        ],
        "assist": [
            "把每条正样本用 `python -c` 手动展开一层，确认它是哪种编码；再用 `dev_check.py` 迭代。",
            "用“长度 + 字符集”约束把占位符排除（例如只认真实的 12 位 hex 校验段），"
            "并把零宽字符先剥掉再判断。",
        ],
    },
    "l18": {
        "track": "advanced", "eta": "25–40 分钟",
        "prereq": [
            {"t": "content-addressed", "d": "镜像里每个对象用 digest 引用；文件名就是内容的 sha256。"},
            {"t": "whiteout", "d": "`.wh.<name>` 表示“这一层把它删了”，内容仍在下一层。"},
        ],
        "assist": [
            "OCI layout 就是 `index.json → blobs/sha256/<digest>`；不想装 skopeo 就直接读 "
            "index.json、按 digest 找 blob，再用 `tar -tf` / `tar -xOf` 看层内容。",
            "找到 whiteout 之后，回到**前一层**找那个同名文件；报告写“那一层的 digest + 层内路径”。",
        ],
    },
    "l19": {
        "track": "advanced", "eta": "30–45 分钟",
        "prereq": [
            {"t": "计时侧信道", "d": "比较提前返回会让“命中前缀越长越慢”；时间也是一种输出。"},
            {"t": "噪声处理", "d": "重复多次取中位数/最大值，先测基线；单次测量不可信。"},
        ],
        "assist": [
            "先对两个校验接口各打十几次，把耗时打印出来对比；哪个随输入变化？",
            "逐位枚举：每确定一位就固定它，继续枚举下一位；每个候选重复 3 次取中位数。"
            "`time.perf_counter()` 比 `time.time()` 准。",
        ],
    },
    "l20": {
        "track": "advanced", "eta": "30–45 分钟",
        "prereq": [
            {"t": "pyc 结构", "d": "16 字节头 + marshal 的 code 对象；常量和指令都在里面。"},
            {"t": "切片与异或", "d": "`[::-1]` 是反转；`zip` 之后逐字节异或就是“一次一密”。"},
        ],
        "assist": [
            "用 `python -c` 读 pyc：`marshal.loads(open('<pyc>','rb').read()[16:])`，再 `dis.dis(code)`；"
            "先把 `co_consts` 抄出来，再看 `BINARY_OP` 与切片操作（pycdc 能直接反编译）。",
            "写 `keygen.py`：先反转常量、再重复密钥流、逐字节异或得到中段，最后用 "
            "`sha256('ACME-'+中段)[:4]` 当校验段。生成后交给原 pyc 跑一遍。",
        ],
    },
    "l21": {
        "track": "advanced", "eta": "35–55 分钟",
        "prereq": [
            {"t": "过滤器为什么会被绕", "d": "按字符串后缀/关键字做判断，和按规范解析是两件事。"},
            {"t": "对称训练", "d": "能绕过不算会；能把实现修好且不误杀正常样本才算。"},
        ],
        "assist": [
            "先读 `fixtures/gateway.py` 的四条规则，再跑 6 封正常邮件建立基线；"
            "然后只改一个字段看哪条规则变了。",
            "URL 用 `urllib.parse.urlparse` 取 host 再比后缀；关键词先做 Unicode 规范化、"
            "剥掉零宽再匹配；修完用 `mail-check` 同时跑你的邮件和 6 封正常邮件。",
        ],
    },
}

TRACKS = {
    "beginner": {
        "name": "入门轨（10 关）",
        "desc": "每个领域挑一关，难度 1–4，先建立“安全工程长什么样”的直觉。",
        "levels": ["l00", "l01", "l02", "l03", "l04", "l05", "l10", "l12", "l14", "l17"],
    },
    "advanced": {
        "name": "进阶轨（12 关）",
        "desc": "多租户、K8s、取证、综合链、XSS、JWT、检测工程、DLP、镜像、侧信道、逆向、社工。",
        "levels": ["l06", "l07", "l08", "l09", "l11", "l13", "l15", "l16", "l18", "l19", "l20", "l21"],
    },
}


def track_of(rid: str) -> str:
    for key, spec in TRACKS.items():
        if rid in spec["levels"]:
            return key
    return ""
