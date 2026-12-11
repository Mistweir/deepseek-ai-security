#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""生成《DeepSeek 开源栈安全解剖》90 分钟讲义版 PPTX。"""
import os
import sys

from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import PP_ALIGN, MSO_ANCHOR
from pptx.util import Inches, Pt

try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:  # noqa: BLE001
    pass

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "DeepSeek-AI安全课程-90分钟.pptx")

BG = RGBColor(0x0F, 0x17, 0x2A)
CARD = RGBColor(0x1E, 0x29, 0x3B)
TEXT = RGBColor(0xE2, 0xE8, 0xF0)
MUTED = RGBColor(0x94, 0xA3, 0xB8)
CYAN = RGBColor(0x22, 0xD3, 0xEE)
AMBER = RGBColor(0xFB, 0xBF, 0x24)
RED = RGBColor(0xF8, 0x71, 0x71)
GREEN = RGBColor(0x4A, 0xDE, 0x80)
FONT = "Microsoft YaHei"

prs = Presentation()
prs.slide_width = Inches(13.333)
prs.slide_height = Inches(7.5)
BLANK = prs.slide_layouts[6]


def bg(slide):
    r = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, 0, 0, prs.slide_width, prs.slide_height)
    r.fill.solid()
    r.fill.fore_color.rgb = BG
    r.line.fill.background()
    return r


def tb(slide, x, y, w, h, text, size=18, color=TEXT, bold=False, align=PP_ALIGN.LEFT,
       font=FONT, anchor=MSO_ANCHOR.TOP, line_spacing=1.15):
    box = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    tf = box.text_frame
    tf.word_wrap = True
    tf.vertical_anchor = anchor
    lines = text.split("\n") if isinstance(text, str) else text
    for i, line in enumerate(lines):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.alignment = align
        p.line_spacing = line_spacing
        run = p.add_run()
        run.text = line
        run.font.size = Pt(size)
        run.font.bold = bold
        run.font.color.rgb = color
        run.font.name = font
    return box


def header(slide, kicker, title, color=CYAN):
    tb(slide, 0.6, 0.35, 3.5, 0.35, kicker.upper(), 11, color, True)
    tb(slide, 0.6, 0.68, 12.1, 0.8, title, 30, TEXT, True)
    line = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(0.6), Inches(1.5), Inches(1.3), Inches(0.05))
    line.fill.solid()
    line.fill.fore_color.rgb = color
    line.line.fill.background()


def bullets(slide, items, x=0.7, y=1.8, w=12.0, size=18, gap=0.62):
    yy = y
    for it in items:
        if isinstance(it, tuple):
            text, color = it
        else:
            text, color = it, TEXT
        dot = slide.shapes.add_shape(MSO_SHAPE.OVAL, Inches(x), Inches(yy + 0.1), Inches(0.12), Inches(0.12))
        dot.fill.solid()
        dot.fill.fore_color.rgb = CYAN
        dot.line.fill.background()
        tb(slide, x + 0.25, yy, w - 0.25, 0.5, text, size, color)
        yy += gap


def card(slide, x, y, w, h, title, body, accent=CYAN):
    shp = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(x), Inches(y), Inches(w), Inches(h))
    shp.fill.solid()
    shp.fill.fore_color.rgb = CARD
    shp.line.color.rgb = accent
    shp.line.width = Pt(1.2)
    tb(slide, x + 0.2, y + 0.15, w - 0.4, 0.4, title, 15, accent, True)
    tb(slide, x + 0.2, y + 0.55, w - 0.4, h - 0.65, body, 11, MUTED, False, line_spacing=1.1)


def table(slide, rows, x=0.7, y=1.8, w=12.0, h=4.8, widths=None, font=11):
    shape = slide.shapes.add_table(len(rows), len(rows[0]), Inches(x), Inches(y), Inches(w), Inches(h))
    table_obj = shape.table
    for i, row in enumerate(rows):
        for j, val in enumerate(row):
            cell = table_obj.cell(i, j)
            cell.text = str(val)
            cell.margin_left = Inches(0.06)
            cell.margin_right = Inches(0.06)
            cell.margin_top = Inches(0.03)
            cell.margin_bottom = Inches(0.03)
            cell.vertical_anchor = MSO_ANCHOR.MIDDLE
            for p in cell.text_frame.paragraphs:
                for r in p.runs:
                    r.font.size = Pt(font)
                    r.font.name = FONT
                    r.font.color.rgb = BG if i == 0 else TEXT
                    r.font.bold = (i == 0)
            cell.fill.solid()
            cell.fill.fore_color.rgb = CYAN if i == 0 else (CARD if i % 2 else RGBColor(0x16, 0x20, 0x33))
    if widths:
        for j, wd in enumerate(widths):
            table_obj.columns[j].width = Inches(wd)
    return table_obj


def code(slide, x, y, w, h, text, size=12):
    shp = slide.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(x), Inches(y), Inches(w), Inches(h))
    shp.fill.solid()
    shp.fill.fore_color.rgb = RGBColor(0x02, 0x06, 0x17)
    shp.line.color.rgb = RGBColor(0x33, 0x41, 0x55)
    tb(slide, x + 0.2, y + 0.12, w - 0.4, h - 0.2, text, size, RGBColor(0xA5, 0xF3, 0xFC),
       font="Consolas", line_spacing=1.0)


def section(num, title, subtitle):
    s = prs.slides.add_slide(BLANK)
    bg(s)
    tb(s, 0.9, 2.2, 2.0, 0.9, f"{num:02d}", 54, CYAN, True)
    tb(s, 2.2, 2.35, 10.3, 1.0, title, 40, TEXT, True)
    tb(s, 2.25, 3.4, 10.0, 0.8, subtitle, 17, MUTED)
    return s


def content(kicker, title):
    s = prs.slides.add_slide(BLANK)
    bg(s)
    header(s, kicker, title)
    return s


# 1 封面
s = prs.slides.add_slide(BLANK)
bg(s)
tb(s, 0.9, 1.4, 11.5, 0.5, "网络空间安全 · AI 安全专题", 16, CYAN, True)
tb(s, 0.9, 1.95, 11.8, 1.7, "DeepSeek 开源栈安全解剖", 48, TEXT, True)
tb(s, 0.9, 3.25, 11.8, 0.6, "从 47 个仓库的源码证据，到可运行的红队实验与防御架构", 19, MUTED)
tb(s, 0.9, 4.3, 11.8, 0.5, "90 分钟讲义版 ｜ 2026-12 ｜ 课程版本 v1.0", 14, AMBER)
tb(s, 0.9, 6.4, 11.8, 0.4, "全部实验离线可运行 · 源码证据带行号 · 含 15 个 Lab", 12, MUTED)

# 2 课程目标
s = content("Why this course", "这门课回答五个问题")
bullets(s, [
    "AI 系统和传统 IT 系统到底哪里不同？",
    "一套「模型 + 推理 + RAG + Agent」的系统，攻击面在哪？",
    "开源模型/权重/依赖里能藏什么？如何验证？",
    "提示注入为什么能变成真实的数据外泄？防御放在哪一层？",
    "如何用红队、检测、合规与架构把风险降到可接受？",
], y=2.0, gap=0.78, size=21)

# 3 核心命题
s = content("Core thesis", "一句话：模型能力 ≠ 系统安全")
card(s, 0.7, 1.9, 5.7, 1.7, "模型安全（Model Safety）",
     "越狱、有害内容、偏见、幻觉、对齐", AMBER)
card(s, 6.7, 1.9, 5.9, 1.7, "系统安全（System Security）",
     "供应链、权重、推理服务、权限、Agent、基础设施、数据", CYAN)
tb(s, 0.7, 4.0, 11.9, 1.0, "对齐（Alignment）是行为偏好，不是访问控制。", 28, RED, True)
tb(s, 0.7, 5.0, 11.9, 1.4,
   "真实事件很少是「模型被攻破」，更多是：配置错误、恶意模型、默认无鉴权、\n"
   "权限过大、检测缺失。安全必须落在每一个信任边界上。", 17, MUTED)

# 4 七个差异
s = content("AI vs IT", "AI 系统与传统 IT 的七个差异")
table(s, [
    ["#", "差异", "传统系统", "AI 系统", "安全后果"],
    ["1", "输入空间", "结构化、可校验", "自然语言/图像，语义开放", "注入、越狱、编码混淆"],
    ["2", "行为确定性", "同输入同输出", "采样导致非确定", "复现难、取证难"],
    ["3", "核心资产", "代码+数据", "代码+数据+权重", "窃取、篡改、后门"],
    ["4", "供应链", "库/镜像", "+模型/数据集/Tokenizer", "pickle RCE、恶意模型"],
    ["5", "权限边界", "进程/用户/网络", "+模型/工具/上下文", "间接注入→越权"],
    ["6", "正确性标准", "功能测试", "没有完备安全测试", "红队是采样不是证明"],
    ["7", "对齐", "无", "RLHF/护栏", "对齐≠安全边界"],
], y=1.85, h=4.9, widths=[0.5, 1.5, 2.3, 3.6, 4.1], font=11)

# 5 全景
s = content("Landscape", "47 个仓库，一条 AI 生产线")
table(s, [
    ["层", "代表仓库", "安全相关性"],
    ["模型", "V3 / V3.2-Exp / R1 / Math / Coder / VL / OCR", "权重、越狱、后门、多模态注入"],
    ["训练", "ESFT / DeepSpec / DualPipe / EPLB / LPLB", "投毒、偏好投毒、训练中断"],
    ["算子", "DeepGEMM / FlashMLA / TileKernels / DeepJIT", "JIT 缓存投毒、越界、构建期执行"],
    ["通信/推理", "DeepEP / DeepInfer", "RDMA 信任、未授权、侧信道"],
    ["存储/数据", "3FS / smallpond", "token、FUSE 权限、数据面"],
    ["应用/Agent", "deepseek-harness / chat-demo / recipe", "注入、工具劫持、XSS、密钥"],
], y=1.85, h=4.6, widths=[1.3, 6.6, 4.0], font=12)

# 6 攻击面（形状图）
s = content("Attack surface", "AI 攻击面地图：每一层都是入口")
layers = [
    ("应用/Agent", "注入 · 工具劫持 · 外泄", GREEN, 1.8),
    ("模型", "后门 · 投毒 · 权重篡改", AMBER, 2.55),
    ("推理", "未授权 · CVE · DoS · 侧信道", CYAN, 3.3),
    ("基础设施", "RDMA · 3FS · K8s · 挖矿", RED, 4.05),
    ("供应链", "恶意模型 · pickle · CI", RGBColor(0xA7, 0x8B, 0xFA), 4.8),
]
for name, risk, color, y in layers:
    shp = s.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(0.8), Inches(y), Inches(3.2), Inches(0.55))
    shp.fill.solid(); shp.fill.fore_color.rgb = CARD; shp.line.color.rgb = color
    tb(s, 1.0, y + 0.1, 2.8, 0.35, name, 14, color, True)
    tb(s, 4.4, y + 0.1, 8.2, 0.35, risk, 14, TEXT)
tb(s, 0.8, 5.6, 11.8, 0.8, "攻击者永远选择最弱的一层，而不是最「AI」的一层。", 24, RED, True)

# 7 威胁建模
s = content("Threat modeling", "威胁建模：资产 → 边界 → 对手 → 风险")
bullets(s, [
    "资产：权重、数据、提示、KV cache、凭证、工具权限、日志",
    "边界：互联网/网关、网关/应用、应用/模型、模型/工具、工具/外部、集群内",
    "对手：机会主义者、恶意用户、内部人、供应链、Agent 蠕虫、APT",
    "威胁：24 条 AI 特化威胁库（TL-01..TL-24）",
    "输出：Top 10 风险 + P0/P1/P2 行动项 + 验证方法",
], size=18, gap=0.72)
tb(s, 0.7, 5.9, 11.8, 0.6, "模板与工作坊流程见 docs/02；期中作业即一次完整威胁建模。", 14, MUTED)

# 8 供应链
s = content("M03 Supply chain", "供应链：从 Hugging Face 到 pip")
bullets(s, [
    "七个环节：数据 → 训练 → 打包 → 依赖 → 分发 → 部署 → 更新",
    "真实案例：nullifAI 用 7z 绕过 Picklescan；合法 Coder 1.3B 被植入后门窃 AWS 凭据",
    "DeepSeek 源码：官方 SGLang 示例带 --trust-remote-code（V2 README:308）",
    "五道闸门：来源可信 → 完整性（哈希/签名）→ 格式安全 → 隔离加载 → 运行时监控",
    "产出：ML-BOM + 准入流水线（Lab03）",
], size=17, gap=0.83)

# 9 pickle RCE
s = content("M04 Lab01", "模型文件里的代码执行")
code(s, 0.7, 1.85, 6.1, 3.4,
     "class RCEPayload:\n"
     "    def __reduce__(self):\n"
     "        return (exec, (\n"
     "            \"open('PWNED.txt','w').write(...)\",\n"
     "        ))\n\n"
     "# torch.load(evil.bin) → 执行\n"
     "# 隔离子进程：PWNED.txt 出现")
bullets(s, [
    ".bin/.pt = ZIP + pickle（可执行）",
    "safetensors 无执行面，但可被篡改",
    "防御：safetensors-only、weights_only、审计、沙箱",
    "Lab01 复现：unsafe 成功、safe 拦截",
], x=7.1, y=2.0, w=5.6, size=15, gap=0.85)

# 10 权重完整性
s = content("M04 Weights", "权重安全：完整性、后门、行为漂移")
table(s, [
    ["风险", "机制", "检测/防御"],
    ["pickle RCE", "反序列化执行", "禁 pickle、审计、沙箱"],
    ["header 越界", "safetensors offset 伪造", "结构校验（Lab02）"],
    ["数值篡改", "直接改张量/scale", "哈希、签名、行为基线"],
    ["tokenizer 注入", "零宽/Tag/同形字", "Unicode 规范化（Lab06）"],
    ["推理代码不一致", "V3.2 RoPE 修复案例", "锁定代码/算子/驱动版本"],
], y=1.85, h=4.4, widths=[2.2, 4.3, 5.4], font=12)

# 11 数据隐私
s = content("M05 Data & privacy", "数据风险有三条时间线")
card(s, 0.7, 1.9, 3.8, 1.9, "训练时", "投毒、PII、版权、记忆", AMBER)
card(s, 4.75, 1.9, 3.8, 1.9, "推理时", "prompt/日志/KV cache 泄露", CYAN)
card(s, 8.8, 1.9, 3.8, 1.9, "运行时", "RAG 污染、向量反演、工具外泄", RED)
tb(s, 0.7, 4.2, 11.9, 1.2, "成员推断、记忆提取、属性推断：模型不是数据库，删除数据≠模型忘记。", 19, TEXT, True)
tb(s, 0.7, 5.3, 11.9, 1.0, "控制：数据最小化、脱敏、DP、日志脱敏、KV cache 隔离、租户过滤（Lab10）。", 16, MUTED)

# 12 训练对齐
s = content("M06 Training & alignment", "后门与对齐：训练出来的漏洞")
bullets(s, [
    "预训练投毒、SFT 指令后门、偏好数据投毒、reward hacking",
    "R1：纯 RL 激发推理（README:53）；V3 从 R1 蒸馏（README:80-82）",
    "安全属性不一定随蒸馏传递；CoT 是新的泄露/攻击面",
    "对齐可被微调/量化/预填充/多轮/多语言绕过——不是安全边界",
    "防御：数据溯源、后门扫描、安全评测、灰度、运行时护栏（Lab09）",
], size=17, gap=0.83)

# 13 推理部署
s = content("M07 Inference", "推理服务：默认配置就是漏洞")
table(s, [
    ["组件", "默认端口", "典型问题"],
    ["Ollama", "11434", "未授权、模型窃取、CVE"],
    ["Ray Dashboard", "8265", "未授权 RCE（ShadowRay）"],
    ["vLLM", "8000", "未授权、CVE、DoS"],
    ["Open WebUI", "3000/8080", "链式 RCE"],
    ["Gradio", "7860", "任意文件读取"],
], y=1.85, h=3.9, widths=[2.6, 2.4, 6.8], font=13)
tb(s, 0.7, 6.0, 11.9, 0.7, "基线：网关鉴权、mTLS、限流、超时、输入上限、多租户 KV cache 隔离（Lab07/08）。", 15, MUTED)

# 14 代码模型
s = content("M08 Code models", "代码模型：生成即执行")
bullets(s, [
    "Coder：2T tokens、87% 代码、16K 窗口、FIM（README:13/25）",
    "Coder-V2：MoE、338 语言、128K（README:59）",
    "风险：CWE-78/89/502/798/22/327/918/79、幻觉依赖、许可证污染",
    "评测：SecurityEval/CyberSecEval + SAST（Semgrep/CodeQL/Bandit）",
    "防御：安全提示、生成后扫描、依赖 allowlist、沙箱执行（Lab11）",
], size=17, gap=0.83)

# 15 多模态
s = content("M09 Multimodal", "多模态：图片/文档是注入放大器")
code(s, 0.7, 1.85, 6.3, 2.4,
     "# DeepSeek-OCR/.../run_dpsk_ocr_image.py:254\n"
     "lines = eval(outputs)['Line']['line']\n\n"
     "# run_dpsk_ocr_pdf.py:79\n"
     "Image.MAX_IMAGE_PIXELS = None")
bullets(s, [
    "模型输出被 eval → 可 RCE",
    "关闭像素上限 → 解压炸弹",
    "OCR 文本 → LLM/Agent → 注入链",
    "防御：JSON 解析、像素上限、隔离、规范化",
], x=7.3, y=2.0, w=5.4, size=15, gap=0.85)

# 16 Agent
s = content("M10 Agents", "Agent：提示注入是权限问题")
bullets(s, [
    "指令来源：用户（可信）vs 工具/网页/文档（不可信）",
    "工具劫持 → 越权 → 数据外泄（Lab05：ASR 100% → 0%）",
    "MCP 工具投毒、rug pull、混淆代理、记忆投毒、沙箱逃逸",
    "deepseek-harness：默认 read-only、升级需审批、失败关闭",
    "防御：能力令牌、参数校验、出站白名单、人类审批、审计",
], size=17, gap=0.83)

# 17 基础设施
s = content("M11 Infrastructure", "基础设施：算力/数据/权重都在这里")
bullets(s, [
    "3FS：RDMA、FUSE、mgmtd、admin token（deploy/README:268-270）",
    "DeepEP：EP all-to-all、NCCL/RDMA、Engram 远程内存",
    "DeepJIT：JIT 缓存 <root>/cache/<tag>.<digest>/（disk.hpp:84-90）",
    "风险：Ray/Ollama 暴露、RDMA 无认证、缓存投毒、容器逃逸、挖矿",
    "防御：三网分离、K8s 加固、GPU 隔离、token 管理、缓存隔离（Lab08）",
], size=16, gap=0.8)

# 18 红队
s = content("M12 Red teaming", "红队：量化「不安全」")
table(s, [
    ["指标", "含义", "用途"],
    ["ASR", "攻击成功率", "核心指标"],
    ["Refusal / Over-refusal", "拒绝率 / 误拒率", "对齐与可用性"],
    ["Harm / StrongREJECT", "危害评分", "分级"],
    ["Coverage / Cost", "覆盖 / 单次成本", "完整性/经济性"],
], y=1.85, h=3.6, widths=[3.2, 3.6, 5.0], font=13)
tb(s, 0.7, 5.7, 11.9, 0.8, "自动化 harness：target + mutator + judge + report（Lab12）；报告必须可复现。", 15, MUTED)

# 19 检测
s = content("M13 Detection & IR", "检测与响应：日志里找攻击链")
bullets(s, [
    "五层日志：基础设施 / 推理 / 应用 / 内容行为 / 供应链完整性",
    "用例：注入、越狱、canary、外泄、工具滥用、DoS、漂移、供应链",
    "关键：request_id 串联、先规范化再匹配、出站白名单、低误报",
    "响应：隔离 → 轮换 → 取证 → 回滚 → 通知 → 复盘",
    "Lab14：48 条日志、13 会话、12 告警、时间线与 IOC",
], size=17, gap=0.83)

# 20 合规
s = content("M14 Compliance", "合规：开源≠免责")
table(s, [
    ["法规/标准", "时间", "关键义务"],
    ["生成式 AI 办法", "2023-08-15", "备案、安全评估、标识、内容安全"],
    ["标识办法", "2025-09-01", "显式+隐式标识，下载导出保留"],
    ["GB/T 45654-2025", "2025-11-01", "训练数据/模型/措施"],
    ["EU AI Act GPAI", "2025-08-02", "透明度、版权、系统性风险"],
    ["OWASP LLM 2026", "2026-08-04", "LLM01–LLM10 风险清单"],
], y=1.85, h=4.4, widths=[3.6, 2.4, 6.2], font=12)

# 21 防御架构（形状）
s = content("M15 Defense architecture", "防御参考架构：七层纵深")
rows = [
    ("治理", "资产清单 · 模型卡 · 风险登记册 · 合规", RGBColor(0xA7, 0x8B, 0xFA)),
    ("运营", "SIEM · 红队 · 事件响应 · 演练", CYAN),
    ("应用/Agent", "来源隔离 · 工具权限 · 审批 · DLP", GREEN),
    ("模型", "准入 · 签名 · 评测 · 水印 · 回滚", AMBER),
    ("推理", "网关 · mTLS · 限流 · 隔离", CYAN),
    ("基础设施", "K8s · 三网 · GPU · 3FS/JIT", RED),
    ("供应链", "白名单 · safetensors · SBOM · 签名", RGBColor(0xA7, 0x8B, 0xFA)),
]
for i, (name, desc, color) in enumerate(rows):
    y = 1.8 + i * 0.7
    shp = s.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, Inches(0.8), Inches(y), Inches(2.4), Inches(0.5))
    shp.fill.solid(); shp.fill.fore_color.rgb = CARD; shp.line.color.rgb = color
    tb(s, 1.0, y + 0.08, 2.0, 0.3, name, 13, color, True)
    tb(s, 3.5, y + 0.1, 9.2, 0.3, desc, 12, TEXT)

# 22 案例
s = content("M16 Cases", "案例复盘：配置 > 模型")
bullets(s, [
    "Wiz：暴露的 ClickHouse（2025-01-29）→ 数据/API key 泄露",
    "Cisco/Robust Intelligence：R1 越狱 ASR 100%（2025-01-31）",
    "nullifAI：7z 绕过 Picklescan（2025-02）",
    "Zscaler：合法 Coder 1.3B 植入后门窃 AWS 凭据（2026）",
    "ShadowRay：Ray CVE-2023-48022 在野利用/僵尸网络",
    "Ollama：默认无鉴权，CNVD-2025-04094",
], size=16, gap=0.72)

# 23 Capstone
s = content("Capstone", "综合实战：从威胁模型到答辩")
card(s, 0.7, 1.9, 3.8, 2.2, "交付物", "DFD/威胁模型\n红队报告\n加固方案\n检测方案\n合规映射")
card(s, 4.75, 1.9, 3.8, 2.2, "评分", "建模 20\n红队 25\n证据 20\n加固 20\n合规 15", AMBER)
card(s, 8.8, 1.9, 3.8, 2.2, "8 周计划", "DFD → 建模 → 供应链 → 推理\n→ Agent → 数据 → 检测 → 答辩", GREEN)
tb(s, 0.7, 4.6, 11.9, 1.0, "目标不是「找出一个漏洞」，而是证明你能系统性地降低风险。", 22, CYAN, True)

# 24 结语
s = prs.slides.add_slide(BLANK)
bg(s)
tb(s, 0.9, 1.9, 11.8, 1.0, "最弱的一层决定系统安全", 42, TEXT, True)
tb(s, 0.9, 3.1, 11.8, 0.6, "而不是最强的一层。", 28, CYAN)
tb(s, 0.9, 4.2, 11.8, 0.6, "课程材料：docs/ 17 篇 · repo-dossiers/ 47 份 · labs/ 15 个 · sources/ 全量源码", 15, MUTED)
tb(s, 0.9, 5.0, 11.8, 0.6, "所有实验离线可运行 · 证据带 file:line · 外部情报带来源链接", 15, MUTED)
tb(s, 0.9, 6.6, 11.8, 0.4, "DeepSeek 开源栈安全解剖 · v1.0 · 2026-12", 11, MUTED)

prs.save(OUT)
print("saved", OUT, "slides", len(prs.slides))
