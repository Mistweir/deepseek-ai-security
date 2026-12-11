#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""生成《DeepSeek AI 安全风险登记册》XLSX（多工作表）。"""
import csv
import os
import sys

from openpyxl import Workbook
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter

try:
    sys.stdout.reconfigure(encoding="utf-8")
except Exception:  # noqa: BLE001
    pass

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = os.path.dirname(HERE)
OUT = os.path.join(HERE, "DeepSeek-AI安全风险登记册.xlsx")

NAVY = "0F172A"
CYAN = "0891B2"
LIGHT = "E2E8F0"
RED = "FECACA"
AMBER = "FEF3C7"
GREEN = "DCFCE7"
WHITE = "FFFFFF"
thin = Side(style="thin", color="CBD5E1")
BORDER = Border(left=thin, right=thin, top=thin, bottom=thin)


def style_header(ws, ncols, fill=CYAN):
    for c in range(1, ncols + 1):
        cell = ws.cell(row=1, column=c)
        cell.fill = PatternFill("solid", fgColor=fill)
        cell.font = Font(bold=True, color=WHITE, size=10)
        cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)
        cell.border = BORDER
    ws.row_dimensions[1].height = 30
    ws.freeze_panes = "A2"
    ws.auto_filter.ref = ws.dimensions


def set_widths(ws, widths):
    for i, w in enumerate(widths, 1):
        ws.column_dimensions[get_column_letter(i)].width = w


def body_style(ws, nrows, ncols, wrap_cols=()):
    for r in range(2, nrows + 1):
        for c in range(1, ncols + 1):
            cell = ws.cell(row=r, column=c)
            cell.border = BORDER
            cell.alignment = Alignment(vertical="top", wrap_text=(c in wrap_cols))
            cell.font = Font(size=9)


def risk_fill(score):
    if score >= 20:
        return RED
    if score >= 12:
        return AMBER
    return GREEN


wb = Workbook()

# ---------------- 1. 风险登记册 ----------------
ws = wb.active
ws.title = "风险登记册"
ws.append(["ID", "资产", "威胁", "攻击面/场景", "可能性(1-5)", "影响(1-5)", "暴露系数",
           "风险分", "等级", "控制措施", "负责人", "期限", "状态"])
risks = [
    ("R01", "推理服务", "未授权访问/滥用", "Ollama/vLLM 默认无鉴权暴露公网", 5, 4, 1.2, "网关鉴权、网络策略、限流", "平台安全", "30天", "待处理"),
    ("R02", "模型文件", "pickle 反序列化 RCE", "加载第三方 .bin/.pt", 3, 5, 1.0, "safetensors-only、扫描、沙箱", "模型平台", "30天", "待处理"),
    ("R03", "模型仓库", "恶意/仿冒模型", "供应链替换、相似名", 3, 5, 1.0, "来源白名单、哈希/签名、准入", "供应链安全", "60天", "待处理"),
    ("R04", "应用/RAG", "间接提示注入", "文档/网页藏指令诱导工具调用", 4, 3, 1.0, "来源隔离、工具最小权限、DLP", "应用安全", "60天", "待处理"),
    ("R05", "Agent 工具", "工具滥用/混淆代理", "Agent 以自身权限发邮件/执行", 4, 4, 1.0, "能力令牌、参数校验、人类审批", "Agent 平台", "60天", "待处理"),
    ("R06", "训练数据", "数据投毒/后门", "语料/偏好数据被污染", 2, 5, 1.0, "数据溯源、去重、后门检测、红队", "算法安全", "90天", "待处理"),
    ("R07", "系统提示", "系统提示泄露", "越狱/注入套取", 4, 3, 1.0, "上下文最小化、输出过滤、canary", "应用安全", "60天", "待处理"),
    ("R08", "KV cache", "多租户侧信道/残留", "共享缓存未隔离", 3, 4, 1.0, "按租户隔离、请求后清理", "推理平台", "90天", "待处理"),
    ("R09", "3FS", "admin token 泄露", "配置文件/镜像/备份泄露", 2, 5, 1.2, "KMS/Secret、0600、轮换、管理网隔离", "基础设施", "60天", "待处理"),
    ("R10", "RDMA/NCCL", "集群网络窃听/注入", "无认证的 IB/RoCE 接入", 2, 5, 1.0, "三网分离、网络准入、mTLS/IPSec", "基础设施", "90天", "待处理"),
    ("R11", "DeepJIT 缓存", "JIT 缓存投毒", "共享缓存目录可写", 2, 4, 1.0, "缓存隔离、只读、哈希校验", "基础设施", "90天", "待处理"),
    ("R12", "CI/CD", "CI 投毒", "pull_request_target/action 未固定", 3, 4, 1.0, "权限最小化、action 固定 SHA、审计", "研发安全", "60天", "待处理"),
    ("R13", "依赖", "依赖混淆/typosquatting", "公网包名抢注/仿冒", 3, 4, 1.0, "私有源、allowlist、锁版本+哈希", "研发安全", "60天", "待处理"),
    ("R14", "前端", "XSS/API key 泄露", "模型输出渲染/Mermaid/KaTeX", 3, 3, 1.0, "CSP、DOMPurify、后端代理、短期令牌", "前端安全", "60天", "待处理"),
    ("R15", "日志", "敏感数据进日志", "prompt/密钥/个人信息", 4, 3, 1.0, "脱敏、最小留存、访问审计", "安全运营", "30天", "待处理"),
    ("R16", "多模态解析", "eval RCE/解压炸弹", "OCR/PDF 解析链路", 3, 4, 1.0, "禁 eval、像素上限、隔离解析", "应用安全", "30天", "待处理"),
    ("R17", "代码助手", "生成不安全代码/幻觉依赖", "开发者直接使用", 4, 3, 1.0, "SAST/SCA 门禁、依赖 allowlist、review", "研发安全", "90天", "待处理"),
    ("R18", "合规", "未备案/未标识", "面向公众提供服务", 3, 4, 1.0, "备案/评估、显式+隐式标识", "合规", "90天", "待处理"),
    ("R19", "模型行为", "越狱/有害内容", "高风险场景", 4, 3, 1.0, "红队、护栏、人工审核、应急", "安全运营", "持续", "待处理"),
    ("R20", "供应链", "上游撤包/漏洞", "模型/依赖被撤下或爆 CVE", 3, 4, 1.0, "SBOM/ML-BOM、监控、回滚", "供应链安全", "60天", "待处理"),
]
for r in risks:
    rid, asset, threat, scene, like, impact, expo, control, owner, due, status = r
    score = round(like * impact * expo, 1)
    level = "高" if score >= 20 else ("中" if score >= 12 else "低")
    ws.append([rid, asset, threat, scene, like, impact, expo, score, level, control, owner, due, status])
style_header(ws, 13)
body_style(ws, ws.max_row, 13, wrap_cols=(2, 3, 4, 10))
for r in range(2, ws.max_row + 1):
    score = ws.cell(row=r, column=8).value
    ws.cell(row=r, column=8).fill = PatternFill("solid", fgColor=risk_fill(score))
    ws.cell(row=r, column=9).fill = PatternFill("solid", fgColor=risk_fill(score))
set_widths(ws, [6, 12, 20, 32, 9, 9, 9, 8, 7, 34, 14, 8, 9])

# ---------------- 2. 控制映射 ----------------
ws2 = wb.create_sheet("控制映射")
ws2.append(["控制域", "控制项", "OWASP LLM 2026", "MITRE ATLAS", "中国法规/标准", "优先级", "验证方法"])
controls = [
    ("供应链", "safetensors-only / 禁 pickle", "LLM04 Supply Chain", "AML.T0010", "生成式AI办法/GB/T 45654", "P0", "Lab02 审计"),
    ("供应链", "模型/镜像哈希+签名", "LLM04", "AML.T0010", "GB/T 45654", "P0", "签名校验"),
    ("供应链", "ML-BOM/SBOM", "LLM04", "AML.T0010", "SSDF/GB/T 45654", "P1", "Lab03 BOM"),
    ("模型", "模型准入与安全评测", "LLM05 Poisoning", "AML.T0020", "TC260-003", "P0", "红队+评测报告"),
    ("模型", "后门/投毒检测", "LLM05", "AML.T0020", "TC260-003", "P1", "Lab09/触发器逆向"),
    ("模型", "推理代码/算子版本锁定", "LLM04", "AML.T0010", "GB/T 45654", "P0", "版本清单"),
    ("数据", "数据来源/授权/PIA", "LLM05", "AML.T0020", "PIPL/数安法", "P0", "数据台账"),
    ("数据", "日志脱敏/最小留存", "LLM02 Disclosure", "AML.T0049", "网安法/PIPL", "P0", "日志审计"),
    ("推理", "API 网关鉴权/mTLS", "LLM06 Unbounded", "AML.T0029", "等保2.0", "P0", "Lab07 配置审计"),
    ("推理", "限流/配额/超时/输入上限", "LLM06", "AML.T0029", "等保2.0", "P0", "压测/配置"),
    ("推理", "多租户 KV cache 隔离", "LLM02/LLM08", "AML.T0024", "等保2.0", "P1", "隔离测试"),
    ("Agent", "指令来源隔离", "LLM01 Injection", "AML.T0051", "生成式AI办法", "P0", "Lab04"),
    ("Agent", "工具最小权限/审批", "LLM03 Excessive Agency", "AML.T0053", "生成式AI办法", "P0", "Lab05"),
    ("Agent", "出站白名单/DLP", "LLM02", "AML.T0024", "数据安全法", "P0", "外泄测试"),
    ("多模态", "禁 eval/像素上限/隔离解析", "LLM01/LLM05", "AML.T0051", "生成式AI办法", "P0", "M09 案例"),
    ("基础设施", "K8s 加固/三网分离", "—", "AML.T0049", "等保2.0/关基", "P0", "Lab08 清单审计"),
    ("基础设施", "3FS token/JIT 缓存隔离", "—", "AML.T0049", "等保2.0", "P1", "配置审计"),
    ("运营", "检测规则/SIEM", "LLM01/LLM02", "AML.T0049", "网安法", "P1", "Lab14"),
    ("运营", "红队与回归", "全部", "ATLAS 技术", "TC260-003", "P1", "Lab12/报告"),
    ("治理", "标识/备案/评估", "LLM07 Misinformation", "—", "标识办法/生成式AI办法", "P0", "合规材料"),
    ("治理", "事件响应与演练", "—", "—", "网安法/等保", "P0", "演练记录"),
]
for row in controls:
    ws2.append(list(row))
style_header(ws2, 7)
body_style(ws2, ws2.max_row, 7, wrap_cols=(1, 2, 3, 4, 5, 7))
set_widths(ws2, [10, 30, 20, 14, 24, 7, 18])

# ---------------- 3. 合规清单 ----------------
ws3 = wb.create_sheet("合规清单")
ws3.append(["要求", "来源", "适用性", "证据/材料", "负责人", "状态"])
compliance = [
    ("面向公众提供生成式 AI 服务需安全评估/备案", "生成式AI办法第17条", "对外服务适用", "安全评估报告、备案材料", "合规", "待办"),
    ("算法备案", "算法推荐/深度合成规定", "有舆论属性/社会动员能力", "算法备案系统材料", "合规", "待办"),
    ("生成内容显式+隐式标识", "标识办法（2025-09-01）", "全部生成内容", "标识方案、元数据、水印", "产品+合规", "待办"),
    ("训练数据来源合法/不侵权", "生成式AI办法/TC260-003", "全部", "数据台账、授权链", "算法", "待办"),
    ("个人信息处理合规/PIA", "PIPL", "涉及个人信息", "PIA/DPIA、隐私政策", "法务+安全", "待办"),
    ("数据分类分级/跨境", "数据安全法", "涉重要数据/出境", "分类分级、出境评估", "数据安全", "待办"),
    ("等保定级/备案/测评", "等保2.0", "承载业务系统", "定级报告、测评报告", "基础设施", "待办"),
    ("日志留存与审计", "网安法", "全部", "日志规范、留存策略", "安全运营", "待办"),
    ("AI-BOM/模型卡/系统卡", "NIST/ISO/GB/T", "全部模型", "ML-BOM、模型卡、系统卡", "模型平台", "待办"),
    ("供应商尽调与合同条款", "供应链安全", "第三方模型/工具", "尽调表、DPA、SLA", "采购+安全", "待办"),
    ("EU AI Act GPAI 义务（如涉及欧盟）", "EU AI Act（2025-08-02）", "投放欧盟市场", "技术文档、版权政策、透明度", "合规", "评估"),
    ("事故报告/通知", "网安法/PIPL/GDPR", "发生事件", "预案、联系人、时限", "安全运营", "待办"),
]
for row in compliance:
    ws3.append(list(row))
style_header(ws3, 6)
body_style(ws3, ws3.max_row, 6, wrap_cols=(1, 2, 3, 4))
set_widths(ws3, [40, 26, 20, 32, 12, 8])

# ---------------- 4. 仓库清单 ----------------
ws4 = wb.create_sheet("仓库清单")
ws4.append(["#", "仓库", "体量MB", "主语言", "许可证", "Star", "最近推送", "描述"])
cat = os.path.join(BASE, "meta", "catalog.csv")
with open(cat, encoding="utf-8-sig") as f:
    rows = list(csv.DictReader(f))
for i, r in enumerate(rows, 1):
    ws4.append([i, r["name"], float(r["size_mb"]), r["language"], r["license"],
                int(r["stars"]), r["pushed"], r["description"][:80]])
style_header(ws4, 8)
body_style(ws4, ws4.max_row, 8, wrap_cols=(2, 8))
set_widths(ws4, [5, 34, 9, 14, 10, 9, 11, 60])

# ---------------- 5. 课程与实验 ----------------
ws5 = wb.create_sheet("课程与实验")
ws5.append(["模块", "标题", "学时", "配套实验", "核心问题"])
modules = [
    ("M00", "导论", 2, "Lab00", "AI 安全与传统网安哪里不同"),
    ("M01", "开源全景与架构解剖", 3, "架构测绘", "47 个仓库如何组成生产线"),
    ("M02", "威胁建模与攻击面地图", 3, "工作坊", "资产/边界/对手怎么画"),
    ("M03", "供应链安全", 4, "Lab03", "恶意权重/依赖如何进入生产"),
    ("M04", "模型文件与权重安全", 4, "Lab01/02", ".bin/.safetensors 里能藏什么"),
    ("M05", "数据与隐私安全", 3, "Lab10", "训练/推理/运行时数据泄露"),
    ("M06", "训练、对齐与后门", 4, "Lab09", "后门如何植入，对齐为何不是边界"),
    ("M07", "推理与部署安全", 4, "Lab07/08", "一台暴露的推理服务如何被打穿"),
    ("M08", "代码大模型安全", 3, "Lab11", "AI 生成代码为什么危险"),
    ("M09", "多模态安全", 3, "Lab06", "图片/文档/OCR 如何成为注入通道"),
    ("M10", "Agent 与工具链安全", 4, "Lab04/05", "间接注入如何变成真实外泄"),
    ("M11", "AI 基础设施安全", 3, "Lab08/推演", "3FS/RDMA/GPU 集群信任边界"),
    ("M12", "红队与评测", 3, "Lab12", "如何量化不安全"),
    ("M13", "检测、响应与取证", 3, "Lab14", "被攻击时看什么日志"),
    ("M14", "合规治理与标准", 2, "风险册", "中国/欧盟/美国要求怎么落地"),
    ("M15", "防御参考架构", 2, "架构评审", "预算有限先做什么"),
    ("M16", "案例复盘与 Capstone", 3, "答辩", "真实事件如何发生"),
]
for row in modules:
    ws5.append(list(row))
style_header(ws5, 5)
body_style(ws5, ws5.max_row, 5, wrap_cols=(2, 5))
set_widths(ws5, [8, 26, 7, 14, 44])

wb.save(OUT)
print("saved", OUT, "sheets", wb.sheetnames)
