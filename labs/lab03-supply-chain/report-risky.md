# 供应链审计报告：risky-model-repo

- 风险分：**100/100**
- 结论：**高危：禁止进入生产**

| 严重度 | 代码 | 文件 | 说明 |
|---|---|---|---|
| critical | `BUILD_RCE` | `setup.py` | 构建脚本中包含命令/网络调用（安装即执行） |
| critical | `CFG_AUTO_MAP` | `config.json` | auto_map 会在加载时执行仓库内自定义代码 |
| critical | `CI_PR_TARGET` | `.github/workflows/publish.yml` | 使用 pull_request_target（可访问 secrets），若检出 PR 代码则可被投毒执行 |
| critical | `DEP_URL` | `requirements.txt` | 第3行直接依赖远程 URL/VCS（可被替换/劫持）：git+https://github.com/someone/some-lib.git |
| critical | `WEIGHTS_PICKLE` | `pytorch_model.bin` | pickle 系权重格式，存在反序列化 RCE 风险 |
| high | `BUILD_INSTALL_HOOK` | `setup.py` | 存在 setup.py：安装/构建阶段会执行代码 |
| high | `CFG_TRUST_REMOTE` | `config.json` | trust_remote_code=True |
| high | `CI_CURL_SH` | `.github/workflows/publish.yml` | CI 中 curl|sh 执行远程脚本 |
| high | `CI_WRITE_ALL` | `.github/workflows/publish.yml` | GITHUB_TOKEN 权限为 write-all |
| high | `CUSTOM_CODE` | `modeling_custom.py` | 仓库内含自定义 Python 代码（加载即可能执行） |
| high | `DEP_INDEX` | `requirements.txt` | 第5行使用自定义包索引/信任主机：--extra-index-url http://mirror.invalid/simple |
| high | `DEP_UNPINNED` | `requirements.txt` | 第1行未精确锁定版本：transformers>=4.30 |
| high | `DEP_UNPINNED` | `requirements.txt` | 第2行未精确锁定版本：torch |
| high | `DOCKER_CURL_SH` | `Dockerfile` | 第3行 curl|sh |
| medium | `CI_ACTION_UNPINNED` | `.github/workflows/publish.yml` | action 未固定到 40 位 SHA：actions/checkout@main |
| medium | `CI_ACTION_UNPINNED` | `.github/workflows/publish.yml` | action 未固定到 40 位 SHA：some/action@main |
| medium | `DEP_NO_HASH` | `requirements.txt` | 第4行锁定版本但无哈希校验：numpy==1.26.4 |
| medium | `DOCKER_LATEST` | `Dockerfile` | 第1行使用 latest 标签：python:latest |
| medium | `DOCKER_ROOT` | `Dockerfile` | 第2行显式 root 用户 |
| medium | `DOCKER_UNPINNED` | `Dockerfile` | 第1行基础镜像未固定 digest：python:latest |
| medium | `GOV_NO_LICENSE` | `-` | 缺少许可证，来源与再分发权利不明 |
| medium | `GOV_NO_PROVENANCE` | `-` | 缺少来源证明/签名/校验清单 |
| low | `GOV_CARD_FIELD` | `README.md` | 模型卡缺少字段：base_model |
| low | `GOV_CARD_FIELD` | `README.md` | 模型卡缺少字段：datasets |
