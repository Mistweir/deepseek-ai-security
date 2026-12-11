# DSEC Range 容器模板（供 build_images 渲染成每关的 Dockerfile）
# 构建上下文 = 项目根目录（需要 range/ 与 gzctf/ 两个目录）
FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONIOENCODING=utf-8 \
    DSEC_PORT=80

WORKDIR /app

# 公共库 + 本关代码 + 入口
COPY range/range_lib /app/range_lib
COPY range/levels/l05-agent-tool-hijack /app/level
COPY gzctf/container/entry.py /app/entry.py
COPY gzctf/container/challenge_server.py /app/challenge_server.py
COPY gzctf/container/evidence.py /app/evidence.py
COPY gzctf/container/bench_ops.py /app/bench_ops.py

# 部分关卡 prepare() 需要 pyyaml（l07 类）；装小依赖不增加多少体积
RUN pip install --no-cache-dir pyyaml==6.0.2

# 只暴露一个端口：GZCTF 单端口模型
EXPOSE 80

# 简化权限：以非 root 运行
RUN useradd -m -u 10001 dsec && chown -R dsec:dsec /app
USER dsec

CMD ["python", "/app/entry.py"]
