FROM python:3.11.9-slim@sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc
RUN useradd -m app
USER app
WORKDIR /app
COPY --chown=app:app . /app
CMD ["python", "serve.py"]
