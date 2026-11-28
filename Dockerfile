FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
    && useradd -u 10001 -r -s /sbin/nologin sentinel

COPY src/ ./src/
COPY config.yaml.example ./config.yaml.example

USER 10001:10001
EXPOSE 9418

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:9418/healthz', timeout=3)" || exit 1

ENTRYPOINT ["python3", "/app/src/ha_drift_sentinel.py"]
CMD ["--config", "/config/config.yaml", "--serve"]
