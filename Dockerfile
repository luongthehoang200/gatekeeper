# Small, non-root, read-only image.
FROM python:3.13-slim AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 GK_ENV=prod GK_DB=/data/gatekeeper.db
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY gatekeeper ./gatekeeper
COPY policies ./policies
COPY data ./data
RUN useradd --uid 10001 --no-create-home gk && mkdir /data && chown gk /data
USER 10001
EXPOSE 8000
HEALTHCHECK CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8000/healthz')"
CMD ["uvicorn", "gatekeeper.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers"]
