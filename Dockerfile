FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 KASIRU_CONF_DIR=/data/conf KASIRU_STATE_DIR=/data/state
WORKDIR /app
COPY deploy/requirements.lock ./
RUN pip install --no-cache-dir --require-hashes -r requirements.lock \
 && pip install --no-cache-dir --no-deps "uk_core_news_lg @ https://github.com/explosion/spacy-models/releases/download/uk_core_news_lg-3.8.0/uk_core_news_lg-3.8.0-py3-none-any.whl#sha256=60b56f8fa5525925cf8e6266a80e907431c3d475f874c75c68b62f3e12620b0b"
COPY pyproject.toml README.md ./
COPY kasiru ./kasiru
RUN pip install --no-cache-dir --no-deps . \
 && useradd --uid 10001 --create-home kasiru && mkdir -p /data/conf /data/state && chown -R kasiru /data
USER kasiru
VOLUME /data
EXPOSE 8081
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s \
  CMD python -c "import urllib.request as u; u.urlopen('http://127.0.0.1:8081/health', timeout=4)"
CMD ["kasiru", "serve"]
