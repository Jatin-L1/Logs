FROM python:3.12-slim AS builder
COPY --from=ghcr.io/astral-sh/uv:0.11 /uv /usr/local/bin/uv
WORKDIR /app
ENV UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
COPY pyproject.toml uv.lock README.md ./
RUN --mount=type=secret,id=build_ca \
    if [ -f /run/secrets/build_ca ]; then export SSL_CERT_FILE=/run/secrets/build_ca; fi \
    && uv sync --locked --no-dev --no-install-project
COPY src ./src
RUN --mount=type=secret,id=build_ca \
    if [ -f /run/secrets/build_ca ]; then export SSL_CERT_FILE=/run/secrets/build_ca; fi \
    && uv sync --locked --no-dev --no-editable

FROM python:3.12-slim
WORKDIR /app
RUN groupadd --gid 10001 logguard \
    && useradd --uid 10001 --gid 10001 --no-create-home logguard \
    && install -d -m 0700 -o 10001 -g 10001 /state
COPY --from=builder /app/.venv /app/.venv
COPY --chown=10001:10001 examples ./examples
ENV PATH="/app/.venv/bin:$PATH" LOGGUARD_STATE_DIR=/state PYTHONUNBUFFERED=1
USER 10001:10001
EXPOSE 3000
HEALTHCHECK --interval=30s --timeout=3s CMD ["python", "-c", "import os, urllib.request; token=os.getenv('LOGGUARD_WEB_TOKEN'); req=urllib.request.Request('http://127.0.0.1:3000/', headers={'Authorization': 'Bearer '+token} if token else {}); urllib.request.urlopen(req, timeout=2)"]
ENTRYPOINT ["logguard"]
CMD ["serve", "--host", "0.0.0.0", "--port", "3000", "--root", "/app"]
