# 建置時請以 --build-arg 指定已核准的映像摘要，例如 python:3.13-slim@sha256:...
ARG PYTHON_IMAGE=python:3.13-slim
ARG UV_IMAGE=ghcr.io/astral-sh/uv:0.9
FROM ${UV_IMAGE} AS uv

FROM ${PYTHON_IMAGE} AS build
COPY --from=uv /uv /usr/local/bin/uv
# 預先編譯 bytecode：每筆請求都啟動新直譯器，而執行期檔案系統唯讀
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never
WORKDIR /app
COPY pyproject.toml uv.lock README.md ./
RUN uv sync --frozen --no-dev --no-install-project
COPY src ./src
RUN uv sync --frozen --no-dev --no-editable \
 && rm -rf /app/.venv/lib/python*/site-packages/llm_gateway/devtools

FROM ${PYTHON_IMAGE}
COPY --from=build /app/.venv /app/.venv
COPY deploy/healthcheck.py /app/healthcheck.py
ENV PATH=/app/.venv/bin:$PATH PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app
# 各服務的 UID 由 Compose 指定；此處只確保預設不是 root
USER 65534:65534
CMD ["python", "-c", "raise SystemExit('請由 Compose 指定服務')"]
