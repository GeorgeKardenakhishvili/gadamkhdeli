FROM python:3.12-slim
COPY --from=ghcr.io/astral-sh/uv:0.5 /uv /usr/local/bin/uv
WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy PYTHONUNBUFFERED=1
COPY pyproject.toml uv.lock ./
COPY contracts ./contracts
COPY services ./services
RUN uv sync --frozen --no-dev --package postpurchase
ENV PATH="/app/.venv/bin:$PATH"
EXPOSE 8600
CMD ["sh", "-c", "uvicorn postpurchase_svc.main:app --host 0.0.0.0 --port ${PORT:-8600}"]
