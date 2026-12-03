FROM python:3.11.9-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONPATH=/app/src

WORKDIR /app

COPY requirements.txt pyproject.toml ./
RUN pip install --no-cache-dir -r requirements.txt

COPY src/ ./src/
COPY tests/ ./tests/

RUN useradd --create-home --shell /bin/bash appuser \
    && mkdir -p /app/artifacts \
    && chown -R appuser:appuser /app

USER appuser

CMD ["python", "-m", "yubi_voice_audit", "run", "--sample-size", "10000", "--out", "/app/artifacts"]
