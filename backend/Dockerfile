# SentinelQA API image (development).
# A slimmer multi-stage production image is a possible later improvement.
FROM python:3.12.10-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PLAYWRIGHT_BROWSERS_PATH=/ms-playwright

WORKDIR /app

# Run as an unprivileged user, never as root.
RUN useradd --create-home --uid 10001 appuser

# Install dependencies first so Docker can reuse this layer when only code changes.
COPY requirements.txt requirements-dev.txt ./
RUN pip install -r requirements.txt -r requirements-dev.txt

# Chromium for the Playwright QA suites, plus the Linux libraries it needs.
# Installed as root into a shared folder so the unprivileged user can run it.
# /data/artifacts holds screenshots of failed tests (a Docker volume).
RUN playwright install --with-deps chromium \
    && mkdir -p /data/artifacts \
    && chown appuser:appuser /data/artifacts

# axe-core for the accessibility test, verified against npm's published checksum.
# If the download fails the image still builds; that one test then reports "skipped".
COPY scripts/fetch_axe.py /tmp/fetch_axe.py
RUN python /tmp/fetch_axe.py || echo "WARNING: axe-core was not installed; the accessibility scan will be skipped"

COPY . .

USER appuser
EXPOSE 8000

# Apply database migrations, then start the API.
CMD ["sh", "-c", "alembic upgrade head && uvicorn app.main:app --host 0.0.0.0 --port 8000"]
