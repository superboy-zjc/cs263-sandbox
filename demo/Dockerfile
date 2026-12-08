# The demo application on Linux, where the sandbox applies every
# operating-system control, including the system-call filter.
#
# Build from the repository root:
#   docker build -f demo/Dockerfile -t cs263-sandbox-demo .
FROM python:3.11-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app
COPY demo/requirements.txt demo/requirements.txt
RUN pip install -r demo/requirements.txt

COPY pyproject.toml README.md ./
COPY sandbox sandbox
COPY demo demo

# An unprivileged user; the working copy of the sample files lives in /tmp.
RUN useradd --create-home --uid 10001 analyst
USER analyst

EXPOSE 8263
HEALTHCHECK --interval=30s --timeout=5s --start-period=40s \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8263/api/health', timeout=3)"

# The container listens on every interface so the published port works.
# compose.yaml publishes that port on the host's loopback address only,
# which is why no access token is asked for.
CMD ["python", "-m", "demo", "--host", "0.0.0.0", "--no-token", \
     "--workspace", "/tmp/workspace"]
