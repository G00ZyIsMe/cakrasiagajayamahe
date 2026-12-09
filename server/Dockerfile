# Python matches the native demo venv (3.10.12). Supported: 3.10-3.12; bump
# demo and image together (docs/DEPLOY-FRESH-SERVER.md 1.2). bookworm pinned
# because the docker-ce apt line below is hardcoded to bookworm.
ARG PYTHON_VERSION=3.10
FROM python:${PYTHON_VERSION}-slim-bookworm
WORKDIR /app
ENV PYTHONUNBUFFERED=1
# openssh-client: ssh-keygen untuk generate ed25519 keypair panel
# docker-cli: orchestrator spawn disposable sandbox worker container (docker run).
RUN apt-get update && apt-get install -y --no-install-recommends openssh-client ca-certificates curl \
    && install -m 0755 -d /etc/apt/keyrings \
    && curl -fsSL https://download.docker.com/linux/debian/gpg -o /etc/apt/keyrings/docker.asc \
    && echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/debian bookworm stable" > /etc/apt/sources.list.d/docker.list \
    && apt-get update && apt-get install -y --no-install-recommends docker-ce-cli \
    && rm -rf /var/lib/apt/lists/*
COPY server/requirements.txt /app/server/requirements.txt
RUN pip install --no-cache-dir -r /app/server/requirements.txt
COPY server/ ./server/
COPY agent/ /app/agent/
COPY tools/ /app/tools/
COPY deploy/uvicorn-log.json /app/deploy/uvicorn-log.json
EXPOSE 8000
# Same tuning as the systemd unit (docs/DEPLOY-FRESH-SERVER.md 8.1). 0.0.0.0 is
# the container interface only; publish the port behind a TLS proxy.
CMD ["uvicorn", "server.app:app", "--host", "0.0.0.0", "--port", "8000", \
     "--proxy-headers", \
     "--ws-ping-interval", "30", "--ws-ping-timeout", "60", \
     "--ws-per-message-deflate", "false", "--ws-max-size", "25165824", \
     "--timeout-keep-alive", "30", "--timeout-graceful-shutdown", "10", \
     "--log-config", "/app/deploy/uvicorn-log.json"]
