FROM python:3.11-slim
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
EXPOSE 8000
CMD ["uvicorn", "server.app:app", "--host", "0.0.0.0", "--port", "8000"]
