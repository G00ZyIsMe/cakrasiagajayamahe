FROM debian:bookworm-slim

ARG SERVER_NAME=fleet-node
ENV SERVER_NAME=${SERVER_NAME}

RUN apt-get update && apt-get install -y --no-install-recommends \
      openssh-server python3 nginx ca-certificates && \
    rm -rf /var/lib/apt/lists/* && \
    mkdir -p /var/run/sshd /var/www/html/uploads /var/log/nginx && \
    echo 'root:y2kGarudaDemo' | chpasswd

COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh && \
    chmod 755 /var/www/html/uploads

EXPOSE 22 80
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
