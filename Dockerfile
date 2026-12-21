# Explicit Python patch and Debian release; update this pin with runtime tests.
FROM python:3.13.18-slim-trixie

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends libsodium23 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/shadowsocksr
COPY . /opt/shadowsocksr

# An empty working directory avoids auto-loading the repository's example
# config. Optional DNS_ADDR settings create dns.conf here, not in /etc.
RUN mkdir -p /var/lib/shadowsocksr /etc/shadowsocksr
WORKDIR /var/lib/shadowsocksr

EXPOSE 51348/tcp 51348/udp
ENTRYPOINT ["python3", "/opt/shadowsocksr/docker-entrypoint.py"]
