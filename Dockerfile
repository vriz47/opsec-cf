FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    tor curl ca-certificates procps iproute2 util-linux dnsutils git bash && \
    rm -rf /var/lib/apt/lists/*
COPY . /opt/opsec-cf
RUN chmod +x /opt/opsec-cf/opsec /opt/opsec-cf/cf-entrypoint.sh
WORKDIR /opt/opsec-cf
EXPOSE 8080
CMD ["/opt/opsec-cf/cf-entrypoint.sh"]
