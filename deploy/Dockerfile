FROM debian:bullseye-slim
RUN sed -i 's|deb.debian.org|mirrors.aliyun.com|g' /etc/apt/sources.list && \
    apt-get update && apt-get install -y --no-install-recommends ca-certificates && \
    rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY proxy_exit /app/
RUN chmod +x /app/proxy_exit
COPY server.crt server.key /app/
EXPOSE 8080
ENTRYPOINT ["/app/proxy_exit"]
CMD ["--ca-cert=/app/server.crt", "--ca-key=/app/server.key"]
