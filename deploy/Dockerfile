FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f
WORKDIR /app
COPY --chmod=0555 proxy_exit /app/proxy_exit
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/app/proxy_exit"]
CMD ["--listen=0.0.0.0:8080"]
