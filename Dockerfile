# syntax=docker/dockerfile:1
# Static musl binary on a distroless, non-root base. Same CLI and config as the binary.
FROM rust:1.100-alpine AS build
RUN apk add --no-cache musl-dev build-base cmake perl
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p openfirewall \
 && cp target/release/openfirewall /openfirewall

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /openfirewall /openfirewall
ENV OPENFIREWALL_CONFIG=/config
USER nonroot:nonroot
ENTRYPOINT ["/openfirewall"]
CMD ["run"]
