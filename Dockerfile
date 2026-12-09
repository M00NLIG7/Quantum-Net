FROM rust:1.94.1-bookworm@sha256:6ae102bdbf528294bc79ad6e1fae682f6f7c2a6e6621506ba959f9685b308a55 AS rust
RUN --mount=type=secret,id=build_ca \
    if [ -s /run/secrets/build_ca ]; then \
      export SSL_CERT_FILE=/run/secrets/build_ca CURL_CA_BUNDLE=/run/secrets/build_ca; \
    fi; \
    RUSTUP_USE_CURL=1 rustup component add rustfmt clippy
WORKDIR /build
COPY examples/rust/ ./
COPY fixtures/ /fixtures/
RUN --mount=type=secret,id=build_ca \
    if [ -s /run/secrets/build_ca ]; then \
      export SSL_CERT_FILE=/run/secrets/build_ca CARGO_HTTP_CAINFO=/run/secrets/build_ca; \
    fi; \
    cargo fmt -- --check && cargo clippy --locked --all-targets -j2 -- -D warnings \
    && cargo test --locked -j2 && cargo build --release --locked -j2

FROM golang:1.27.5-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f AS go
ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOMAXPROCS=2
WORKDIR /build
COPY examples/go/ ./
COPY fixtures/ /fixtures/
COPY --from=rust /build/target/release/quantum-net /qnet-rust
RUN test -z "$(gofmt -l .)" && go vet -mod=readonly ./... \
    && go test -mod=readonly ./... && go build -mod=readonly -trimpath -buildvcs=false -o /qnet-go .

FROM ubuntu@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391 AS native
COPY --from=rust /etc/ssl/certs/ca-certificates.crt /tmp/bootstrap-ca.pem
# APT fetches as _apt, which must be able to read this public CA bundle.
RUN --mount=type=secret,id=build_ca,mode=0444 \
    CA_BUNDLE=/tmp/bootstrap-ca.pem; \
    if [ -s /run/secrets/build_ca ]; then CA_BUNDLE=/run/secrets/build_ca; fi; \
    sed -i -E 's#https?://(archive.ubuntu.com/ubuntu/?.*|security.ubuntu.com/ubuntu/?.*|ports.ubuntu.com/ubuntu-ports/?.*)#http://snapshot.ubuntu.com/ubuntu/20261201T000000Z/#' /etc/apt/sources.list.d/ubuntu.sources \
    && apt-get -o Acquire::https::CaInfo="$CA_BUNDLE" -o APT::Update::Error-Mode=any update \
    && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::https::CaInfo="$CA_BUNDLE" install -y --no-install-recommends build-essential cmake libssl-dev ca-certificates \
    && rm -rf /var/lib/apt/lists/* /tmp/bootstrap-ca.pem
ADD --checksum=sha256:162d5b510518ee5f285f82fa1f16402a885176e818bf1b1a4c3c91c9a2f01eae https://codeload.github.com/open-quantum-safe/liboqs/tar.gz/refs/tags/0.16.0 /tmp/liboqs.tar.gz
RUN tar -xzf /tmp/liboqs.tar.gz -C /tmp \
    && cmake -S /tmp/liboqs-0.16.0 -B /tmp/build -DBUILD_SHARED_LIBS=ON -DOQS_BUILD_ONLY_LIB=ON -DOQS_MINIMAL_BUILD='KEM_ml_kem_768;SIG_ml_dsa_65' -DCMAKE_INSTALL_PREFIX=/opt/oqs -DCMAKE_BUILD_TYPE=Release \
    && cmake --build /tmp/build -j2 && cmake --install /tmp/build

FROM ubuntu@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391
COPY --from=rust /etc/ssl/certs/ca-certificates.crt /tmp/bootstrap-ca.pem
RUN --mount=type=secret,id=build_ca,mode=0444 \
    CA_BUNDLE=/tmp/bootstrap-ca.pem; \
    if [ -s /run/secrets/build_ca ]; then CA_BUNDLE=/run/secrets/build_ca; fi; \
    sed -i -E 's#https?://(archive.ubuntu.com/ubuntu/?.*|security.ubuntu.com/ubuntu/?.*|ports.ubuntu.com/ubuntu-ports/?.*)#http://snapshot.ubuntu.com/ubuntu/20261201T000000Z/#' /etc/apt/sources.list.d/ubuntu.sources \
    && apt-get -o Acquire::https::CaInfo="$CA_BUNDLE" -o APT::Update::Error-Mode=any update \
    && DEBIAN_FRONTEND=noninteractive apt-get -o Acquire::https::CaInfo="$CA_BUNDLE" install -y --no-install-recommends python3 python3-venv libssl3t64 ca-certificates iproute2 tcpdump \
    && rm -rf /var/lib/apt/lists/* /tmp/bootstrap-ca.pem \
    && python3 -m venv /opt/venv
COPY --from=native /opt/oqs /opt/oqs
COPY --from=go /qnet-rust /usr/local/bin/qnet-rust
COPY --from=go /qnet-go /usr/local/bin/qnet-go
ENV PATH=/opt/venv/bin:$PATH PYTHONPATH=/app:/app/examples/python PYTHONDONTWRITEBYTECODE=1 \
    OQS_INSTALL_PATH=/opt/oqs LD_LIBRARY_PATH=/opt/oqs/lib PYOQS_VERSION=runtime-install-disabled
WORKDIR /app
COPY examples/python/requirements.txt /app/examples/python/requirements.txt
COPY tests/requirements.txt /app/tests/requirements.txt
RUN --mount=type=secret,id=build_ca \
    if [ -s /run/secrets/build_ca ]; then export PIP_CERT=/run/secrets/build_ca; fi; \
    pip install --no-cache-dir --only-binary=:all: --require-hashes -r /app/examples/python/requirements.txt -r /app/tests/requirements.txt
COPY examples/python /app/examples/python
COPY tools /app/tools
COPY run.py /app/run.py
COPY tls_pilot.py /app/tls_pilot.py
COPY fixtures /app/fixtures
COPY scenarios /app/scenarios
COPY tests /app/tests
COPY schemas /app/schemas
COPY tls /app/tls
COPY LICENSE /app/LICENSE
COPY docs/licensing.md docs/dependencies.md docs/security.md /app/docs/
RUN python -c "from quantum_net.crypto import load_oqs; load_oqs()"
CMD ["python", "-m", "quantum_net", "--help"]
