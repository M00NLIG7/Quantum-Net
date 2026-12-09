FROM golang:1.27.5-bookworm@sha256:d4287285014a0f2664e06158c254c19ac707abbdc2120e66cf6a5b6b6d29ed8f AS deps
ARG TARGETARCH
COPY tls/inputs.py tls/dependencies.lock.json /build/
COPY --from=inputs / /inputs/
RUN python3 /build/inputs.py extract --directory /inputs --architecture "$TARGETARCH" --destination /opt/pilot/deps \
    && dpkg -i /inputs/debs/"$TARGETARCH"/*.deb \
    && rm -rf /inputs
WORKDIR /opt/pilot/deps/openssl-3.5.10
RUN ./Configure --prefix=/opt/pilot/openssl --libdir=lib --openssldir=/opt/pilot/openssl/ssl no-shared no-tests \
    && make -j2 && make install_sw
WORKDIR /opt/pilot/deps/iproute2-7.3.0
RUN make -j2 SUBDIRS='lib tc' TC_CONFIG_NO_XT=y \
    && mkdir -p /opt/pilot/bin && install -m 0755 tc/tc /opt/pilot/bin/tc
RUN python3 - <<'PY'
import json
from pathlib import Path
lock = json.loads(Path('/build/dependencies.lock.json').read_text())
for name in ('tlsfuzzer', 'tlslite-ng'):
    source = next(item for item in lock['sources'] if item['name'] == name)
    Path('/opt/pilot/' + name).symlink_to('/opt/pilot/deps/' + source['root'])
PY
ENV PATH=/opt/pilot/bin:/opt/pilot/openssl/bin:$PATH \
    OPENSSL_CONF=/dev/null \
    PYTHONPATH=/opt/pilot/deps/python:/opt/pilot/tlsfuzzer:/opt/pilot/tlslite-ng \
    PYTHONDONTWRITEBYTECODE=1 \
    GOTOOLCHAIN=local CGO_ENABLED=0 GOMAXPROCS=2 GODEBUG=""
WORKDIR /app
COPY LICENSE /opt/pilot/licenses/quantum-net/LICENSE
COPY docs/licensing.md /opt/pilot/licenses/quantum-net/SCOPE.md

FROM deps AS pilot
ARG SOURCE_REV=development
ARG LOCK_SHA
LABEL quantum-net.tls.source=$SOURCE_REV quantum-net.tls.lock=$LOCK_SHA
COPY tls /build/tls
COPY schemas /build/schemas
COPY fixtures /build/fixtures
WORKDIR /build/tls
RUN --mount=type=tmpfs,target=/tmp/pilot-go-cache GOCACHE=/tmp/pilot-go-cache python3 build.py
WORKDIR /app
CMD ["tls-go", "describe"]
