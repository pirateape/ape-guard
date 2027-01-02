# =============================================================================
# ApeGuard — Multi-stage Docker build
# =============================================================================
# Stage 1: Build the binary
FROM rust:1.100-slim-bookworm AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    pkg-config libssl-dev && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY Cargo.toml Cargo.lock ./
# A workspace member, so Cargo needs it to read Cargo.toml
COPY fuzz/ fuzz/
RUN mkdir src && echo "fn main() {}" > src/main.rs
RUN cargo build --release --locked 2>/dev/null || true
RUN rm -rf src

COPY src/ src/
COPY policies/ policies/
RUN touch src/main.rs && cargo build --release --locked

# =============================================================================
# Stage 2: Runtime image with scanner tools
FROM debian:bookworm-slim

SHELL ["/bin/bash", "-o", "pipefail", "-c"]

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    git \
    curl \
    jq \
    unzip \
    python3 \
    python3-pip \
    python3-venv \
    && rm -rf /var/lib/apt/lists/*

# Install Betterleaks (Layer 1) with checksum verification from upstream checksums file
ARG TARGETARCH
ARG BETTERLEAKS_VERSION=2.0.3
RUN ARCH=${TARGETARCH:-amd64} && \
    case "$ARCH" in \
      amd64) BL_ARCH="x64" ;; \
      arm64) BL_ARCH="arm64" ;; \
      *) echo "Unsupported arch: $ARCH"; exit 1 ;; \
    esac && \
    TARBALL="betterleaks_${BETTERLEAKS_VERSION}_linux_${BL_ARCH}.tar.gz" && \
    curl -sSfLO "https://github.com/betterleaks/betterleaks/releases/download/v${BETTERLEAKS_VERSION}/${TARBALL}" && \
    curl -sSfLO "https://github.com/betterleaks/betterleaks/releases/download/v${BETTERLEAKS_VERSION}/checksums.txt" && \
    grep " ${TARBALL}\$" "checksums.txt" | sha256sum -c - && \
    tar xz -f "${TARBALL}" -C /usr/local/bin betterleaks && \
    rm -f "${TARBALL}" "checksums.txt"

# Install Trivy (Layer 3 + 4) with checksum verification from upstream checksums file
ARG TARGETARCH
ARG TRIVY_VERSION=0.70.0
RUN ARCH=${TARGETARCH:-amd64} && \
    case "$ARCH" in \
      amd64) TV_ARCH="64bit" ;; \
      arm64) TV_ARCH="ARM64" ;; \
      *) echo "Unsupported arch: $ARCH"; exit 1 ;; \
    esac && \
    TARBALL="trivy_${TRIVY_VERSION}_Linux-${TV_ARCH}.tar.gz" && \
    curl -sSfLO "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/${TARBALL}" && \
    curl -sSfLO "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_checksums.txt" && \
    grep " ${TARBALL}\$" "trivy_${TRIVY_VERSION}_checksums.txt" | sha256sum -c - && \
    tar xz -f "${TARBALL}" -C /usr/local/bin trivy && \
    rm -f "${TARBALL}" "trivy_${TRIVY_VERSION}_checksums.txt"

# Install Semgrep (Layer 2) — pinned version in virtualenv to avoid PEP 668 conflicts
ARG SEMGREP_VERSION=1.188.0
RUN python3 -m venv /opt/semgrep && \
    /opt/semgrep/bin/pip install --no-cache-dir "semgrep==${SEMGREP_VERSION}" && \
    ln -sf /opt/semgrep/bin/semgrep /usr/local/bin/semgrep

# Install Nuclei (Layer 5) with checksum verification from upstream checksums file
ARG TARGETARCH
ARG NUCLEI_VERSION=3.8.0
RUN ARCH=${TARGETARCH:-amd64} && \
    ZIPFILE="nuclei_${NUCLEI_VERSION}_linux_${ARCH}.zip" && \
    curl -sSfLO "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/${ZIPFILE}" && \
    curl -sSfLO "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_checksums.txt" && \
    grep " ${ZIPFILE}\$" "nuclei_${NUCLEI_VERSION}_checksums.txt" | sha256sum -c - && \
    unzip -o "${ZIPFILE}" nuclei -d /usr/local/bin/ && \
    rm -f "${ZIPFILE}" "nuclei_${NUCLEI_VERSION}_checksums.txt"

# Install TruffleHog (Layer 1), Syft (Layer 7) and OSV-Scanner (Layer 14) with checksum verification
ARG TARGETARCH
ARG TRUFFLEHOG_VERSION=3.100.2
ARG SYFT_VERSION=1.58.0
ARG OSV_SCANNER_VERSION=2.8.1
RUN ARCH=${TARGETARCH:-amd64} && \
    fetch() { \
      curl -sSfLO "https://github.com/$1/$3" && \
      curl -sSfLO "https://github.com/$1/$2" && \
      grep " $3\$" "$2" | sha256sum -c - && rm -f "$2"; \
    } && \
    fetch "trufflesecurity/trufflehog/releases/download/v${TRUFFLEHOG_VERSION}" \
      "trufflehog_${TRUFFLEHOG_VERSION}_checksums.txt" "trufflehog_${TRUFFLEHOG_VERSION}_linux_${ARCH}.tar.gz" && \
    fetch "anchore/syft/releases/download/v${SYFT_VERSION}" \
      "syft_${SYFT_VERSION}_checksums.txt" "syft_${SYFT_VERSION}_linux_${ARCH}.tar.gz" && \
    fetch "google/osv-scanner/releases/download/v${OSV_SCANNER_VERSION}" \
      "osv-scanner_SHA256SUMS" "osv-scanner_linux_${ARCH}" && \
    tar xz -f trufflehog_*.tar.gz -C /usr/local/bin trufflehog && \
    tar xz -f syft_*.tar.gz -C /usr/local/bin syft && \
    install -m 755 "osv-scanner_linux_${ARCH}" /usr/local/bin/osv-scanner && \
    rm -f trufflehog_*.tar.gz syft_*.tar.gz osv-scanner_linux_*

# Install Checkov (Layers 6 + 10) and zizmor (Layer 13), each in its own virtualenv
ARG CHECKOV_VERSION=3.4.20
ARG ZIZMOR_VERSION=1.34.0
RUN for tool in "checkov==${CHECKOV_VERSION}" "zizmor==${ZIZMOR_VERSION}"; do \
      name="${tool%%=*}" && \
      python3 -m venv "/opt/${name}" && \
      "/opt/${name}/bin/pip" install --no-cache-dir "${tool}" && \
      ln -sf "/opt/${name}/bin/${name}" "/usr/local/bin/${name}" || exit 1; \
    done

# Who made the tools in this image, and where their source code is
COPY LICENSE /usr/share/doc/apeguard/LICENSE
RUN printf '%s\n' \
    "The scanners in this image are unchanged and have their own licenses:" \
    "Betterleaks ${BETTERLEAKS_VERSION}, MIT: https://github.com/betterleaks/betterleaks/tree/v${BETTERLEAKS_VERSION}" \
    "TruffleHog ${TRUFFLEHOG_VERSION}, AGPL-3.0: https://github.com/trufflesecurity/trufflehog/tree/v${TRUFFLEHOG_VERSION}" \
    "Semgrep ${SEMGREP_VERSION}, LGPL-2.1: https://github.com/semgrep/semgrep/tree/v${SEMGREP_VERSION}" \
    "Trivy ${TRIVY_VERSION}, Apache-2.0: https://github.com/aquasecurity/trivy/tree/v${TRIVY_VERSION}" \
    "Nuclei ${NUCLEI_VERSION}, MIT: https://github.com/projectdiscovery/nuclei/tree/v${NUCLEI_VERSION}" \
    "Checkov ${CHECKOV_VERSION}, Apache-2.0: https://github.com/bridgecrewio/checkov/tree/${CHECKOV_VERSION}" \
    "Syft ${SYFT_VERSION}, Apache-2.0: https://github.com/anchore/syft/tree/v${SYFT_VERSION}" \
    "zizmor ${ZIZMOR_VERSION}, MIT: https://github.com/zizmorcore/zizmor/tree/v${ZIZMOR_VERSION}" \
    "OSV-Scanner ${OSV_SCANNER_VERSION}, Apache-2.0: https://github.com/google/osv-scanner/tree/v${OSV_SCANNER_VERSION}" \
    > /usr/share/doc/apeguard/THIRD-PARTY

LABEL org.opencontainers.image.source="https://github.com/pirateape/ape-guard" \
      org.opencontainers.image.description="ApeGuard security scanner with its scanners" \
      org.opencontainers.image.licenses="Elastic-2.0"

COPY --from=builder /app/target/release/apeguard /usr/local/bin/apeguard

# Create a non-root user for security
# The home folder is not the scanned one, because ApeGuard reads its settings there.
# Everyone can write to it, for `docker run --user`.
RUN groupadd -r apeguard && useradd -r -g apeguard -d /home/apeguard -s /sbin/nologin apeguard && \
    mkdir -p /target && chown -R apeguard:apeguard /target && \
    install -d -m 1777 /home/apeguard
ENV HOME=/home/apeguard

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD apeguard version > /dev/null || exit 1

USER apeguard
WORKDIR /target
ENTRYPOINT ["apeguard"]
CMD ["scan", "."]
