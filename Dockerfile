# Multi-stage Dockerfile for the Litatoli CLI

# Pinned base image (not `rust:latest`) so the shipped verifier binary is
# reproducible across builds. It is the workspace's `rust-version`, and CI
# fails when the two differ: an image older than the source cannot build it
# (1.83 could not — the code calls APIs stabilised in 1.87). Bump both together.
ARG RUST_IMAGE=rust:1.89-bookworm

# Stage 1: Builder
FROM ${RUST_IMAGE} as builder

WORKDIR /workspace

# Install build dependencies
RUN apt-get update && apt-get install -y \
    pkg-config \
    libssl-dev \
    && rm -rf /var/lib/apt/lists/*

# Copy workspace files (including the committed Cargo.lock)
COPY Cargo.toml Cargo.lock ./
COPY core ./core
COPY cli ./cli

# Build against the pinned lockfile so the dependency graph is deterministic.
RUN cargo build --release --workspace --locked

# Stage 2: Development/Testing
FROM ${RUST_IMAGE}

WORKDIR /workspace

# Install development dependencies
RUN apt-get update && apt-get install -y \
    pkg-config \
    libssl-dev \
    curl \
    git \
    && rm -rf /var/lib/apt/lists/*

# Copy built artifacts from builder
COPY --from=builder /workspace/target ./target
# Both paths in the builder: a bare `Cargo.lock` here means the builder's /Cargo.lock,
# which does not exist, and the default build failed on it.
COPY --from=builder /workspace/Cargo.toml /workspace/Cargo.lock ./
COPY --from=builder /workspace/core ./core
COPY --from=builder /workspace/cli ./cli

# Default command: sleep for exec mode
CMD ["sleep", "infinity"]
