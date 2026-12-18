FROM rust:1.96.0-slim-bookworm AS builder
WORKDIR /work
COPY Cargo.toml Cargo.lock rustfmt.toml deny.toml ./
COPY src ./src
RUN cargo build --release

FROM scratch
COPY --from=builder /work/target/release/corona /corona
COPY LICENSE THIRD_PARTY_NOTICES.md /licenses/
ENTRYPOINT ["/corona"]
