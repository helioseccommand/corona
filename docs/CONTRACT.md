# corona CLI & Environment Contract (v1)

Replacement for `infra/caddy/edge_acme.py`:

- **Subcommands:** `ensure`, `loop`, `preflight`, `status`, `prune-caddy-certs` (exit codes `0`, `1`, `2`).
- **Key types:** Defaults to `p384` (ECDSA P-384 / ES384); preserves existing `p256` account keys while issuing `p384` leaves.
- **Filesystem:** Atomic `0600` writes for `${ACME_STATE_DIR}/account.key` and `${ACME_CERT_DIR}/{cert,key}.pem`; writes self-signed placeholder cert on cold-boot failure so Caddy can start.
- **Integration touchpoints in `heliosphere_command`:** `infra/caddy/Dockerfile`, `infra/caddy/entrypoint.sh`, `infra/host/aegis-lib/certs.sh`, `backend/tests/unit/services/test_network_topology.py`.
