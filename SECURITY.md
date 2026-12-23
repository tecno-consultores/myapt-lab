# Security — `myapt-lab`

- Synthetic `FAKE_TEST_ONLY_*` markers only (`SEC-06`); zero real credentials, tokens, or private keys.
- Fail-closed if any upstream `.env*` file has permissions looser than `0600` (`SEC-01`), with `/dev/null` bind masks.
- Strict non-root read-only offline container execution (`--network none --read-only --cap-drop=ALL --security-opt=no-new-privileges:true`, zero `/var/run/docker.sock`).
