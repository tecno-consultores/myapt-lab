# Testing — `myapt-lab`

- Contract: `QA-LAB-11X-STD` (`QA_MAX_CONCURRENT_CONTAINERS=1`, `:ro` upstream mount, Zero-Footprint SHA-256 verification before/after).
- Container isolation: `--network none --read-only --cap-drop=ALL --security-opt=no-new-privileges:true`, non-root UID/GID.
- Dual-UX verification: `./harness/run-lab.sh --json all` emits minified JSON (`<= 2048 B` PASS, `<= 8192 B` FAIL, `0` ANSI, exit `0/1/2`) reporting `32/32` scenarios `PASS`.
