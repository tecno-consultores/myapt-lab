# Changelog

## [0.2.0] - 2026-12-28

### Added
- Scenarios `33`–`35` (`35/35` total) covering unmocked offline `apt-mark hold`/`unhold` + `list --held` + `context.held_count`, CLI hold guardrails (`MYAPT_READ_ONLY=1`, non-root, `-o` injection), and Debian `13` (`trixie`) / Ubuntu `26.04` (`resolute`) PPA + `D-01 OPT-B` proxy matrix.

### Changed
- Derived expected `myapt` version dynamically from `myapt.__version__` (with SemVer validation) in `03-a03-env-myapt-json-contract` instead of hardcoding `0.1.0`.
- Extended `28-e05-hostgrid-day2-gate` to assert HostGrid Day-2 blocking across all 6 governed commands (`upgrade`, `remove`, `autoremove`, `fix`, `hold`, `unhold`), and added `held_count` / `hold` / `unhold` checks in Group A.
- Bound `rule-zero-isolation` and `zero-footprint-ro` controls in `architecture/myapt-lab.calm.json` to nodes and relationships (`validate_calm_architecture` PASS: 4 nodes, 3 relationships, 2 controls).

## [0.1.0] - 2026-12-23

### Added
- Initial QA-11X Ground-Truth laboratory for `myapt` (`QA-LAB-11X-STD`, `32/32` scenarios across Groups A–F).
- Non-root offline Rule Zero runner (`harness/run-lab.sh`) with pinned `@sha256:` image, `--network none --read-only --cap-drop=ALL`, `:ro` upstream mount, Zero-Footprint SHA-256 verification, and Dual-UX minified JSON (`<= 2 KB` PASS, `0` ANSI).
