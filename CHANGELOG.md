# Changelog

## [0.1.0] - 2026-12-23

### Added
- Initial QA-11X Ground-Truth laboratory for `myapt` (`QA-LAB-11X-STD`, `32/32` scenarios across Groups A–F).
- Non-root offline Rule Zero runner (`harness/run-lab.sh`) with pinned `@sha256:` image, `--network none --read-only --cap-drop=ALL`, `:ro` upstream mount, Zero-Footprint SHA-256 verification, and Dual-UX minified JSON (`<= 2 KB` PASS, `0` ANSI).
