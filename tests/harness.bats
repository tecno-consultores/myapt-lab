#!/usr/bin/env bats
# SPDX-License-Identifier: MIT
# Behavioral offline Rule Zero self-tests for myapt-lab harness scripts.

setup() {
  TEST_TMP="$(mktemp -d /tmp/myapt-lab-bats.XXXXXX)"
  TEST_LAB="${TEST_TMP}/lab"
  TEST_UPSTREAM="${TEST_TMP}/upstream"
  TEST_SANDBOX="${TEST_TMP}/sandbox"
  TEST_LOGS="${TEST_TMP}/logs"
  mkdir -p "${TEST_LAB}/harness" "${TEST_LAB}/scenarios/01-demo" "${TEST_UPSTREAM}/src"
  cp /repo/harness/*.sh "${TEST_LAB}/harness/"
  chmod 0755 "${TEST_LAB}/harness/"*.sh
  printf '{"schema_version":"1.0.0","scenario":"01-demo","target":"myapt","expected_status":"PASS"}\n' \
    >"${TEST_LAB}/scenarios/01-demo/expected-findings.json"
  printf 'print("ok")\n' >"${TEST_UPSTREAM}/src/mod.py"
}

teardown() {
  rm -rf -- "${TEST_TMP}"
}

@test "help and --json help exit 0 with valid JSON and zero ANSI" {
  run "${TEST_LAB}/harness/run-lab.sh" help
  [ "${status}" -eq 0 ]
  [[ "${output}" == *"Usage:"* ]]

  run "${TEST_LAB}/harness/run-lab.sh" --json help
  [ "${status}" -eq 0 ]
  [[ "${output}" == *'"ok":true'* ]]
  [[ "${output}" == *'"command":"help"'* ]]
  ! [[ "${output}" =~ $'\x1b' ]]
}

@test "Rule Zero rejects QA_MAX_CONCURRENT_CONTAINERS!=1 and unpinned QA_PYTHON_IMAGE with exit 2" {
  run env LAB_UPSTREAM_DIR="${TEST_UPSTREAM}" SANDBOX_DIR="${TEST_SANDBOX}" \
    QA_MAX_CONCURRENT_CONTAINERS=2 "${TEST_LAB}/harness/run-lab.sh" --json all
  [ "${status}" -eq 2 ]
  [[ "${output}" == *'"ok":false'* ]]
  [[ "${output}" == *'QA_MAX_CONCURRENT_CONTAINERS=1'* ]]

  run env LAB_UPSTREAM_DIR="${TEST_UPSTREAM}" SANDBOX_DIR="${TEST_SANDBOX}" \
    QA_PYTHON_IMAGE="python:3.12" "${TEST_LAB}/harness/run-lab.sh" --json all
  [ "${status}" -eq 2 ]
  [[ "${output}" == *'"ok":false'* ]]
  [[ "${output}" == *'@sha256:'* ]]
}

@test "unknown CMD traversal and invalid --tail reject with exit 2 and valid JSON" {
  run env LAB_UPSTREAM_DIR="${TEST_UPSTREAM}" SANDBOX_DIR="${TEST_SANDBOX}" \
    "${TEST_LAB}/harness/run-lab.sh" --json ../evil
  [ "${status}" -eq 2 ]
  [[ "${output}" == *'"ok":false'* ]]
  [[ "${output}" == *'"exit_code":2'* ]]

  run env LAB_UPSTREAM_DIR="${TEST_UPSTREAM}" SANDBOX_DIR="${TEST_SANDBOX}" \
    "${TEST_LAB}/harness/run-lab.sh" --json --tail abc all
  [ "${status}" -eq 2 ]
  [[ "${output}" == *'"exit_code":2'* ]]

  run env LAB_UPSTREAM_DIR="${TEST_UPSTREAM}" SANDBOX_DIR="${TEST_SANDBOX}" \
    "${TEST_LAB}/harness/run-lab.sh" --tail
  [ "${status}" -eq 2 ]
  [[ "${output}" == *"--tail"* ]]
}

@test "unsafe --log-dir targets (repo root, upstream, sandbox, /tmp, relative, symlink) reject with exit 2" {
  ln -s "${TEST_LOGS}" "${TEST_TMP}/sym-logs"
  for bad_dir in "${TEST_LAB}/in-repo" "${TEST_UPSTREAM}/in-up" "${TEST_SANDBOX}/inside-sb" "/tmp" "relative/dir" "${TEST_TMP}/sym-logs"; do
    run env LAB_UPSTREAM_DIR="${TEST_UPSTREAM}" SANDBOX_DIR="${TEST_SANDBOX}" \
      "${TEST_LAB}/harness/run-lab.sh" --json --log-dir "${bad_dir}" all
    [ "${status}" -eq 2 ]
    [[ "${output}" == *'"exit_code":2'* ]]
  done
}

@test "Rule Zero rejects root UID 0, sandbox --dest injection, and post-failure upstream mutation" {
  local fake_bin="${TEST_TMP}/fake-bin-m"
  mkdir -p "${fake_bin}"

  # 1. Root UID 0 rejected with exit 2
  cat <<'EOF' >"${fake_bin}/id"
#!/usr/bin/env bash
printf '0\n'
EOF
  chmod 0755 "${fake_bin}/id"
  run env PATH="${fake_bin}:${PATH}" LAB_UPSTREAM_DIR="${TEST_UPSTREAM}" \
    SANDBOX_DIR="${TEST_SANDBOX}" "${TEST_LAB}/harness/run-lab.sh" --json all
  [ "${status}" -eq 2 ]
  [[ "${output}" == *'UID 0'* ]]
  rm -f "${fake_bin}/id"

  # 2. sandbox subcommand rejects --dest override with exit 2
  run env LAB_UPSTREAM_DIR="${TEST_UPSTREAM}" SANDBOX_DIR="${TEST_SANDBOX}" \
    "${TEST_LAB}/harness/run-lab.sh" --json sandbox --dest /tmp/hijack-sb
  [ "${status}" -eq 2 ]
  [[ "${output}" == *'"exit_code":2'* ]]

  # 3. Post-failure Zero-Footprint SHA-256 still triggers when docker exits 1 after mutating upstream
  cat <<EOF >"${fake_bin}/docker"
#!/usr/bin/env bash
printf 'tampered-on-fail\n' >> "${TEST_UPSTREAM}/src/mod.py"
exit 1
EOF
  chmod 0755 "${fake_bin}/docker"
  run env PATH="${fake_bin}:${PATH}" LAB_UPSTREAM_DIR="${TEST_UPSTREAM}" \
    SANDBOX_DIR="${TEST_SANDBOX}" "${TEST_LAB}/harness/run-lab.sh" --json all
  [ "${status}" -eq 1 ]
  [[ "${output}" == *'ZERO-FOOTPRINT'* ]]
  # Default host log path MUST live outside SANDBOX_DIR
  [[ "${output}" != *"\"log_path\":\"${TEST_SANDBOX}"* ]]
}

@test "SEC-01 blocks world-readable .env (0644) in upstream repo" {
  printf 'FAKE_TEST_ONLY_KEY=1\n' >"${TEST_UPSTREAM}/.env"
  chmod 0644 "${TEST_UPSTREAM}/.env"
  run env LAB_UPSTREAM_DIR="${TEST_UPSTREAM}" SANDBOX_DIR="${TEST_SANDBOX}" \
    "${TEST_LAB}/harness/run-lab.sh" --json all
  [ "${status}" -eq 1 ]
  [[ "${output}" == *'SEC-01'* ]]
}

@test "Zero-Footprint SHA-256 detects upstream mutation and FAIL JSON stays <= 8192 bytes" {
  local fake_bin="${TEST_TMP}/fake-bin"
  mkdir -p "${fake_bin}"

  # 1. Stub docker mutating upstream triggers ZERO-FOOTPRINT failure
  cat <<EOF >"${fake_bin}/docker"
#!/usr/bin/env bash
printf 'tampered\n' >> "${TEST_UPSTREAM}/src/mod.py"
exit 0
EOF
  chmod 0755 "${fake_bin}/docker"
  run env PATH="${fake_bin}:${PATH}" LAB_UPSTREAM_DIR="${TEST_UPSTREAM}" \
    SANDBOX_DIR="${TEST_SANDBOX}" "${TEST_LAB}/harness/run-lab.sh" --json all
  [ "${status}" -eq 1 ]
  [[ "${output}" == *'ZERO-FOOTPRINT'* ]]

  # 2. Stub docker emitting 60 long ANSI-colored lines with quotes/backslashes stays strictly <= 8192 B
  cat <<'EOF' >"${fake_bin}/docker"
#!/usr/bin/env bash
for i in $(seq 1 60); do
  printf '\033[31mLINE %02d "quoted" \\backslash\\ %s\033[0m\n' "$i" "$(head -c 300 /dev/zero | tr '\0' 'X')"
done
exit 1
EOF
  chmod 0755 "${fake_bin}/docker"
  run env PATH="${fake_bin}:${PATH}" LAB_UPSTREAM_DIR="${TEST_UPSTREAM}" \
    SANDBOX_DIR="${TEST_SANDBOX}" \
    "${TEST_LAB}/harness/run-lab.sh" --json --log-dir "${TEST_LOGS}" all
  [ "${status}" -eq 1 ]
  ! [[ "${output}" =~ $'\x1b' ]]
  local byte_len
  byte_len="$(printf '%s\n' "${output}" | wc -c)"
  [ "${byte_len}" -le 8192 ]
}
