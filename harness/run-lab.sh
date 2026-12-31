#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Zero-dependency Rule Zero Ground-Truth Lab runner (QA-LAB-11X-STD, 35 scenarios, Zero-Footprint SHA-256).
set -euo pipefail

SECONDS=0
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LAB_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
LAB_NAME="myapt-lab"
TARGET_REL="../myapt"

UPSTREAM_DIR="${LAB_UPSTREAM_DIR:-${LAB_ROOT}/${TARGET_REL}}"
SANDBOX_DIR="${SANDBOX_DIR:-/tmp/${LAB_NAME}-sandbox}"
QA_PYTHON_IMAGE="${QA_PYTHON_IMAGE:-sinfallas/base-python-uv@sha256:b7b2fe03853e3e26229d3f61bb0a92ccfae3251b450eb402cd5f9c57e0e530f7}"
QA_MAX_CONCURRENT_CONTAINERS="${QA_MAX_CONCURRENT_CONTAINERS:-1}"

QUIET_MODE=0
JSON_MODE=0
TAIL_LINES=40
CUSTOM_LOG_DIR=""

# shellcheck source=harness/_sandbox-path-guard.sh
source "${SCRIPT_DIR}/_sandbox-path-guard.sh"

UPSTREAM_ABS="$(cd "${UPSTREAM_DIR}" 2>/dev/null && pwd || printf '%s' "${UPSTREAM_DIR}")"
SANDBOX_ABS=""
DOCKER_UID="$(id -u)"
DOCKER_GID="$(id -g)"

usage() {
  cat <<EOF
Usage: ./harness/run-lab.sh [global-options] <command> [options] [--json]

Global options (QA-AI-TOKEN-ECON-01):
  -q, --quiet            Pass-Quiet / Fail-Verbose mode
  --json                 Minified JSON on stdout (<=2KB PASS, <=8KB FAIL, 0 ANSI)
  --tail <N>             Trailing lines shown on failure (default: 40)
  --log-dir <dir>        Custom log directory outside repo root (mode 0700)

Commands:
  sandbox [--scenario <name>]   Copy immutable scenarios into disposable sandbox
  scenario <name>               Run a single scenario in ephemeral non-root Docker (:ro upstream)
  all                           Run all 35 Ground-Truth scenarios sequentially
  clean                         Safely purge disposable sandbox
  help                          Show this help message

Exit codes: 0=PASS | 1=FAIL | 2=CLI/Rule-Zero error
EOF
}

json_escape() {
  local s="$1"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  s="${s//$'\n'/\\n}"
  s="${s//$'\r'/}"
  s="${s//$'\t'/\\t}"
  printf '%s' "${s}" | LC_ALL=C tr -d '\000-\010\013\014\016-\037\177'
}

strip_ansi() {
  sed -E \
    -e $'s/\x1b\\][^\x07\x1b]*(\x07|\x1b\\\\)//g' \
    -e $'s/\x1b\\[[0-9;?]*[ -/]*[@-~]//g' \
    -e $'s/\x1b[@-Z\\\\-_]//g'
}

emit_error_json() {
  local rc="$1" cmd="$2" msg="$3"
  local esc_cmd esc_msg
  esc_cmd="$(json_escape "${cmd}")"
  esc_msg="$(json_escape "$(printf '%s' "${msg}" | strip_ansi | tr '\n' ' ' | cut -c1-400)")"
  printf '{"schema_version":"1.0.0","tool":"%s","ok":false,"status":"FAIL","command":"%s","exit_code":%d,"duration_seconds":%d,"summary":"%s"}\n' \
    "${LAB_NAME}" "${esc_cmd}" "${rc}" "${SECONDS}" "${esc_msg}"
}

compute_upstream_sha256() {
  (
    export LC_ALL=C
    cd "${UPSTREAM_ABS}"
    find . -path './.git' -prune -o -type f -print0 |
      sort -z |
      xargs -0 -r sha256sum
  ) | sha256sum | awk '{print $1}'
}

assert_rule_zero() {
  if [ "${DOCKER_UID}" -eq 0 ]; then
    echo "ERROR: Rule Zero forbids executing lab container as root (UID 0)." >&2
    return 2
  fi
  if [ "${QA_MAX_CONCURRENT_CONTAINERS}" != "1" ]; then
    echo "ERROR: Rule Zero requires QA_MAX_CONCURRENT_CONTAINERS=1 (got '${QA_MAX_CONCURRENT_CONTAINERS}')." >&2
    return 2
  fi
  if ! [[ "${QA_PYTHON_IMAGE}" =~ @sha256:[0-9a-f]{64}$ ]]; then
    echo "ERROR: Container image must be pinned by @sha256:<64-hex> digest (got '${QA_PYTHON_IMAGE}')." >&2
    return 2
  fi
  if [ ! -d "${UPSTREAM_ABS}" ]; then
    echo "ERROR: Upstream sibling repo not found: ${UPSTREAM_ABS}" >&2
    return 1
  fi
  local envf
  for envf in "${UPSTREAM_ABS}"/.env*; do
    [ -e "${envf}" ] || [ -L "${envf}" ] || continue
    case "$(basename "${envf}")" in
      *.example | *.sample | *.template) continue ;;
    esac
    if [ -L "${envf}" ] || [ ! -f "${envf}" ]; then
      echo "ERROR [SEC-01]: Upstream secret entry '${envf}' must be a regular file (symlink/dir refused)." >&2
      return 1
    fi
    local mode
    mode="$(stat -c '%a' "${envf}" 2>/dev/null || echo '777')"
    case "${mode}" in
      600 | 400) ;;
      *)
        echo "ERROR [SEC-01]: Upstream secret file '${envf}' has insecure mode ${mode} (expected <=0600)." >&2
        return 1
        ;;
    esac
  done
}

resolve_sandbox() {
  if [ -z "${SANDBOX_ABS}" ]; then
    resolve_and_validate_sandbox_dest "${SANDBOX_DIR}" "${LAB_ROOT}" SANDBOX_ABS "sandbox destination" || return 1
  fi
}

run_verifier() {
  assert_rule_zero || return $?
  resolve_sandbox || return $?
  mkdir -p "${SANDBOX_ABS}"

  local before_sha after_sha
  before_sha="$(compute_upstream_sha256)"

  local -a env_masks=()
  local envf
  for envf in "${UPSTREAM_ABS}"/.env*; do
    [ -f "${envf}" ] && [ ! -L "${envf}" ] || continue
    case "$(basename "${envf}")" in
      *.example | *.sample | *.template) continue ;;
    esac
    env_masks+=(-v "/dev/null:/upstream/$(basename "${envf}"):ro")
  done

  local docker_rc=0
  docker run --rm --restart=no --init --network none \
    --read-only \
    --tmpfs /tmp:rw,noexec,nosuid,nodev,size=256m \
    --cpus="${QA_CPU_LIMIT:-2.0}" \
    --memory="${QA_MEM_LIMIT:-2g}" \
    --pids-limit="${QA_PIDS_LIMIT:-256}" \
    --security-opt=no-new-privileges:true \
    --cap-drop=ALL \
    -u "${DOCKER_UID}:${DOCKER_GID}" \
    -e HOME=/tmp \
    -e PYTHONDONTWRITEBYTECODE=1 \
    -e NO_COLOR=1 \
    -e TERM=dumb \
    -e QA_MAX_CONCURRENT_CONTAINERS=1 \
    -e LAB_UPSTREAM_DIR=/upstream \
    -e LAB_SANDBOX_DIR=/sandbox \
    -e LAB_ROOT_DIR=/lab \
    -v "${UPSTREAM_ABS}:/upstream:ro" \
    -v "${LAB_ROOT}:/lab:ro" \
    -v "${SANDBOX_ABS}:/sandbox:rw" \
    ${env_masks[@]+"${env_masks[@]}"} \
    -w /lab \
    "${QA_PYTHON_IMAGE}" \
    python3 -B /lab/harness/verify-lab.py "$@" || docker_rc=$?

  after_sha="$(compute_upstream_sha256)"
  if [ "${before_sha}" != "${after_sha}" ]; then
    echo "ERROR [ZERO-FOOTPRINT]: Upstream SHA-256 mutated (${before_sha} != ${after_sha})." >&2
    return 1
  fi
  if [ "${docker_rc}" -ne 0 ]; then
    return "${docker_rc}"
  fi
  echo "ZERO_FOOTPRINT_SHA256=${after_sha}"
}

POSITIONAL=()
while [ "$#" -gt 0 ]; do
  case "$1" in
    -q | --quiet)
      QUIET_MODE=1
      shift
      ;;
    --json)
      JSON_MODE=1
      QUIET_MODE=1
      shift
      ;;
    --tail)
      if [ "$#" -lt 2 ]; then
        echo "ERROR: --tail requires a positive integer value" >&2
        [ "${JSON_MODE}" -eq 1 ] && emit_error_json 2 "cli" "--tail requires value"
        exit 2
      fi
      TAIL_LINES="$2"
      shift 2
      ;;
    --log-dir)
      if [ "$#" -lt 2 ]; then
        echo "ERROR: --log-dir requires a directory path" >&2
        [ "${JSON_MODE}" -eq 1 ] && emit_error_json 2 "cli" "--log-dir requires value"
        exit 2
      fi
      CUSTOM_LOG_DIR="$2"
      shift 2
      ;;
    *)
      POSITIONAL+=("$1")
      shift
      ;;
  esac
done

CMD="${POSITIONAL[0]:-help}"
CMD_ARGS=("${POSITIONAL[@]:1}")

if ! [[ "${TAIL_LINES}" =~ ^[1-9][0-9]*$ ]]; then
  echo "ERROR: --tail must be a positive integer (got '${TAIL_LINES}')." >&2
  [ "${JSON_MODE}" -eq 1 ] && emit_error_json 2 "cli" "--tail must be a positive integer"
  exit 2
fi

case "${CMD}" in
  help | -h | --help | sandbox | scenario | all | clean) ;;
  *)
    echo "ERROR: Unknown command '${CMD}'." >&2
    [ "${JSON_MODE}" -eq 1 ] && emit_error_json 2 "cli" "Unknown command '${CMD}'"
    exit 2
    ;;
esac

dispatch() {
  case "${CMD}" in
    help | -h | --help)
      usage
      ;;
    sandbox)
      if [ "${#CMD_ARGS[@]}" -eq 0 ]; then
        resolve_sandbox
        "${SCRIPT_DIR}/spawn-sandbox.sh" --dest "${SANDBOX_ABS}"
      elif [ "${#CMD_ARGS[@]}" -eq 2 ] && [ "${CMD_ARGS[0]}" = "--scenario" ] && [ -n "${CMD_ARGS[1]}" ]; then
        resolve_sandbox
        "${SCRIPT_DIR}/spawn-sandbox.sh" --dest "${SANDBOX_ABS}" --scenario "${CMD_ARGS[1]}"
      else
        echo "ERROR: sandbox accepts only optional '--scenario <name>'." >&2
        return 2
      fi
      ;;
    scenario)
      if [ "${#CMD_ARGS[@]}" -ne 1 ] || [ -z "${CMD_ARGS[0]}" ]; then
        echo "ERROR: scenario requires exactly 1 non-empty scenario name" >&2
        return 2
      fi
      assert_rule_zero || return $?
      resolve_sandbox || return $?
      "${SCRIPT_DIR}/spawn-sandbox.sh" --dest "${SANDBOX_ABS}" --scenario "${CMD_ARGS[0]}" || return $?
      run_verifier --scenario "${CMD_ARGS[0]}"
      ;;
    all)
      if [ "${#CMD_ARGS[@]}" -ne 0 ]; then
        echo "ERROR: all accepts no extra arguments" >&2
        return 2
      fi
      assert_rule_zero || return $?
      resolve_sandbox || return $?
      "${SCRIPT_DIR}/spawn-sandbox.sh" --dest "${SANDBOX_ABS}" || return $?
      run_verifier --all
      ;;
    clean)
      if [ "${#CMD_ARGS[@]}" -ne 0 ]; then
        echo "ERROR: clean accepts no extra arguments" >&2
        return 2
      fi
      resolve_sandbox
      "${SCRIPT_DIR}/clean-sandbox.sh" --dest "${SANDBOX_ABS}"
      ;;
    *)
      echo "ERROR: Unknown command '${CMD}'." >&2
      return 2
      ;;
  esac
}

if [ "${CMD}" = "help" ] || [ "${CMD}" = "-h" ] || [ "${CMD}" = "--help" ]; then
  if [ "${JSON_MODE}" -eq 1 ]; then
    printf '{"schema_version":"1.0.0","tool":"%s","ok":true,"status":"PASS","command":"help","exit_code":0,"duration_seconds":%d,"commands":["sandbox","scenario","all","clean","help"]}\n' "${LAB_NAME}" "${SECONDS}"
    exit 0
  fi
  usage
  exit 0
fi

if [ "${QUIET_MODE}" -eq 0 ]; then
  dispatch
  exit $?
fi

TEMP_LOG_DIR=""
DEFAULT_HOST_LOGS="/tmp/${LAB_NAME}-logs-${DOCKER_UID}"
if [ -n "${CUSTOM_LOG_DIR}" ]; then
  resolve_sandbox >/dev/null 2>&1 || true
  VALID_LOG_DIR=""
  if ! resolve_and_validate_log_dir "${CUSTOM_LOG_DIR}" "${LAB_ROOT}" "${UPSTREAM_ABS}" VALID_LOG_DIR "${SANDBOX_ABS}"; then
    [ "${JSON_MODE}" -eq 1 ] && emit_error_json 2 "${CMD}" "Invalid --log-dir path"
    exit 2
  fi
  if ! (mkdir -p "${VALID_LOG_DIR}" && chmod 0700 "${VALID_LOG_DIR}"); then
    echo "ERROR: Unable to initialize --log-dir '${VALID_LOG_DIR}'." >&2
    [ "${JSON_MODE}" -eq 1 ] && emit_error_json 2 "${CMD}" "Unable to initialize --log-dir"
    exit 2
  fi
  LOG_DIR="${VALID_LOG_DIR}"
elif [ "${CMD}" = "clean" ]; then
  TEMP_LOG_DIR="$(mktemp -d "/tmp/${LAB_NAME}-clean.XXXXXX")"
  chmod 0700 "${TEMP_LOG_DIR}"
  LOG_DIR="${TEMP_LOG_DIR}"
else
  resolve_sandbox || {
    rc=$?
    [ "${JSON_MODE}" -eq 1 ] && emit_error_json "${rc}" "${CMD}" "Invalid sandbox path"
    exit "${rc}"
  }
  if [ -L "${DEFAULT_HOST_LOGS}" ] || { [ -e "${DEFAULT_HOST_LOGS}" ] && { [ ! -d "${DEFAULT_HOST_LOGS}" ] || [ ! -O "${DEFAULT_HOST_LOGS}" ]; }; }; then
    echo "ERROR: Refusing unsafe host log directory '${DEFAULT_HOST_LOGS}'." >&2
    [ "${JSON_MODE}" -eq 1 ] && emit_error_json 2 "${CMD}" "Unsafe default host log directory"
    exit 2
  fi
  mkdir -p "${DEFAULT_HOST_LOGS}"
  chmod 0700 "${DEFAULT_HOST_LOGS}"
  LOG_DIR="${DEFAULT_HOST_LOGS}"
fi

LOG_FILE="${LOG_DIR}/${CMD}-$(date -u +'%Y%m%dT%H%M%SZ')-$$.log"
(umask 077 && : >"${LOG_FILE}")
set +e
(
  set -euo pipefail
  NO_COLOR=1 TERM=dumb COMPOSE_ANSI=never dispatch
) >"${LOG_FILE}" 2>&1
RUN_RC=$?
set -e
chmod 0600 "${LOG_FILE}" 2>/dev/null || true

if [ "${RUN_RC}" -eq 0 ]; then
  RAW_SUMMARY="$(grep -E 'LAB_SUMMARY:|Cleaned sandbox|Sandbox already clean|Spawned ' "${LOG_FILE}" | tail -n 1 | strip_ansi || true)"
  [ -n "${RAW_SUMMARY}" ] || RAW_SUMMARY="${CMD} completed successfully"
  ZF_SHA="$(grep -E '^ZERO_FOOTPRINT_SHA256=' "${LOG_FILE}" | tail -n 1 | cut -d= -f2 || true)"
  if [ -n "${TEMP_LOG_DIR}" ]; then
    rm -rf -- "${TEMP_LOG_DIR}"
    LOG_FILE=""
  fi
  if [ "${JSON_MODE}" -eq 1 ]; then
    ESC_CMD="$(json_escape "${CMD}")"
    ESC_SUM="$(json_escape "$(printf '%s' "${RAW_SUMMARY}" | cut -c1-240)")"
    ZF_FIELD=""
    if [ -n "${ZF_SHA}" ]; then
      ZF_FIELD=",\"zero_footprint\":true,\"upstream_sha256\":\"$(json_escape "${ZF_SHA}")\""
    fi
    if [ -n "${LOG_FILE}" ]; then
      ESC_LOG="$(json_escape "${LOG_FILE}")"
      PASS_JSON="$(printf '{"schema_version":"1.0.0","tool":"%s","ok":true,"status":"PASS","command":"%s","exit_code":0,"duration_seconds":%d,"summary":"%s"%s,"log_path":"%s"}' \
        "${LAB_NAME}" "${ESC_CMD}" "${SECONDS}" "${ESC_SUM}" "${ZF_FIELD}" "${ESC_LOG}")"
      if [ "$(printf '%s\n' "${PASS_JSON}" | wc -c)" -gt 2048 ]; then
        ESC_SUM="$(json_escape "$(printf '%s' "${RAW_SUMMARY}" | cut -c1-80)")"
        PASS_JSON="$(printf '{"schema_version":"1.0.0","tool":"%s","ok":true,"status":"PASS","command":"%s","exit_code":0,"duration_seconds":%d,"summary":"%s"%s}' \
          "${LAB_NAME}" "${ESC_CMD}" "${SECONDS}" "${ESC_SUM}" "${ZF_FIELD}")"
      fi
      printf '%s\n' "${PASS_JSON}"
    else
      printf '{"schema_version":"1.0.0","tool":"%s","ok":true,"status":"PASS","command":"%s","exit_code":0,"duration_seconds":%d,"summary":"%s"%s}\n' \
        "${LAB_NAME}" "${ESC_CMD}" "${SECONDS}" "${ESC_SUM}" "${ZF_FIELD}"
    fi
  else
    printf 'PASS %-16s (%ds) %s\n' "${CMD}" "${SECONDS}" "${RAW_SUMMARY}"
  fi
  exit 0
fi

RAW_TAIL="$(tail -n "${TAIL_LINES}" "${LOG_FILE}" | strip_ansi | tail -c 4500)"
if [ "${JSON_MODE}" -eq 1 ]; then
  ESC_CMD="$(json_escape "${CMD}")"
  ESC_LOG="$(json_escape "${LOG_FILE}")"
  ESC_TAIL="$(json_escape "${RAW_TAIL}")"
  FAIL_PREFIX="$(printf '{"schema_version":"1.0.0","tool":"%s","ok":false,"status":"FAIL","command":"%s","exit_code":%d,"duration_seconds":%d,"summary":"%s failed (exit %d)","log_path":"%s","tail":"' \
    "${LAB_NAME}" "${ESC_CMD}" "${RUN_RC}" "${SECONDS}" "${ESC_CMD}" "${RUN_RC}" "${ESC_LOG}")"
  FAIL_SUFFIX='"}'
  FAIL_PREFIX_BYTES="$(printf '%s' "${FAIL_PREFIX}" | wc -c)"
  FAIL_SUFFIX_BYTES="$(printf '%s' "${FAIL_SUFFIX}" | wc -c)"
  MAX_TAIL_BYTES=$((8192 - FAIL_PREFIX_BYTES - FAIL_SUFFIX_BYTES - 1))
  if [ "${MAX_TAIL_BYTES}" -lt 0 ]; then
    MAX_TAIL_BYTES=0
  fi
  if [ "$(printf '%s' "${ESC_TAIL}" | wc -c)" -gt "${MAX_TAIL_BYTES}" ]; then
    ESC_TAIL="$(printf '%s' "${ESC_TAIL}" | tail -c "${MAX_TAIL_BYTES}")"
    while [[ "${ESC_TAIL}" == \\* ]] && [ -n "${ESC_TAIL}" ]; do
      ESC_TAIL="${ESC_TAIL#\\}"
    done
    ESC_TAIL="${ESC_TAIL#\"}"
  fi
  printf '%s%s%s\n' "${FAIL_PREFIX}" "${ESC_TAIL}" "${FAIL_SUFFIX}"
else
  printf 'FAIL %-16s (exit=%d, duration=%ds, log=%s)\n%s\n' "${CMD}" "${RUN_RC}" "${SECONDS}" "${LOG_FILE}" "${RAW_TAIL}" >&2
fi
exit "${RUN_RC}"
