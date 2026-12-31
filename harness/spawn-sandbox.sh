#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copies immutable lab scenarios into a disposable sandbox under /tmp (Zero-Footprint guarantee).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LAB_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
LAB_NAME="myapt-lab"
SCENARIOS_ROOT="${LAB_ROOT}/scenarios"
DEST="/tmp/${LAB_NAME}-sandbox"
SELECTED_SCENARIO=""
SCENARIO_ARG_SET=0

while [ "$#" -gt 0 ]; do
  case "$1" in
    --dest)
      [ "$#" -ge 2 ] || {
        echo "ERROR: --dest requires a path argument" >&2
        exit 2
      }
      DEST="$2"
      shift 2
      ;;
    --scenario)
      [ "$#" -ge 2 ] || {
        echo "ERROR: --scenario requires a scenario directory name" >&2
        exit 2
      }
      SELECTED_SCENARIO="$2"
      SCENARIO_ARG_SET=1
      shift 2
      ;;
    -h | --help)
      echo "Usage: spawn-sandbox.sh [--dest <path>] [--scenario <scenario-dir-name>]"
      exit 0
      ;;
    *)
      echo "ERROR: Unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

# shellcheck source=harness/_sandbox-path-guard.sh
source "${SCRIPT_DIR}/_sandbox-path-guard.sh"

NORM_DEST=""
resolve_and_validate_sandbox_dest "${DEST}" "${LAB_ROOT}" NORM_DEST "sandbox destination" || exit 1
mkdir -p "${NORM_DEST}"

validate_scenario_name() {
  local name="$1"
  if [ -z "${name}" ] || [ "${name}" = "." ] || [ "${name}" = ".." ] || [[ "${name}" == *"/"* ]] || [[ "${name}" == *".."* ]]; then
    echo "ERROR: Invalid scenario name: '${name}'" >&2
    exit 2
  fi
  if ! [[ "${name}" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]]; then
    echo "ERROR: Invalid scenario name: '${name}'" >&2
    exit 2
  fi
}

spawn_one() {
  local name="$1"
  validate_scenario_name "${name}"
  local src="${SCENARIOS_ROOT}/${name}"
  local dst="${NORM_DEST}/${name}"
  [ ! -L "${src}" ] || {
    echo "ERROR: Refusing symlink scenario directory: '${name}'" >&2
    exit 2
  }
  [ -d "${src}" ] || {
    echo "ERROR: Scenario not found: '${name}'" >&2
    exit 2
  }
  [ -f "${src}/expected-findings.json" ] || {
    echo "ERROR: Missing expected-findings.json in '${name}'" >&2
    exit 1
  }
  rm -rf -- "${dst}"
  mkdir -p "${dst}"
  cp -a "${src}/." "${dst}/"
}

if [ "${SCENARIO_ARG_SET}" -eq 1 ]; then
  spawn_one "${SELECTED_SCENARIO}"
  echo "Spawned scenario '${SELECTED_SCENARIO}' into ${NORM_DEST}"
else
  count=0
  for d in "${SCENARIOS_ROOT}"/*; do
    if [ -L "${d}" ]; then
      echo "ERROR: Refusing symlink scenario directory: '$(basename "${d}")'" >&2
      exit 2
    fi
    [ -d "${d}" ] || continue
    spawn_one "$(basename "${d}")"
    count=$((count + 1))
  done
  [ "${count}" -gt 0 ] || {
    echo "ERROR: No scenarios found in ${SCENARIOS_ROOT}" >&2
    exit 1
  }
  echo "Spawned ${count} scenarios into ${NORM_DEST}"
fi
