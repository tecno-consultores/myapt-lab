#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Shared path containment and anti-symlink guard for QA-11X Ground-Truth Lab sandboxes.

# Usage: resolve_and_validate_sandbox_dest <raw_path> <lab_root> <out_var> [label]
resolve_and_validate_sandbox_dest() {
  local raw="$1"
  local lab_root="$2"
  local out_var="$3"
  local label="${4:-sandbox destination}"

  if [ -z "${raw}" ] || [[ "${raw}" == *[[:cntrl:]]* ]] || [[ "${raw}" != /* ]] || [[ "${raw}" == *".."* ]] || [[ "${raw}" == *"/./"* ]] || [[ "${raw}" == *"/." ]]; then
    echo "ERROR: Refusing unsafe ${label}: '${raw}'" >&2
    return 1
  fi

  local norm="${raw}"
  while [[ "${norm}" == *"//"* ]]; do
    norm="${norm//\/\//\/}"
  done
  while [[ "${norm}" == */ && "${norm}" != "/" ]]; do
    norm="${norm%/}"
  done

  local canon_tmp canon_lab
  canon_tmp="$(cd -P /tmp && pwd)"
  canon_lab="$(cd -P "${lab_root}" && pwd)"

  if [ -z "${norm}" ] || [ "${norm}" = "/" ] || [ "${norm}" = "/tmp" ] || [ "${norm}" = "${canon_tmp}" ] || [ "${norm}" = "${HOME:-}" ] || [ "${norm}" = "${lab_root}" ] || [ "${norm}" = "${canon_lab}" ]; then
    echo "ERROR: Refusing unsafe ${label}: '${raw}'" >&2
    return 1
  fi

  local canon_base="" rel_tail="" allow_kind=""
  if [[ "${norm}" == /tmp/* ]]; then
    canon_base="${canon_tmp}"
    rel_tail="${norm#/tmp/}"
    allow_kind="tmp"
  elif [[ "${norm}" == "${canon_tmp}/"* ]]; then
    canon_base="${canon_tmp}"
    rel_tail="${norm#"${canon_tmp}/"}"
    allow_kind="tmp"
  elif [ "${norm}" = "${lab_root}/.sandbox" ] || [[ "${norm}" == "${lab_root}/.sandbox/"* ]]; then
    canon_base="${canon_lab}"
    rel_tail="${norm#"${lab_root}/"}"
    allow_kind="lab_sandbox"
  elif [ "${norm}" = "${canon_lab}/.sandbox" ] || [[ "${norm}" == "${canon_lab}/.sandbox/"* ]]; then
    canon_base="${canon_lab}"
    rel_tail="${norm#"${canon_lab}/"}"
    allow_kind="lab_sandbox"
  else
    echo "ERROR: ${label} must live under /tmp/ or ${lab_root}/.sandbox: '${norm}'" >&2
    return 1
  fi

  if [ -z "${rel_tail}" ]; then
    echo "ERROR: Refusing unsafe ${label}: '${raw}'" >&2
    return 1
  fi

  local -a segments=()
  IFS='/' read -r -a segments <<<"${rel_tail}"
  local cur="${canon_base}"
  local seg
  for seg in "${segments[@]}"; do
    if [ -z "${seg}" ] || [ "${seg}" = "." ] || [ "${seg}" = ".." ]; then
      echo "ERROR: Refusing unsafe ${label}: '${raw}'" >&2
      return 1
    fi
    cur="${cur}/${seg}"
    if [ -L "${cur}" ]; then
      echo "ERROR: Refusing symlink segment '${cur}' in ${label}: '${raw}'" >&2
      return 1
    fi
  done

  local resolved="${canon_base}/${rel_tail}"
  local probe="${resolved}"
  while [ "${probe}" != "/" ] && [ ! -e "${probe}" ]; do
    probe="${probe%/*}"
    [ -n "${probe}" ] || probe="/"
  done
  if [ "${probe}" != "${canon_base}" ] && [ -L "${probe}" ]; then
    echo "ERROR: Refusing symlink ancestor '${probe}' in ${label}: '${raw}'" >&2
    return 1
  fi
  local dir_to_resolve="${probe}"
  if [ ! -d "${dir_to_resolve}" ]; then
    dir_to_resolve="${dir_to_resolve%/*}"
    [ -n "${dir_to_resolve}" ] || dir_to_resolve="/"
  fi

  local canon_existing
  canon_existing="$(cd -P "${dir_to_resolve}" && pwd)"
  if [ "${allow_kind}" = "tmp" ]; then
    if [ "${canon_existing}" != "${canon_tmp}" ] && [[ "${canon_existing}" != "${canon_tmp}/"* ]]; then
      echo "ERROR: Resolved ${label} escapes ${canon_tmp}: '${canon_existing}'" >&2
      return 1
    fi
  else
    if [ "${canon_existing}" != "${canon_lab}" ] && [ "${canon_existing}" != "${canon_lab}/.sandbox" ] && [[ "${canon_existing}" != "${canon_lab}/.sandbox/"* ]]; then
      echo "ERROR: Resolved ${label} escapes ${canon_lab}/.sandbox: '${canon_existing}'" >&2
      return 1
    fi
  fi

  printf -v "${out_var}" '%s' "${resolved}"
}

# Usage: resolve_and_validate_log_dir <raw_path> <lab_root> <upstream_abs> <out_var> [sandbox_abs]
resolve_and_validate_log_dir() {
  local raw="$1"
  local lab_root="$2"
  local upstream_abs="$3"
  local out_var="$4"
  local sandbox_abs="${5:-}"

  if [ -z "${raw}" ] || [[ "${raw}" == *[[:cntrl:]]* ]] || [[ "${raw}" != /* ]] || [[ "${raw}" == *".."* ]] || [[ "${raw}" == *"/./"* ]] || [[ "${raw}" == *"/." ]]; then
    echo "ERROR: Refusing unsafe --log-dir: '${raw}'" >&2
    return 2
  fi

  local norm="${raw}"
  while [[ "${norm}" == *"//"* ]]; do
    norm="${norm//\/\//\/}"
  done
  while [[ "${norm}" == */ && "${norm}" != "/" ]]; do
    norm="${norm%/}"
  done

  local canon_tmp canon_lab canon_up canon_sb=""
  canon_tmp="$(cd -P /tmp && pwd)"
  canon_lab="$(cd -P "${lab_root}" && pwd)"
  canon_up="$(cd -P "${upstream_abs}" 2>/dev/null && pwd || printf '%s' "${upstream_abs}")"
  if [ -n "${sandbox_abs}" ]; then
    canon_sb="$(cd -P "${sandbox_abs}" 2>/dev/null && pwd || printf '%s' "${sandbox_abs}")"
  fi

  if [ -z "${norm}" ] || [ "${norm}" = "/" ] || [ "${norm}" = "/tmp" ] || [ "${norm}" = "${canon_tmp}" ] || [ "${norm}" = "${HOME:-}" ] || [ "${norm}" = "${lab_root}" ] || [ "${norm}" = "${canon_lab}" ] || [ "${norm}" = "${upstream_abs}" ] || [ "${norm}" = "${canon_up}" ]; then
    echo "ERROR: Refusing unsafe --log-dir: '${raw}'" >&2
    return 2
  fi

  if [[ "${norm}" == "${lab_root}/"* ]] || [[ "${norm}" == "${canon_lab}/"* ]] || [[ "${norm}" == "${upstream_abs}/"* ]] || [[ "${norm}" == "${canon_up}/"* ]]; then
    echo "ERROR: --log-dir must live outside repo and upstream roots: '${norm}'" >&2
    return 2
  fi

  if [ -n "${sandbox_abs}" ] && { [ "${norm}" = "${sandbox_abs}" ] || [[ "${norm}" == "${sandbox_abs}/"* ]] || [ "${norm}" = "${canon_sb}" ] || [[ "${norm}" == "${canon_sb}/"* ]]; }; then
    echo "ERROR: --log-dir must live outside container-writable sandbox: '${norm}'" >&2
    return 2
  fi

  local -a segments=()
  IFS='/' read -r -a segments <<<"${norm#/}"
  local cur=""
  local seg
  for seg in "${segments[@]}"; do
    if [ -z "${seg}" ] || [ "${seg}" = "." ] || [ "${seg}" = ".." ]; then
      echo "ERROR: Refusing unsafe --log-dir segment: '${raw}'" >&2
      return 2
    fi
    cur="${cur}/${seg}"
    if [ -L "${cur}" ]; then
      echo "ERROR: Refusing symlink segment '${cur}' in --log-dir: '${raw}'" >&2
      return 2
    fi
  done

  local probe="${norm}"
  while [ "${probe}" != "/" ] && [ ! -e "${probe}" ]; do
    probe="${probe%/*}"
    [ -n "${probe}" ] || probe="/"
  done
  if [ -e "${norm}" ] && [ ! -d "${norm}" ]; then
    echo "ERROR: --log-dir target exists and is not a directory: '${norm}'" >&2
    return 2
  fi
  if [ ! -d "${probe}" ]; then
    echo "ERROR: --log-dir ancestor is not a directory: '${probe}'" >&2
    return 2
  fi
  local canon_probe
  canon_probe="$(cd -P "${probe}" && pwd)"
  if [ "${canon_probe}" = "${canon_lab}" ] || [[ "${canon_probe}" == "${canon_lab}/"* ]] || [ "${canon_probe}" = "${canon_up}" ] || [[ "${canon_probe}" == "${canon_up}/"* ]]; then
    echo "ERROR: Resolved --log-dir escapes into repo or upstream root: '${canon_probe}'" >&2
    return 2
  fi

  printf -v "${out_var}" '%s' "${norm}"
}
