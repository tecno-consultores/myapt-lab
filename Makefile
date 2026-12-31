# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

.NOTPARALLEL:
.PHONY: all scenario sandbox clean help qa-check-uid qa-shell-lint qa-py-lint qa-selftest qa-ci

PROJECT_DIR ?= $(CURDIR)
LAB_UPSTREAM_DIR ?= $(PROJECT_DIR)/../myapt
QA_UID ?= $(shell id -u)
QA_GID ?= $(shell id -g)
QA_BASH_IMAGE ?= sinfallas/base-bash-qa@sha256:9aa9aff39303b33268917378585f1706cfec079a02aaabc6bf29c8df2cd5059d
QA_PYTHON_IMAGE ?= sinfallas/base-python-uv@sha256:b7b2fe03853e3e26229d3f61bb0a92ccfae3251b450eb402cd5f9c57e0e530f7
LAB_FLAGS ?= --json
SCENARIO ?=

all:
	@"$(PROJECT_DIR)/harness/run-lab.sh" $(LAB_FLAGS) all

scenario:
	@if [ -z "$(SCENARIO)" ]; then echo "ERROR: Pass SCENARIO=<scenario-name>" >&2; exit 2; fi
	@"$(PROJECT_DIR)/harness/run-lab.sh" $(LAB_FLAGS) scenario "$(SCENARIO)"

sandbox:
	@"$(PROJECT_DIR)/harness/run-lab.sh" sandbox

clean:
	@"$(PROJECT_DIR)/harness/run-lab.sh" clean

help:
	@"$(PROJECT_DIR)/harness/run-lab.sh" help

qa-check-uid:
	@if [ "$(QA_UID)" -eq 0 ]; then echo "ERROR: Rule Zero forbids executing QA containers as root (UID 0)." >&2; exit 2; fi

qa-shell-lint: qa-check-uid
	@docker run --rm --restart=no --init --network none --read-only --cap-drop=ALL --security-opt=no-new-privileges:true \
		--memory=512m --pids-limit=128 --tmpfs /tmp:size=64M,noexec,nosuid,nodev \
		-u "$(QA_UID):$(QA_GID)" -e HOME=/tmp \
		-v "$(PROJECT_DIR):/repo:ro" -w /repo \
		"$(QA_BASH_IMAGE)" \
		bash -euo pipefail -c 'shellcheck -x harness/*.sh && shfmt -i 2 -ci -d harness/*.sh'

qa-py-lint: qa-check-uid
	@docker run --rm --restart=no --init --network none --read-only --cap-drop=ALL --security-opt=no-new-privileges:true \
		--memory=512m --pids-limit=128 --tmpfs /tmp:size=64M,noexec,nosuid,nodev \
		-u "$(QA_UID):$(QA_GID)" -e HOME=/tmp -e PYTHONDONTWRITEBYTECODE=1 \
		-v "$(PROJECT_DIR):/repo:ro" \
		-v "$(LAB_UPSTREAM_DIR)/src:/upstream-src:ro" \
		-w /repo \
		"$(QA_PYTHON_IMAGE)" \
		bash -euo pipefail -c 'ruff check --cache-dir /tmp/ruff-cache harness/verify-lab.py && ruff format --cache-dir /tmp/ruff-cache --check harness/verify-lab.py && MYPYPATH=/upstream-src mypy --cache-dir=/tmp/mypy-cache --ignore-missing-imports harness/verify-lab.py'

qa-selftest: qa-check-uid
	@docker run --rm --restart=no --init --network none --read-only --cap-drop=ALL --security-opt=no-new-privileges:true \
		--memory=512m --pids-limit=128 --tmpfs /tmp:size=64M,exec,nosuid,nodev \
		-u "$(QA_UID):$(QA_GID)" -e HOME=/tmp \
		-v "$(PROJECT_DIR):/repo:ro" -w /repo \
		"$(QA_BASH_IMAGE)" \
		bash -euo pipefail -c 'bats tests/harness.bats'

qa-ci: qa-shell-lint qa-py-lint qa-selftest all
	@echo "✅ [11X] myapt-lab self-verification (shell-lint + py-lint + BATS + 35/35 lab) passed."
