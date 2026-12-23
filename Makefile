# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

.PHONY: all sandbox clean help

all:
	@./harness/run-lab.sh --json all

sandbox:
	@./harness/run-lab.sh sandbox

clean:
	@./harness/run-lab.sh clean

help:
	@./harness/run-lab.sh help
