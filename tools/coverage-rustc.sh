#!/bin/bash
# Measures the crates of this workspace, but not their dependencies. This needs
# bash, because other shells drop variables like CARGO_BIN_EXE_vault-server.
exec "$@" -C instrument-coverage
