#!/bin/sh
# Measures the crates of this workspace, but not their dependencies.
exec "$@" -C instrument-coverage
