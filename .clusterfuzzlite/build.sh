#!/bin/bash -eu
# Builds the atheris fuzz targets in this folder into $OUT.
pip3 install --no-cache-dir atheris
for fuzzer in "$SRC"/sara/.clusterfuzzlite/fuzz_*.py; do
  compile_python_fuzzer "$fuzzer"
done
