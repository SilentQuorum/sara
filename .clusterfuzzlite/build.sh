#!/bin/bash -eu
# Builds the atheris fuzz targets in this folder into $OUT. The repository is at
# $SRC/sara, so its package root is added to the import path for PyInstaller.
pip3 install --no-cache-dir atheris==3.1.0
for fuzzer in "$SRC"/sara/.clusterfuzzlite/fuzz_*.py; do
  compile_python_fuzzer "$fuzzer" --paths="$SRC/sara" \
    --hidden-import=sara --hidden-import=sara.scope
done
