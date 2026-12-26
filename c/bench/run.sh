#!/usr/bin/env bash
# Compile the SAME benchmark against either checkout, without touching its build.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
source_dir=$(cd "${1:-$here/../..}/c" && pwd)
temp=$(mktemp -d)
trap 'rm -rf "$temp"' EXIT
cd "$source_dir"
cc -O3 -DNDEBUG -std=gnu11 -D_GNU_SOURCE -ffunction-sections -fdata-sections \
  -Iinclude -Isrc -Ilite "$here/workloads.c" src/{types,json,util,proxy_parser,config_renderer}.c \
  lite/{config,files}.c -Wl,--gc-sections -lyaml -lcrypto -lcurl -lm -pthread -o "$temp/bench"
"$temp/bench"
