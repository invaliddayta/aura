#!/bin/sh
# SPDX-License-Identifier: MIT
# Host ASan/UBSan check of esp_manifest_parse() bounds (src/sptm_virt_esp_plan.c).
#
#   sh tests/run-esp-manifest.sh
set -eu
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
cflags="-std=gnu11 -O1 -g -Wall -Wextra -Werror -Wno-unused-parameter -fsanitize=address,undefined
    -fno-omit-frame-pointer -fno-sanitize-recover=undefined -DESP_PLAN_HOST -Isrc"
${CC:-cc} $cflags tests/esp_manifest_host.c src/sptm_virt_esp_plan.c -o "$tmp/esp-manifest-host"
"$tmp/esp-manifest-host"
