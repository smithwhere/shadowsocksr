#!/bin/bash
SSR_SCRIPT_DIR=$(cd -- "$(dirname -- "$0")" && pwd) || exit 1
cd -- "$SSR_SCRIPT_DIR" || exit 1
. "$SSR_SCRIPT_DIR/../script-utils.sh"
ssr_start "$SSR_SCRIPT_DIR/ssserver.log" "$@"
