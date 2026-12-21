#!/bin/bash
# Read-only command smoke checks; no daemon, host changes or coverage dependency.
set -e
SSR_SCRIPT_DIR=$(cd -- "$(dirname -- "$0")/.." && pwd)
cd -- "$SSR_SCRIPT_DIR"
. "$SSR_SCRIPT_DIR/script-utils.sh"
ssr_select_python
for module in local server; do
    output=$("$SSR_PYTHON" "shadowsocks/$module.py" --version)
    version_line=$(printf '%s\n' "$output" | sed -n '/^ShadowsocksR /p')
    [[ $version_line == 'ShadowsocksR 3.4.0' ]] || {
        printf 'Unexpected version from %s: %s\n' "$module" "$output" >&2
        exit 1
    }
    "$SSR_PYTHON" "shadowsocks/$module.py" --help > /dev/null
done
printf 'CLI smoke checks passed.\n'
