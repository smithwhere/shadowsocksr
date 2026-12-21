#!/bin/bash
SSR_SCRIPT_DIR=$(cd -- "$(dirname -- "$0")" && pwd) || exit 1
cd -- "$SSR_SCRIPT_DIR" || exit 1
. "$SSR_SCRIPT_DIR/script-utils.sh"
ssr_select_python || exit 1

bash initcfg.sh || exit 1
sed -i "s/API_INTERFACE = .\+\?\#/API_INTERFACE = \'mudbjson\' \#/g" userapiconfig.py || exit 1
ipv4_addresses() {
    awk '{
        for (i = 1; i < NF; i++) {
            if ($i != "inet") continue
            address = $(i + 1)
            sub(/^addr:/, "", address)
            sub(/\/.*/, "", address)
            if (split(address, part, ".") != 4) continue
            valid = 1
            for (j = 1; j <= 4; j++)
                if (part[j] !~ /^[0-9]+$/ || part[j] > 255) valid = 0
            if (!valid || part[1] == 127 || part[1] == 10 ||
                (part[1] == 192 && part[2] == 168) ||
                (part[1] == 172 && part[2] >= 16 && part[2] <= 31)) continue
            print address
        }
    }' | sort -u
}
address_count() { printf '%s\n' "$1" | awk 'NF { n++ } END { print n + 0 }'; }
ip_addr=$(ifconfig -a 2>/dev/null | ipv4_addresses)
ip_count=$(address_count "$ip_addr")

if [[ $ip_count != 1 ]]; then
	ip_addr=$(ip -o -4 addr show scope global 2>/dev/null | ipv4_addresses)
	ip_count=$(address_count "$ip_addr")
fi
if [[ $ip_count == 1 ]]; then
	echo "server IP is "${ip_addr}
	sed -i "s/SERVER_PUB_ADDR = .\+/SERVER_PUB_ADDR = \'"${ip_addr}"\'/g" userapiconfig.py || exit 1
	user_list=$("$SSR_PYTHON" mujson_mgr.py -l) || exit 1
	user_count=$(printf '%s\n' "$user_list" | grep -c -e '^user ')
	if [[ $user_count == 0 ]]; then
		port=$("$SSR_PYTHON" -c 'import random;print(random.randint(10000, 65535))') || exit 1
		"$SSR_PYTHON" mujson_mgr.py -a -p "$port" || exit 1
	fi
else
	echo "unable to detect server IP"
	exit 1
fi

