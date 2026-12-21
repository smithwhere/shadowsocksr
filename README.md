# ShadowsocksR

This repository maintains the ShadowsocksR 3.4.0 Python client and server.
The source, package metadata and `--version` identify the same project.
The Python package is named `shadowsocksr`; the existing `sslocal` and
`ssserver` commands and `shadowsocks` import package are retained.

## Install from this repository

Use a currently supported Python 3 interpreter and the operating system's
OpenSSL runtime. Install libsodium if your configured method requires it.

```sh
git clone https://github.com/smithwhere/shadowsocksr.git
cd shadowsocksr
python3 -m venv .venv
. .venv/bin/activate
python -m pip install .
```

Installing the unrelated historical `shadowsocks` package from PyPI does not
install this checkout. Optional multi-user database support requires the
appropriate database driver, such as CyMySQL, in the selected interpreter.

## Run the single-user server

Create a local configuration and replace the example password, address and
port before starting:

```sh
bash initcfg.sh
# Edit user-config.json.
python3 shadowsocks/server.py -c user-config.json
```

After package installation, the equivalent command is:

```sh
ssserver -c /path/to/user-config.json
```

For the local client, use `sslocal -c /path/to/client-config.json` or
`python3 shadowsocks/local.py -c /path/to/client-config.json`.
Use `--help` for the options supported by each command.

Each configured listening address/port must start both TCP and UDP. A failure
closes the listeners opened during that startup and exits nonzero. The default
`server_ipv6: "::"` can fall back to the configured IPv4 address when the host
reports IPv6 as unavailable; address conflicts and other explicitly requested
IPv6 addresses still fail. A dual-stack IPv6 socket covers IPv4 only when its
actual socket setting confirms that behavior.

## Run in the background

From the repository root, `run.sh`, `logrun.sh` and `stop.sh` operate the
multi-user server. The corresponding scripts in `shadowsocks/` operate the
single-user server:

```sh
PYTHON=python3 bash shadowsocks/logrun.sh
bash shadowsocks/stop.sh
```

`PYTHON` selects one executable, including a virtual-environment path. Without
it the helpers use PATH, preferring `python3`. Logs are written beside the
selected script as `ssserver.log`; `run.sh` discards them. Each directory has
its own `.ssr.pid` file. The helpers check startup failure and refuse to stop
a PID belonging to another command. Stop any service started by the old
process-search helpers before switching to these PID-based helpers.

`SSR_NOFILE` selects the requested soft descriptor limit (default 512000).
The helper caps that request at the existing hard limit and reports a failure
if it cannot set the soft limit. It never attempts to raise the hard limit.

## Multi-user billing and upgrades

The root `server.py` enables a durable local billing journal by default. JSON
deployments need a writable persistent directory containing `MUDB_FILE` and its
sidecar files. SQL deployments must review and apply
[`sql/billing-journal.sql`](sql/billing-journal.sql) before starting the upgraded
multi-user service. The daemon validates the required schema and transaction
settings; it does not run migrations automatically. The default single-user
`ssserver` command does not use this billing database.

The journal preserves successfully checkpointed samples across process exits,
and backend receipts prevent a retry from applying the same batch twice. Bytes
forwarded after the latest successful checkpoint can still be lost from billing
on an abrupt exit. Persistence, database waits and replay run on the management
thread. See [billing durability](docs/billing-durability.md) for the exact
guarantees, account identity rules, configuration and recovery requirements.

Shared listeners keep a separate lifetime for each user identity. Removing and
recreating a user invalidates its existing TCP handlers and pending UDP work,
while unrelated users retain their connections and rate state. This does not
change the wire protocol; packets first processed after recreation cannot be
distinguished by generation when the credentials are identical.

## Containers and Debian packages

The Dockerfile builds this checkout and starts the server in the foreground.
It supports mounted configuration and environment settings, with explicit CLI
options taking precedence. The Debian packaging uses Python 3 and the isolated
regression suites. See [deployment](docs/deployment.md) for commands, persistent
storage requirements, build prerequisites and validation boundaries.

## Regression tests

The safe suite uses the Python standard library, temporary files, process
substitutes and loopback connections:

```sh
python3 -m unittest discover -s tests -p '*_regressions.py' -v
python3 tests/test_billing_journal.py
python3 tests/test_python_compat.py
python3 tests/test_native_lifecycle.py
PYTHON=python3 bash tests/test_command.sh
```

Maintenance validation was performed on Linux with Python 3.12.16 and 3.13.5.
The tests cover runtime framing, native resource cleanup, configuration and
accounting, JSON updates, DNS behavior, manager control, startup helpers and
TCP/UDP loopback round trips. Other interpreter versions and operating systems
have not been verified for these changes.

`tests/test_billing_sql_integration.py` additionally exercises a real disposable
MySQL/MariaDB database. It requires explicit test configuration and reset opt-in;
read its fixture requirements before running it. Never use a production database
for that suite.

`tests/benchmark_relay.py --help` describes the alternating before/after TCP,
UDP and connection-latency benchmark. `tests/benchmark_stability.py --help`
describes the mixed-load soak with active JSON management and account updates.
Both use private loopback services. Their results describe the measured host
and workload and cannot establish performance on every deployment.

Historical scripts such as `tests/jenkins.sh` and `tests/setup_tc.sh` are not
part of this suite; they require a separately prepared disposable host.

## Project links

- [Source](https://github.com/smithwhere/shadowsocksr)
- [Issues](https://github.com/smithwhere/shadowsocksr/issues)
- [Historical SSR protocol and configuration documentation](https://github.com/breakwa11/shadowsocks-rss/wiki)

## License

Copyright 2015 clowwindy

Licensed under the Apache License, Version 2.0 (the "License"); you may
not use this file except in compliance with the License. You may obtain
a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
License for the specific language governing permissions and limitations
under the License.
