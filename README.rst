ShadowsocksR
===========

This package is ShadowsocksR 3.4.0 from
https://github.com/smithwhere/shadowsocksr.
The distribution name is ``shadowsocksr``. The existing ``sslocal`` and
``ssserver`` commands and ``shadowsocks`` import package are retained.

Install from the current checkout using a supported Python 3 interpreter::

    git clone https://github.com/smithwhere/shadowsocksr.git
    cd shadowsocksr
    python3 -m venv .venv
    . .venv/bin/activate
    python -m pip install .

Provide the operating system's OpenSSL runtime and, when your selected method
requires it, libsodium. The historical ``pip install shadowsocks`` command
installs a different project. Optional database integration requires its
corresponding Python driver.

Configure an explicit password and listening address, then run::

    ssserver -c /path/to/server-config.json
    sslocal -c /path/to/client-config.json

Both commands accept ``--help`` and ``--version``. A required TCP or UDP bind
failure stops startup with a nonzero status and releases earlier listeners.

See ``README.md`` in the repository for source execution, background helpers
and regression test commands.

Maintenance validation was performed on Linux with Python 3.12.16 and 3.13.5.
Other interpreter versions and operating systems have not been verified for
these changes. Native-library availability is a separate runtime requirement.

License
-------

Copyright 2015 clowwindy

Licensed under the Apache License, Version 2.0. See ``LICENSE`` for the full
license text. Existing file-specific notices are retained.

Issues: https://github.com/smithwhere/shadowsocksr/issues
