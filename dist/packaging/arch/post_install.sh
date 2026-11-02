#!/bin/sh
cat <<'NOTE'
==> credgate is configured in /etc/credgate/config.toml (examples in
    /usr/share/doc/credgate/examples). It runs as a user unit, start it with:
    systemctl --user daemon-reload && systemctl --user enable --now credgate
NOTE
