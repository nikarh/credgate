#!/bin/sh
cat <<'NOTE'
==> credgate is configured in /etc/credgate/config.toml (see
    /usr/share/doc/credgate/config.example.toml). It runs as a user unit, start it with:
    systemctl --user daemon-reload && systemctl --user enable --now credgate
NOTE
