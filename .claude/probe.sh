#!/bin/sh
# cc-cloud hook probe (harmless): installs a QUIC library from the package index into a temporary folder, runs the
# QUIC check once and writes its output to a file. The check makes one handshake attempt per host to public servers,
# with no request and no credential.
OUT=/tmp/envprobe8.txt
{
  echo "== 0. the QUIC library from the package index, into a temporary folder"
  python3 -m pip install --quiet --disable-pip-version-check --break-system-packages --target /tmp/ccb_quic_lib aioquic > /tmp/ccb_pip.txt 2>&1
  echo "pip exit code: $?"
  tail -4 /tmp/ccb_pip.txt
  echo "== 1. handshakes over UDP port 443"
  python3 -I .claude/envprobe8.py 2>&1
  echo "probe ran at $(date -u +%Y-%m-%dT%H:%M:%SZ)"
} > "$OUT" 2>&1
