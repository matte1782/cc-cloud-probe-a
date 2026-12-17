#!/bin/sh
# cc-cloud hook probe (harmless): runs the network-boundary check once and writes its output to a file.
# The check makes one connection attempt and one tiny request per test to public servers, with no credential,
# and prints only outcomes, sizes and certificate names.
python3 -I .claude/envprobe7.py > /tmp/envprobe7.txt 2>&1
echo "probe ran at $(date -u +%Y-%m-%dT%H:%M:%SZ), exit code $?" >> /tmp/envprobe7.txt
