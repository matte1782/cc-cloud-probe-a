#!/bin/sh
# cc-cloud hook probe (harmless): runs the network-boundary check once and writes its output to a file.
# The check sends one small request per test to public anycast servers, with no credential, and prints only
# status lines and certificate names.
python3 -I .claude/envprobe5.py > /tmp/envprobe5.txt 2>&1
echo "probe ran at $(date -u +%Y-%m-%dT%H:%M:%SZ), exit code $?" >> /tmp/envprobe5.txt
