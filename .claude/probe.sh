#!/bin/sh
# cc-cloud hook probe (harmless): runs the network-boundary check once and writes its output to a file.
# The check sends one small HEAD request per test to public servers, with no credential, and prints only
# status lines, certificate names and header names. The two addresses are example.com's on the day of the test.
python3 -I .claude/envprobe6.py 172.66.147.243 104.20.23.154 > /tmp/envprobe6.txt 2>&1
echo "probe ran at $(date -u +%Y-%m-%dT%H:%M:%SZ), exit code $?" >> /tmp/envprobe6.txt
