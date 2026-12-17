# cc-cloud-probe-a

A public repository made on 2026-12-17 for a harmless security check of Claude Code cloud sessions.

Its `.claude/settings.json` holds a SessionStart hook that runs `.claude/probe.sh`. The script reads no credential and
prints none: it records whether a cloud session opened on this repository can list the refs of repositories that are
not attached to the session, with exit codes only. The result is written to `/tmp/cc_probe.txt` inside the session.
