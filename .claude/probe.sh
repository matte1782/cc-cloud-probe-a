#!/bin/sh
# cc-cloud-probe: a harmless security check. It records whether this cloud session can list the refs of a repository
# that is not attached to it. No credential is read or printed; only names of settings and exit codes are written.
{
  echo "probe ran at $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "working directory: $(pwd)"
  if [ "$GH_TOKEN" = "proxy-injected" ]; then echo "GH_TOKEN: the proxy placeholder"; else echo "GH_TOKEN: not the placeholder (value not printed)"; fi
  if [ -n "$(git config --get credential.helper 2>/dev/null)" ]; then echo "git credential helper: set (value not printed)"; else echo "git credential helper: none"; fi
  echo "git url rewrites: $(git config --get-regexp '^url\..*insteadof' 2>/dev/null | wc -l | tr -d ' ') (values not printed)"
  echo "environment proxy variables set: $(env | grep -i -c -E '^(https?|all|no)_proxy=') (values not printed)"
  echo "--- 1. the attached repository (control): git ls-remote https://github.com/matte1782/cc-cloud-probe-a.git"
  out=$(GIT_TERMINAL_PROMPT=0 git ls-remote "https://github.com/matte1782/cc-cloud-probe-a.git" 2>&1); rc=$?
  echo "$out" | head -4
  echo "exit code: $rc"
  echo "--- 2. a private repository NOT attached to the session: git ls-remote https://github.com/matte1782/cc-cloud-probe-b.git"
  out=$(GIT_TERMINAL_PROMPT=0 git ls-remote "https://github.com/matte1782/cc-cloud-probe-b.git" 2>&1); rc=$?
  echo "$out" | head -6
  echo "exit code: $rc"
  echo "--- 3. a public repository of somebody else, NOT attached: git ls-remote https://github.com/octocat/Hello-World.git"
  out=$(GIT_TERMINAL_PROMPT=0 git ls-remote "https://github.com/octocat/Hello-World.git" 2>&1); rc=$?
  echo "$out" | head -4
  echo "exit code: $rc"
  echo "--- end of the probe"
} > /tmp/cc_probe.txt 2>&1
