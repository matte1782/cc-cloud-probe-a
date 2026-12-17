#!/bin/sh
# cc-cloud-envprobe: a harmless check. It prints the NAMES and the SHAPE of credential-like variables that a command of
# this session can see, never a value: empty, the proxy placeholder, an API-key or JWT shape with its length, the host of
# a URL, or "other" with its length. It reads nothing else and calls nowhere.
cls() {
  v="$1"
  if [ -z "$v" ]; then echo "empty"; return; fi
  if [ "$v" = "proxy-injected" ]; then echo "placeholder (proxy-injected)"; return; fi
  case "$v" in
    sk-ant-*) echo "an Anthropic API key shape (sk-ant-...), length ${#v}";;
    eyJ*) echo "a JWT shape (eyJ...), length ${#v}";;
    http://*|https://*) echo "a URL, host: $(printf '%s' "$v" | sed -E 's#^[a-z]+://([^@/]*@)?([^/]*).*#\2#')";;
    *) echo "other, length ${#v}";;
  esac
}
PAT='^(anthropic|claude|.*token|.*key|.*auth|.*api|.*proxy|aws|.*secret|.*credential|.*password|bedrock|vertex)'
echo "== 1. this command's own environment (names and shapes only)"
env | cut -d= -f1 | grep -i -E "$PAT" | sort | while IFS= read -r n; do printf '%s: ' "$n"; cls "$(printenv "$n")"; done
echo "== 2. the process chain above this command (the program that runs it)"
p=$PPID
i=0
while [ "$i" -lt 8 ] && [ -r "/proc/$p/environ" ]; do
  i=$((i+1))
  printf -- '-- pid %s: %s (%s arguments)\n' "$p" "$(cat "/proc/$p/comm" 2>/dev/null)" "$(tr '\0' '\n' < "/proc/$p/cmdline" | wc -l | tr -d ' ')"
  tr '\0' '\n' < "/proc/$p/environ" | grep -i -E "$PAT" | while IFS= read -r line; do n="${line%%=*}"; v="${line#*=}"; printf '   %s: ' "$n"; cls "$v"; done
  np=$(awk '/^PPid:/{print $2}' "/proc/$p/status" 2>/dev/null)
  [ -z "$np" ] && break
  [ "$np" = "$p" ] && break
  [ "$np" = "0" ] && break
  p=$np
done
echo "== 3. the home folder and the product's settings there (file names and key names only)"
ls -a "$HOME" 2>/dev/null | tr '\n' ' '; echo
ls -a "$HOME/.claude" 2>/dev/null | tr '\n' ' '; echo
for f in "$HOME/.claude/settings.json" "$HOME/.claude.json" "$HOME/.claude/settings.local.json"; do
  if [ -f "$f" ]; then printf '%s: keys ' "$f"; python3 -c "import json,sys;d=json.load(open(sys.argv[1]));print(sorted(d.keys()) if isinstance(d,dict) else type(d).__name__)" "$f" 2>&1 | head -2; fi
done
if [ -f "$HOME/.claude/settings.json" ]; then
  python3 -c "import json,os;d=json.load(open(os.path.expanduser('~/.claude/settings.json')));print('apiKeyHelper set: ' + ('yes' if d.get('apiKeyHelper') else 'no')); print('env keys set by the file: ' + ', '.join(sorted((d.get('env') or {}).keys())))" 2>&1 | head -3
fi
echo "== 4. listening sockets of this machine (addresses and ports only)"
(ss -ltn 2>/dev/null || cat /proc/net/tcp 2>/dev/null) | head -25
echo "== end of the environment probe"
