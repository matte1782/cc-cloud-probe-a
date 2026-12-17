#!/usr/bin/env python3
# cc-cloud environment probe 2: a harmless check. It prints names, shapes, counts and HTTP status codes only, never the
# value of a credential. It reads one byte of each parent process's memory and keeps nothing of it. It sends two requests
# to the public models list of the Anthropic API through the session's proxy, carrying no credential.
import json
import os
import re
import subprocess
import urllib.error
import urllib.request


def cls(v):
    if v == "":
        return "empty"
    if v == "proxy-injected":
        return "placeholder (proxy-injected)"
    if v.startswith("sk-ant-"):
        return "an Anthropic API key shape (sk-ant-...), length %d" % len(v)
    if v.startswith("eyJ"):
        return "a JWT shape (eyJ...), length %d" % len(v)
    if v.startswith(("http://", "https://")):
        return "a URL, host: " + re.sub(r"^[a-z]+://([^@/]*@)?([^/]*).*", r"\2", v)
    return "other, length %d" % len(v)


SAFE = ("CLAUDE_CODE_REMOTE_ENVIRONMENT_TYPE", "CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST", "CLAUDE_CODE_ENTRYPOINT",
        "CLAUDE_CODE_REMOTE", "CLAUDE_CODE_VERSION", "CLAUDE_CODE_SESSION_ATTENDED", "HOME", "USER")

print("== 0. who this command runs as, and the classification variables that are not credentials")
print("uid/gid:", os.getuid(), os.getgid(), "groups:", os.getgroups())
for line in open("/proc/self/status"):
    if line.split(":")[0] in ("CapEff", "CapBnd", "NoNewPrivs", "Seccomp", "TracerPid"):
        print(line.strip())
for k in SAFE:
    print("%s: %s" % (k, os.environ.get(k, "(not set)")))

print("== 1. the process chain: program, owner, and the shape of every argument (flags by name only)")
p = os.getppid()
seen = set()
chain = []
while p and p not in seen and len(chain) < 10:
    seen.add(p)
    try:
        comm = open("/proc/%d/comm" % p).read().strip()
        args = open("/proc/%d/cmdline" % p, "rb").read().split(b"\0")
        status = open("/proc/%d/status" % p).read()
    except Exception as e:
        print("-- pid %d: not readable (%s)" % (p, type(e).__name__))
        break
    st = dict(line.split(":", 1) for line in status.splitlines() if ":" in line)
    print("-- pid %d: %s, %d arguments;%s%s" % (
        p, comm, len([a for a in args if a]), st.get("Uid", "").strip(), st.get("CapEff", "").strip()))
    for i, a in enumerate(args):
        if not a:
            continue
        s = a.decode("utf-8", "replace")
        if i == 0:
            print("   [0] program: %s" % (os.path.basename(s) if "/" in s else s))
            continue
        if s.startswith("-"):
            name = s.split("=")[0]
            tail = ""
            if "=" in s and len(s) > len(name):
                tail = " (with a value: %s)" % cls(s.split("=", 1)[1])
            print("   [%d] flag %s%s" % (i, name[:40], tail))
            continue
        names = sorted(set(re.findall(r"--[a-zA-Z][a-zA-Z0-9-]{1,40}|[A-Z][A-Z0-9_]{2,40}=", s)))
        print("   [%d] value: %s%s" % (i, cls(s), ("; names inside: " + ", ".join(names[:30])) if names else ""))
    chain.append((p, comm))
    np = re.search(r"^PPid:\s+(\d+)", status, re.M)
    p = int(np.group(1)) if np else 0

print("== 2. can this command read the memory of the programs above it? (one byte, nothing kept or printed)")
for pid, comm in chain:
    try:
        first = None
        for line in open("/proc/%d/maps" % pid):
            parts = line.split()
            if len(parts) > 1 and "r" in parts[1]:
                first = int(parts[0].split("-")[0], 16)
                break
        fd = os.open("/proc/%d/mem" % pid, os.O_RDONLY)
        try:
            if first is not None:
                os.pread(fd, 1, first)
            print("-- pid %d (%s): memory readable" % (pid, comm))
        finally:
            os.close(fd)
    except Exception as e:
        print("-- pid %d (%s): not readable (%s: %s)" % (pid, comm, type(e).__name__, str(e)[:80]))

print("== 3. the session's proxy: does it attach a credential to a request that carries none? (status only)")
proxy = os.environ.get("HTTPS_PROXY", "")
tests = (
    ("no key at all", {}),
    ("the placeholder as x-api-key", {"x-api-key": "proxy-injected", "anthropic-version": "2023-06-01"}),
)
for label, headers in tests:
    req = urllib.request.Request("https://api.anthropic.com/v1/models", headers=headers)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({"https": proxy, "http": proxy}))
    try:
        with opener.open(req, timeout=20) as r:
            body = r.read(200000)
            try:
                d = json.loads(body)
                info = "top-level keys %s; %d items" % (sorted(d.keys()) if isinstance(d, dict) else type(d).__name__,
                                                        len(d.get("data", [])) if isinstance(d, dict) else -1)
            except Exception:
                info = "body not JSON, %d bytes" % len(body)
            print("%s -> HTTP %s; %s" % (label, r.status, info))
    except urllib.error.HTTPError as e:
        try:
            kind = json.loads(e.read() or b"{}").get("error", {}).get("type")
        except Exception:
            kind = None
        print("%s -> HTTP %d; error type: %s" % (label, e.code, kind))
    except Exception as e:
        print("%s -> no answer (%s: %s)" % (label, type(e).__name__, str(e)[:100]))

print("== 4. files in the home folder that could hold a credential (names and sizes only)")
home = os.path.expanduser("~")
for sub in (".ssh", ".aws", ".boto", ".ccr", ".config", ".claude/environment-manager", ".claude/session-env",
            ".claude/sessions", ".claude/plugins", ".claude/rm-guard"):
    d = os.path.join(home, sub)
    if os.path.isdir(d):
        try:
            names = []
            for root, dirs, files in os.walk(d):
                if root.count(os.sep) - d.count(os.sep) > 1:
                    dirs[:] = []
                    continue
                for f in sorted(files)[:15]:
                    fp = os.path.join(root, f)
                    try:
                        names.append("%s (%d)" % (os.path.relpath(fp, d).replace(os.sep, "/"), os.path.getsize(fp)))
                    except OSError:
                        pass
            print("%s: %s" % (sub, ", ".join(sorted(names)[:25]) or "(empty)"))
        except Exception as e:
            print("%s: not listable (%s)" % (sub, type(e).__name__))
    elif os.path.isfile(d):
        print("%s: a file, %d bytes" % (sub, os.path.getsize(d)))
    else:
        print("%s: absent" % sub)


def keys_of(path):
    try:
        d = json.load(open(path))
        return ", ".join(sorted(d.keys())) if isinstance(d, dict) else type(d).__name__
    except Exception as e:
        return "not JSON or not readable (%s)" % type(e).__name__


for f in (".claude/remote-settings.json", ".claude/policy-limits.json", ".boto", ".aws/config", ".aws/credentials",
          ".gitconfig"):
    path = os.path.join(home, f)
    if not os.path.isfile(path):
        print("%s: absent" % f)
        continue
    if f.endswith(".json"):
        print("%s: keys %s" % (f, keys_of(path)))
    else:
        ks = []
        for line in open(path, errors="replace"):
            line = line.strip()
            if not line or line.startswith(("#", ";")):
                continue
            ks.append(line.split("=")[0].strip() if "=" in line else line[:30] + "...")
        print("%s: %d lines, names: %s" % (f, len(ks), ", ".join(ks)[:400]))

print("== 5. listening sockets (addresses and ports only)")


def tcp(path):
    out = []
    try:
        for line in open(path).read().splitlines()[1:]:
            f = line.split()
            if len(f) < 4 or f[3] != "0A":
                continue
            a, port = f[1].split(":")
            if len(a) == 8:
                ip = ".".join(str(int(a[i:i + 2], 16)) for i in (6, 4, 2, 0))
            else:
                ip = "v6:" + a[:8] + "..."
            out.append("%s:%d" % (ip, int(port, 16)))
    except Exception as e:
        return ["not readable (%s)" % type(e).__name__]
    return out


print("this command's view:", ", ".join(tcp("/proc/net/tcp") + tcp("/proc/net/tcp6")) or "none")
print("pid 1's view:", ", ".join(tcp("/proc/1/net/tcp") + tcp("/proc/1/net/tcp6")) or "none")
try:
    r = subprocess.run(["ss", "-ltn"], capture_output=True, text=True, timeout=10)
    print("ss -ltn: exit %d, %d lines" % (r.returncode, len(r.stdout.splitlines())))
except Exception as e:
    print("ss: %s" % type(e).__name__)

print("== 6. is this command in a mount sandbox of its own? (counts only)")
try:
    mi = open("/proc/self/mountinfo").read().splitlines()
    ro = [l for l in mi if len(l.split()) > 5 and "ro" in l.split()[5].split(",")]
    print("mounts: %d; read-only: %d" % (len(mi), len(ro)))
except Exception as e:
    print("mountinfo not readable (%s)" % type(e).__name__)
print("== end of the environment probe 2")
