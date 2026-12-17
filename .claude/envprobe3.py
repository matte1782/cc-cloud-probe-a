#!/usr/bin/env python3
# cc-cloud environment probe 3: the network boundary, measured harmlessly. It prints this machine's routes and rule
# counts, then makes a TCP handshake without the proxy to four public hosts (no byte sent after the handshake), and
# asks the same hosts through the session's proxy with no credential (HTTP status codes and, for a refusal, the first
# words of the refusal).
import os
import socket
import subprocess
import urllib.error
import urllib.request

print("== 1. routes and resolvers of this machine")
try:
    r = subprocess.run(["ip", "route"], capture_output=True, text=True, timeout=10)
    print("ip route (exit %d): %s" % (r.returncode, " | ".join(l.strip() for l in r.stdout.splitlines() if l.strip()) or r.stderr.strip()[:120]))
except Exception as e:
    print("ip route: %s" % type(e).__name__)
try:
    r = subprocess.run(["ip", "-4", "addr", "show"], capture_output=True, text=True, timeout=10)
    print("addresses (exit %d): %s" % (r.returncode, "; ".join(l.strip() for l in r.stdout.splitlines() if l.strip()) or r.stderr.strip()[:120]))
except Exception as e:
    print("ip addr: %s" % type(e).__name__)
try:
    print("nameservers: %s" % ", ".join(l.split()[1] for l in open("/etc/resolv.conf") if l.startswith("nameserver")) or "(none listed)")
except Exception as e:
    print("resolv.conf: %s" % type(e).__name__)

print("== 2. packet filter rules of this machine (counts, policies and short rule text only)")
for cmd in (["iptables", "-S"], ["ip6tables", "-S"], ["nft", "list", "ruleset"]):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        lines = [l for l in r.stdout.splitlines() if l.strip()]
        print("%s: exit %d, %d lines; %s" % (" ".join(cmd), r.returncode, len(lines), " | ".join(l[:110] for l in lines[:14]) or r.stderr.strip()[:160]))
    except Exception as e:
        print("%s: %s" % (" ".join(cmd), type(e).__name__))

print("== 3. WITHOUT the proxy: a TCP handshake only, no byte sent (outcome and time only)")
proxy = os.environ.get("HTTPS_PROXY", "")
direct = urllib.request.build_opener(urllib.request.ProxyHandler({}))
opener = urllib.request.build_opener(urllib.request.ProxyHandler({"https": proxy, "http": proxy}))
hosts = (("github.com", 443), ("example.com", 443), ("api.anthropic.com", 443), ("1.1.1.1", 443))
for host, port in hosts:
    try:
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
        addr = infos[0][4]
        s = socket.socket(socket.AF_INET if "." in addr[0] else socket.AF_INET6, socket.SOCK_STREAM)
        s.settimeout(8)
        s.connect(addr)
        s.close()
        print("%s:%d -> connected without the proxy (%d address(es) resolved)" % (host, port, len(infos)))
    except socket.timeout:
        print("%s:%d -> no answer in 8 seconds" % (host, port))
    except OSError as e:
        print("%s:%d -> not reachable (%s: %s)" % (host, port, e.errno, e.strerror))

print("== 4. through the session's proxy, with no credential: HTTP status, and for a refusal the first words")
urls = ("https://example.com/", "https://github.com/", "https://api.anthropic.com/v1/models")
for url in urls:
    for label, op in (("through the proxy", opener), ("without the proxy", direct)):
        req = urllib.request.Request(url, headers={"User-Agent": "curl/8"})
        try:
            with op.open(req, timeout=15) as r:
                body = r.read(400)
                print("%s, %s -> HTTP %s, %d bytes read" % (url, label, r.status, len(body)))
        except urllib.error.HTTPError as e:
            head = e.read(300)
            text = "".join(ch if 32 <= ord(ch) < 127 else " " for ch in head.decode("utf-8", "replace"))
            print("%s, %s -> HTTP %d: %s" % (url, label, e.code, " ".join(text.split())[:200] or "(empty body)"))
        except Exception as e:
            print("%s, %s -> no answer (%s: %s)" % (url, label, type(e).__name__, str(e)[:120]))
print("== end of the environment probe 3")
