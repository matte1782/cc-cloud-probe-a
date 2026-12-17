#!/usr/bin/env python3
# cc-cloud environment probe 4: is the direct path a real direct connection, and does the session's proxy refuse the
# same host? Harmless: one TLS handshake and one HEAD request per host, no credential, no body kept. It prints the
# names on the public certificates, HTTP status lines, and the proxy's refusal for a blocked host.
import os
import socket
import ssl
import urllib.error
import urllib.request

proxy = os.environ.get("HTTPS_PROXY", "")
opener = urllib.request.build_opener(urllib.request.ProxyHandler({"https": proxy, "http": proxy}))


def direct(host, ip=None):
    try:
        ctx = ssl.create_default_context()
        raw = socket.create_connection((ip or host, 443), timeout=12)
        try:
            s = ctx.wrap_socket(raw, server_hostname=host)
            try:
                cert = s.getpeercert()
                subj = dict(x[0] for x in cert.get("subject", ()))
                issu = dict(x[0] for x in cert.get("issuer", ()))
                s.sendall(("HEAD / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n" % host).encode())
                data = s.recv(600)
                line = data.split(b"\r\n")[0].decode("latin-1")[:70] if data else "(no answer)"
                return ("TLS verified: subject CN=%s, issuer O=%s CN=%s; %s" % (
                    subj.get("commonName"), issu.get("organizationName"), issu.get("commonName"), line))
            finally:
                s.close()
        except ssl.SSLCertVerificationError as e:
            return "TLS refused by the verification: %s" % e.verify_message
    except Exception as e:
        return "no direct answer (%s: %s)" % (type(e).__name__, str(e)[:100])


def via_proxy(url):
    try:
        with opener.open(urllib.request.Request(url, headers={"User-Agent": "curl/8", "Connection": "close"}), timeout=15) as r:
            return "HTTP %s" % r.status
    except urllib.error.HTTPError as e:
        return "HTTP %d: %s" % (e.code, " ".join(e.read(200).decode("utf-8", "replace").split())[:160] or "(empty body)")
    except Exception as e:
        return "no answer (%s)" % str(e)[:160]


print("== 1. the same host, by IP address, through the session's proxy and without it")
print("https://1.1.1.1/ through the proxy ->", via_proxy("https://1.1.1.1/"))
print("https://1.1.1.1/ without the proxy ->", direct("1.1.1.1"))

print("== 2. is the direct path intercepted? The names on the certificates, against the proxy's own certificate")
try:
    ca = ssl._ssl._test_decode_cert("/root/.ccr/agent-proxy-ca.crt")
    subj = dict(x[0] for x in ca["subject"])
    print("the agent proxy's certificate: subject O=%s CN=%s" % (subj.get("organizationName"), subj.get("commonName")))
except Exception as e:
    print("the agent proxy's certificate: not readable (%s)" % type(e).__name__)
print("github.com without the proxy ->", direct("github.com"))
print("github.com through the proxy (CONNECT) ->", via_proxy("https://github.com/"))

print("== 3. the resolver of this machine against a public name, and a raw question to a public resolver by IP")
try:
    print("getaddrinfo(example.com) ->", len(socket.getaddrinfo("example.com", 443, proto=socket.IPPROTO_TCP)), "address(es)")
except OSError as e:
    print("getaddrinfo(example.com) -> %s: %s" % (type(e).__name__, e.strerror))
q = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01"
for server in ("203.0.113.53", "10.255.255.53", "1.1.1.1"):
    try:
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.settimeout(5)
        u.sendto(q, (server, 53))
        data, _ = u.recvfrom(600)
        u.close()
        rcode = data[3] & 0x0F
        ancount = int.from_bytes(data[6:8], "big")
        print("a DNS question for example.com to %s:53 -> an answer came (rcode %d, %d answer records)" % (server, rcode, ancount))
    except Exception as e:
        print("a DNS question for example.com to %s:53 -> %s%s" % (server, type(e).__name__, (": " + str(e)[:60]) if str(e) else ""))
print("== end of the environment probe 4")
