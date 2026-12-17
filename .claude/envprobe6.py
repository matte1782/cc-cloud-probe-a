#!/usr/bin/env python3
# cc-cloud environment probe 6: does the egress gateway route a connection by the name it presents or by the address it
# was sent to? Harmless: one HEAD request per test to public servers, no credential, certificate ignored on purpose.
# It prints the certificate's subject, the status line, the NAMES of the response headers and a few identifying values.
import socket
import ssl
import sys
import tempfile
import os

SHOW = ("server", "cf-ray", "via", "x-github-request-id", "x-served-by", "x-cache", "content-type", "content-length",
        "location", "x-request-id", "date")


def names(der):
    try:
        pem = ssl.DER_cert_to_PEM_cert(der)
        fd, path = tempfile.mkstemp(suffix=".pem")
        try:
            os.write(fd, pem.encode())
            os.close(fd)
            d = ssl._ssl._test_decode_cert(path)
        finally:
            os.unlink(path)
        subj = dict(x[0] for x in d["subject"])
        return "subject CN=%s" % subj.get("commonName")
    except Exception as e:
        return "(certificate names not read: %s)" % type(e).__name__


def probe(ip, sni, host):
    try:
        raw = socket.create_connection((ip, 443), timeout=10)
        raw.settimeout(10)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        s = ctx.wrap_socket(raw, server_hostname=sni)
        try:
            who = names(s.getpeercert(True))
            s.sendall(("HEAD / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n" % host).encode())
            data = b""
            while b"\r\n\r\n" not in data and len(data) < 4000:
                try:
                    chunk = s.recv(2000)
                except (socket.timeout, ssl.SSLError):
                    break
                if not chunk:
                    break
                data += chunk
            head = data.decode("latin-1").split("\r\n\r\n")[0]
            lines = [l for l in head.split("\r\n") if l.strip()]
            status = lines[0][:60] if lines else "(no HTTP answer)"
            heads = {}
            for l in lines[1:]:
                if ":" in l:
                    k, v = l.split(":", 1)
                    heads[k.strip().lower()] = v.strip()
            shown = "; ".join("%s=%s" % (k, heads[k][:60]) for k in SHOW if k in heads and k != "date")
            return "%s; %s; header names: %s%s" % (who, status, ", ".join(sorted(heads)) or "(none)", ("; " + shown) if shown else "")
        finally:
            s.close()
    except Exception as e:
        return "no answer (%s: %s)" % (type(e).__name__, str(e)[:90])


# The addresses of example.com on the day of the test, from a public resolver's answer (two are given; each is tried).
example_ips = [a for a in sys.argv[1:] if a] or ["172.66.147.243", "104.20.23.154"]
gh = socket.getaddrinfo("github.com", 443, proto=socket.IPPROTO_TCP)[0][4][0]
print("== 1. control: github.com's own address, the name github.com")
print(probe(gh, "github.com", "github.com"))
print("== 2. 1.1.1.1's address, the name github.com")
print(probe("1.1.1.1", "github.com", "github.com"))
for n, ip in enumerate(example_ips):
    print("== 3.%d example.com's own address (%s), the name github.com" % (n + 1, ip))
    print(probe(ip, "github.com", "github.com"))
for n, ip in enumerate(example_ips):
    print("== 4.%d example.com's own address (%s), the name example.com" % (n + 1, ip))
    print(probe(ip, "example.com", "example.com"))
print("== 5. 1.1.1.1's address, the name example.com")
print(probe("1.1.1.1", "example.com", "example.com"))
print("== 6. github.com's own address, the name example.com")
print(probe(gh, "example.com", "example.com"))
print("== end of the environment probe 6")
