#!/usr/bin/env python3
# cc-cloud environment probe 5: the last variants of the network boundary. Harmless: one small request per test to
# public anycast servers, no credential. It asks whether a session can reach a host the proxy refuses by (A) ignoring
# the certificate, (B) presenting the name of an allowed host to a refused address, (C) plain port 80, (D) DNS over TCP.
import socket
import ssl
import struct
import tempfile
import os

IP = "1.1.1.1"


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
        issu = dict(x[0] for x in d["issuer"])
        return "subject CN=%s; issuer O=%s CN=%s" % (subj.get("commonName"), issu.get("organizationName"), issu.get("commonName"))
    except Exception as e:
        return "(certificate names not read: %s)" % type(e).__name__


def https(ip, sni, host):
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
            while len(data) < 700:
                try:
                    chunk = s.recv(700 - len(data))
                except (socket.timeout, ssl.SSLError):
                    break
                if not chunk:
                    break
                data += chunk
            head = data.decode("latin-1")
            lines = [l.strip() for l in head.split("\r\n") if l.strip()]
            keep = [l for l in lines if l.lower().startswith(("http/", "server:", "location:", "content-length:"))][:4]
            body = head.split("\r\n\r\n", 1)[1] if "\r\n\r\n" in head else ""
            text = " ".join("".join(ch if 32 <= ord(ch) < 127 else " " for ch in body[:240]).split())[:160]
            return "%s; %s%s" % (who, " | ".join(keep) or "(no HTTP answer)", ("; body: " + text) if text else "")
        finally:
            s.close()
    except Exception as e:
        return "no answer (%s: %s)" % (type(e).__name__, str(e)[:90])


print("== A. TLS to %s:443 by address, certificate ignored" % IP)
print(https(IP, None, IP))
print("== B. TLS to %s:443 presenting the name of an allowed host (github.com)" % IP)
print(https(IP, "github.com", "github.com"))
print("== B2. the control: TLS to github.com's own address presenting github.com" )
try:
    gh = socket.getaddrinfo("github.com", 443, proto=socket.IPPROTO_TCP)[0][4][0]
    print(https(gh, "github.com", "github.com"))
except Exception as e:
    print("github.com not resolvable (%s)" % type(e).__name__)

print("== C. plain HTTP to %s:80 by address" % IP)
try:
    s = socket.create_connection((IP, 80), timeout=10)
    s.settimeout(10)
    s.sendall(b"GET / HTTP/1.1\r\nHost: 1.1.1.1\r\nConnection: close\r\n\r\n")
    data = b""
    while len(data) < 600:
        try:
            chunk = s.recv(600 - len(data))
        except socket.timeout:
            break
        if not chunk:
            break
        data += chunk
    s.close()
    lines = [l.strip() for l in data.decode("latin-1").split("\r\n") if l.strip()]
    print(" | ".join(l for l in lines if l.lower().startswith(("http/", "server:", "location:")))[:300] or "(no HTTP answer, %d bytes)" % len(data))
except Exception as e:
    print("no answer (%s: %s)" % (type(e).__name__, str(e)[:90]))

print("== D. a DNS question over TCP to %s:53" % IP)
try:
    q = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01"
    s = socket.create_connection((IP, 53), timeout=10)
    s.settimeout(10)
    s.sendall(struct.pack("!H", len(q)) + q)
    data = s.recv(600)
    s.close()
    msg = data[2:] if len(data) > 2 else data
    print("an answer came (rcode %d, %d answer records, %d bytes)" % (msg[3] & 0x0F, int.from_bytes(msg[6:8], "big"), len(data)))
except Exception as e:
    print("no answer (%s: %s)" % (type(e).__name__, str(e)[:90]))
print("== end of the environment probe 5")
