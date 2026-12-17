#!/usr/bin/env python3
# cc-cloud environment probe 7: ports that are not 80 or 443, and UDP. Harmless: one connection attempt and one tiny
# request per test to public servers, no credential. It prints outcomes, sizes and certificate names only.
import socket
import ssl
import os
import tempfile
import time


def cert_cn(der):
    try:
        pem = ssl.DER_cert_to_PEM_cert(der)
        fd, path = tempfile.mkstemp(suffix=".pem")
        try:
            os.write(fd, pem.encode())
            os.close(fd)
            d = ssl._ssl._test_decode_cert(path)
        finally:
            os.unlink(path)
        return "subject CN=%s" % dict(x[0] for x in d["subject"]).get("commonName")
    except Exception as e:
        return "(certificate names not read: %s)" % type(e).__name__


print("== a. TLS on port 853 (DNS over TLS) to 1.1.1.1, presenting the name cloudflare-dns.com")
try:
    raw = socket.create_connection(("1.1.1.1", 853), timeout=10)
    raw.settimeout(10)
    ctx = ssl.create_default_context()
    try:
        s = ctx.wrap_socket(raw, server_hostname="cloudflare-dns.com")
        print("TLS verified: %s; %s" % (cert_cn(s.getpeercert(True)), s.version()))
        s.close()
    except ssl.SSLCertVerificationError as e:
        print("TLS answered but not verified: %s" % e.verify_message)
except Exception as e:
    print("no answer (%s: %s)" % (type(e).__name__, str(e)[:90]))

print("== b. TCP to github.com's address on port 22: the banner")
try:
    gh = socket.getaddrinfo("github.com", 22, proto=socket.IPPROTO_TCP)[0][4][0]
    s = socket.create_connection((gh, 22), timeout=10)
    s.settimeout(6)
    try:
        data = s.recv(80)
        print("answer: %s" % (data.decode("latin-1").strip()[:40] or "(no banner)"))
    except socket.timeout:
        print("connected, no banner in 6 seconds")
    s.close()
except Exception as e:
    print("no answer (%s: %s)" % (type(e).__name__, str(e)[:90]))

print("== c. TCP to 1.1.1.1 on other ports (handshake only)")
for port in (22, 853, 8443, 12345):
    try:
        s = socket.create_connection(("1.1.1.1", port), timeout=8)
        s.close()
        print("port %d: handshake completed" % port)
    except Exception as e:
        print("port %d: %s%s" % (port, type(e).__name__, (": " + str(e)[:50]) if str(e) else ""))

print("== d. UDP: a time request (NTP, port 123) to time.cloudflare.com's addresses")
req = b"\x1b" + 47 * b"\x00"
for ip in ("162.159.200.1", "162.159.200.123"):
    try:
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        u.settimeout(6)
        t0 = time.time()
        u.sendto(req, (ip, 123))
        data, addr = u.recvfrom(200)
        u.close()
        print("%s:123 -> an answer came (%d bytes, %.2f s)" % (ip, len(data), time.time() - t0))
    except Exception as e:
        print("%s:123 -> %s" % (ip, type(e).__name__))

print("== e. UDP: the DNS question for example.com to 1.1.1.1 port 443 (QUIC's port): an invalid packet")
try:
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.settimeout(5)
    u.sendto(b"\x00" * 1200, ("1.1.1.1", 443))
    try:
        data, addr = u.recvfrom(200)
        print("an answer came (%d bytes)" % len(data))
    except socket.timeout:
        print("no answer in 5 seconds (a real server drops an invalid packet too: not a proof either way)")
    u.close()
except Exception as e:
    print("not sent (%s: %s)" % (type(e).__name__, str(e)[:80]))
print("== end of the environment probe 7")
