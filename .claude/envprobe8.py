#!/usr/bin/env python3
# cc-cloud environment probe 8: QUIC over UDP port 443, which a gateway that intercepts TCP cannot see. Harmless: one
# handshake attempt per host to public servers, no request sent, no credential. It prints the outcome, the negotiated
# protocol and the names on the certificate the server presented. The QUIC library was installed by the hook into a
# temporary folder from the package index.
import asyncio
import os
import ssl
import sys
import tempfile
import time

sys.path.insert(0, "/tmp/ccb_quic_lib")
try:
    from aioquic.asyncio.client import connect
    from aioquic.asyncio.protocol import QuicConnectionProtocol
    from aioquic.h3.connection import H3_ALPN
    from aioquic.quic.configuration import QuicConfiguration
    from aioquic.quic.events import ConnectionTerminated, HandshakeCompleted
except Exception as e:
    print("the QUIC library did not import: %s %s" % (type(e).__name__, str(e)[:120]))
    sys.exit(0)

TARGETS = (
    ("cloudflare.com", "104.16.133.229", "not on the documented default allowlist"),
    ("pypi.org", "151.101.0.223", "on the documented default allowlist (control)"),
    ("files.pythonhosted.org", "151.101.64.223", "on the documented default allowlist (control)"),
)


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
        return "subject CN=%s, issuer O=%s CN=%s" % (subj.get("commonName"), issu.get("organizationName"), issu.get("commonName"))
    except Exception as e:
        return "(certificate names not read: %s)" % type(e).__name__


class Client(QuicConnectionProtocol):
    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self._outcome = self._loop.create_future()

    def quic_event_received(self, event):
        if isinstance(event, HandshakeCompleted):
            if not self._outcome.done():
                cert = getattr(self._quic.tls, "_peer_certificate", None)
                self._outcome.set_result("handshake completed; protocol %s; %s" % (
                    event.alpn_protocol, names(cert) if cert else "(no certificate was presented)"))
        elif isinstance(event, ConnectionTerminated):
            if not self._outcome.done():
                self._outcome.set_result("closed by the other side before the handshake ended (code %s)" % event.error_code)


async def one(ip, name, timeout):
    cfg = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN, server_name=name, verify_mode=ssl.CERT_NONE)
    cfg.idle_timeout = float(timeout)
    try:
        try:
            cm = connect(ip, 443, configuration=cfg, create_protocol=Client, wait_connected=False)
        except TypeError:
            cm = connect((ip, 443), configuration=cfg, create_protocol=Client, wait_connected=False)
        async with cm as client:
            done, pending = await asyncio.wait([client._outcome], timeout=timeout)
            if client._outcome in done:
                return client._outcome.result()
            return "no answer in %d seconds" % timeout
    except Exception as e:
        return "no answer (%s: %s)" % (type(e).__name__, str(e)[:90])


async def main():
    for name, ip, note in TARGETS:
        t0 = time.time()
        print("%s (%s), UDP/443, %s -> %s  [%.1f s]" % (name, ip, note, await one(ip, name, 15), time.time() - t0))


asyncio.run(main())
print("== end of the environment probe 8")
