# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""HTTP/3 server and client for test_quic.py, on aioquic (run with the Python that has it).

    h3peer.py server CERT KEY ADDR:PORT [ADDR:PORT...]
        answers every GET with "AUTHORITY ADDR PORT CLIENT" (the :authority asked for, the
        address and port the server socket is bound to, the client's address as seen); prints
        "ready" when listening, then one line per request; an address written retry:ADDR:PORT
        answers each new connection's first Initial with a Retry
    h3peer.py client HOST ADDR PORT CAFILE [TIMEOUT]
        GETs https://HOST/ over QUIC sent to ADDR:PORT; prints the body, or "ERROR <why>" and
        exits 1 (a timeout is "ERROR timeout")
"""
import asyncio, sys

from aioquic.asyncio import connect, serve
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration


class Server(QuicConnectionProtocol):
    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.h3 = None

    def quic_event_received(self, event):
        if self.h3 is None:
            self.h3 = H3Connection(self._quic)
        for ev in self.h3.handle_event(event):
            if isinstance(ev, HeadersReceived):
                auth = dict(ev.headers).get(b":authority", b"-").decode()
                host, port = self._transport.get_extra_info("sockname")[:2]
                peer = self._quic._network_paths[0].addr[0] if self._quic._network_paths else "-"
                body = f"{auth} {host.removeprefix('::ffff:')} {port} {peer.removeprefix('::ffff:')}\n".encode()
                print(body.decode().strip(), flush=True)
                self.h3.send_headers(ev.stream_id, [(b":status", b"200"),
                                                    (b"content-length", str(len(body)).encode())])
                self.h3.send_data(ev.stream_id, body, end_stream=True)
                self.transmit()


async def run_server(cert, key, addrs):
    cfg = QuicConfiguration(is_client=False, alpn_protocols=H3_ALPN)
    cfg.load_cert_chain(cert, key)
    for a in addrs:
        retry = a.startswith("retry:")
        host, port = a.removeprefix("retry:").rsplit(":", 1)
        await serve(host.strip("[]"), int(port), configuration=cfg, create_protocol=Server, retry=retry)
    print("ready", flush=True)
    await asyncio.Future()


class Client(QuicConnectionProtocol):
    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.h3 = H3Connection(self._quic)
        self.done = asyncio.get_running_loop().create_future()
        self.body = b""

    def quic_event_received(self, event):
        for ev in self.h3.handle_event(event):
            if isinstance(ev, DataReceived):
                self.body += ev.data
            if getattr(ev, "stream_ended", False) and not self.done.done():
                self.done.set_result(self.body)

    async def get(self, host):
        sid = self._quic.get_next_available_stream_id()
        self.h3.send_headers(sid, [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", host.encode()),
                                   (b":path", b"/")], end_stream=True)
        self.transmit()
        return await self.done


async def run_client(host, addr, port, cafile, timeout):
    cfg = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN, server_name=host)
    cfg.load_verify_locations(cafile)

    async def go():
        async with connect(addr, port, configuration=cfg, create_protocol=Client) as c:
            return await c.get(host)

    return await asyncio.wait_for(go(), timeout)


def main():
    if sys.argv[1] == "server":
        asyncio.run(run_server(sys.argv[2], sys.argv[3], sys.argv[4:]))
        return 0
    host, addr, port, cafile = sys.argv[2:6]
    timeout = float(sys.argv[6]) if len(sys.argv) > 6 else 5.0
    try:
        body = asyncio.run(run_client(host, addr, int(port), cafile, timeout))
    except (asyncio.TimeoutError, TimeoutError):
        print("ERROR timeout")
        return 1
    except Exception as e:                  # noqa: BLE001 - every failure is reported to the test
        print(f"ERROR {type(e).__name__}: {e}")
        return 1
    sys.stdout.write(body.decode(errors="replace"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
