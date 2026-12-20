"""Loopback TLS wire observer used only by the educational tests and demo.

Records are actual bytes received from TCP. USER0 pcap preserves those records
without inventing IP/TCP headers; it is not an OS-level packet capture.
"""
import asyncio
import json
from pathlib import Path
import struct
import time


class WireProxy:
    def __init__(self, host, port, *, tamper_hello=False):
        self.host, self.port = host, port
        self.tamper_hello = tamper_hello
        self.tamper_next_application = False
        self.tampered = False
        self.records = []
        self.server = None
        self.tasks = set()
        self.writers = set()

    async def start(self, port=0):
        self.server = await asyncio.start_server(self.handle, "127.0.0.1", port)
        return self.server.sockets[0].getsockname()[1]

    async def pump(self, reader, writer, direction):
        while True:
            try:
                header = await reader.readexactly(5)
                size = int.from_bytes(header[3:5], "big")
                if size > 18432:
                    raise ValueError("unexpected TLS record length")
                payload = await reader.readexactly(size)
            except asyncio.IncompleteReadError:
                return
            record = header + payload
            modified = False
            if direction == "client_to_server" and not self.tampered:
                # A test-only fault injector, not part of any production path.
                if self.tamper_hello and header[0] == 22 and len(payload) > 10 and payload[0] == 1:
                    altered = bytearray(record)
                    altered[5 + 4 + 2] ^= 1
                    record = bytes(altered)
                    modified = True
                elif self.tamper_next_application and header[0] == 23 and len(payload) > 1:
                    altered = bytearray(record)
                    altered[-1] ^= 1
                    record = bytes(altered)
                    modified = True
                if modified:
                    self.tampered = True
            self.records.append((time.time_ns(), direction, record, modified))
            writer.write(record)
            await writer.drain()

    async def handle(self, reader, writer):
        task = asyncio.current_task()
        self.tasks.add(task)
        self.writers.add(writer)
        other = None
        pumps = []
        try:
            upstream, other = await asyncio.open_connection(self.host, self.port)
            self.writers.add(other)
            pumps = [asyncio.create_task(self.pump(reader, other, "client_to_server")),
                     asyncio.create_task(self.pump(upstream, writer, "server_to_client"))]
            await asyncio.wait(pumps, return_when=asyncio.FIRST_COMPLETED)
        except (OSError, ValueError):
            pass
        finally:
            for pump in pumps:
                pump.cancel()
            await asyncio.gather(*pumps, return_exceptions=True)
            for w in (writer, other):
                if w is not None:
                    w.close()
                    self.writers.discard(w)
                    try:
                        await asyncio.wait_for(w.wait_closed(), 2)
                    except (OSError, TimeoutError):
                        pass
            self.tasks.discard(task)

    async def stop(self):
        if self.server:
            self.server.close()
            await self.server.wait_closed()
        tasks = list(self.tasks)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

    def ciphertext(self):
        return b"".join(record for _, _, record, _ in self.records)

    def export(self, directory):
        directory = Path(directory)
        directory.mkdir(parents=True, exist_ok=True)
        meta = []
        with (directory / "tls_wire.pcap").open("wb") as file:
            file.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 147))
            for timestamp, direction, record, modified in self.records:
                sec, ns = divmod(timestamp, 1_000_000_000)
                file.write(struct.pack("<IIII", sec, ns // 1000, len(record), len(record)))
                file.write(record)
                meta.append({"record_index": len(meta), "unix_ns": timestamp, "direction": direction,
                             "tls_content_type": record[0], "length": len(record), "modified": modified})
        for direction in ("client_to_server", "server_to_client"):
            (directory / (direction + ".bin")).write_bytes(b"".join(
                data for _, d, data, _ in self.records if d == direction))
        (directory / "capture_metadata.json").write_text(json.dumps({
            "linktype": "LINKTYPE_USER0 (147)", "description": "actual TLS records observed by local TCP proxy; not OS packet headers",
            "records": meta}, indent=2) + "\n", encoding="utf-8")
