"""Stage 4: mutual TLS 1.3, explicit NodeID pins, and replay-safe RPCs."""
import asyncio
from dataclasses import dataclass
import ipaddress
import json
from pathlib import Path
import secrets
import sqlite3
import ssl
import struct

from cryptography import x509

from .config import Config
from .pki import identity_from_certificate, read_certificate
from .protocol import Frame, Type, ProtocolError
from .routing import Contact, validate_address, validate_id
from .storage import StorageConfig, StorageNode
from .transport import Connection

# Each inner RPC payload starts with session ID, monotonic direction counter,
# and the request_id repeated as message_id. The complete header is inside TLS.
SESSION_HEADER = struct.Struct("!16sQ16s")
MAX_COUNTER = (1 << 64) - 1


@dataclass(frozen=True)
class SecureConfig(StorageConfig):
    bootstrap_pins: tuple = ()
    max_replay_ids: int = 100000

    def __post_init__(self):
        super().__post_init__()
        if self.max_replay_ids < 1:
            raise ValueError("invalid replay limit")
        pins = {}
        for host, port, nid in self.bootstrap_pins:
            validate_address(host, port)
            validate_id(nid)
            if (host, port) in pins:
                raise ValueError("duplicate bootstrap pin")
            pins[host, port] = nid
        if set(pins) != set(self.bootstrap):
            raise ValueError("every bootstrap endpoint requires a configured NodeID pin")

    @classmethod
    def load(cls, path):
        path = Path(path)
        obj = json.loads(path.read_text(encoding="utf-8"))
        transport = Config(**obj.pop("transport"))
        state_dir = path.parent / obj.pop("state_dir")
        raw = obj.pop("bootstrap", [])
        if not isinstance(raw, list) or any(set(p) != {"host", "port", "node_id"} for p in raw):
            raise ValueError("secure bootstrap requires host, port and node_id")
        pins = tuple((p["host"], p["port"], p["node_id"]) for p in raw)
        if not (SESSION_HEADER.size < transport.MAX_FRAME_PAYLOAD <= 65536
                and transport.timeout > 0 and transport.max_connections > 0 and transport.max_frames > 0
                and transport.version == 1 and 0 <= transport.port <= 65535):
            raise ValueError("invalid secure transport configuration")
        return cls(transport, state_dir, tuple((h, p) for h, p, _ in pins),
                   bootstrap_pins=pins, **obj)


class ReplayLedger:
    """Persistent, bounded, per-peer request IDs; claim before dispatch.

    At capacity fail closed instead of silently forgetting old IDs. The demo
    uses separate state per run; operational retention/rotation is future work.
    """
    def __init__(self, path, limit):
        self.limit = limit
        self.db = sqlite3.connect(path)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute("CREATE TABLE IF NOT EXISTS seen (peer TEXT NOT NULL, message_id TEXT NOT NULL, PRIMARY KEY(peer,message_id))")
        self.db.commit()
        self.count = self.db.execute("SELECT COUNT(*) FROM seen").fetchone()[0]

    def claim(self, peer, message_id):
        if self.count >= self.limit:
            raise ProtocolError("replay ledger limit reached")
        try:
            with self.db:
                self.db.execute("INSERT INTO seen(peer,message_id) VALUES (?,?)", (peer, message_id.hex()))
        except sqlite3.IntegrityError as exc:
            raise ProtocolError("duplicate message_id (replay)") from exc
        except sqlite3.Error as exc:
            raise ProtocolError("replay ledger unavailable") from exc
        self.count += 1

    def close(self):
        if self.db is not None:
            self.db.close()
            self.db = None


def contexts(state_dir, expected_id):
    directory = Path(state_dir)
    local_id, _ = identity_from_certificate(read_certificate(directory / "node.crt"))
    if local_id != expected_id:
        raise ValueError("local certificate does not match persistent NodeID")
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    for context in (server, client):
        context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
        context.verify_mode = ssl.CERT_REQUIRED
        context.load_verify_locations(cafile=str(directory / "ca.crt"))
        context.load_cert_chain(str(directory / "node.crt"), str(directory / "tls.key"))
        context.options |= ssl.OP_NO_TICKET
        # Prevent accidental logging of TLS traffic secrets.
        context.keylog_filename = None
    server.num_tickets = 0
    client.check_hostname = True
    return server, client


def authenticated_peer(writer):
    ssl_obj = writer.get_extra_info("ssl_object")
    if ssl_obj is None or ssl_obj.version() != "TLSv1.3" or ssl_obj.session_reused:
        raise ProtocolError("fresh TLS 1.3 session required")
    der = ssl_obj.getpeercert(binary_form=True)
    if not der:
        raise ProtocolError("verified peer certificate required")
    try:
        nid, public = identity_from_certificate(x509.load_der_x509_certificate(der))
    except (ValueError, x509.ExtensionNotFound) as exc:
        raise ProtocolError("peer certificate identity invalid") from exc
    return nid, public, ssl_obj.cipher()[0]


class SecureConnection:
    def __init__(self, wire, session_id, peer_id, peer_public, cipher, event):
        self.wire, self.session_id = wire, session_id
        self.peer_id, self.peer_public, self.cipher = peer_id, peer_public, cipher
        self.send_counter = self.receive_counter = 0
        self.event = event

    def envelope(self, frame):
        if self.send_counter >= MAX_COUNTER:
            raise ProtocolError("send counter exhausted")
        counter = self.send_counter + 1
        data = SESSION_HEADER.pack(self.session_id, counter, frame.request_id) + frame.payload
        protected = Frame(frame.type, frame.request_id, data, frame.flags, frame.version)
        if len(data) > self.wire.c.MAX_FRAME_PAYLOAD:
            raise ProtocolError("secure frame exceeds limit")
        self.send_counter = counter
        return protected

    async def send(self, frame):
        await self.wire.send(self.envelope(frame))

    async def receive(self):
        frame = await self.wire.receive()
        if frame is None:
            return None
        try:
            if frame.type == Type.SESSION_HELLO or len(frame.payload) < SESSION_HEADER.size:
                raise ProtocolError("invalid secure envelope")
            sid, counter, message_id = SESSION_HEADER.unpack_from(frame.payload)
            if sid != self.session_id:
                raise ProtocolError("session_id mismatch (replay)")
            if counter != self.receive_counter + 1 or counter > MAX_COUNTER:
                raise ProtocolError("counter mismatch (replay)")
            if message_id != frame.request_id:
                raise ProtocolError("message_id/header mismatch")
            self.receive_counter = counter
            return Frame(frame.type, frame.request_id, frame.payload[SESSION_HEADER.size:],
                         frame.flags, frame.version)
        except ProtocolError as exc:
            self.event("secure_frame_rejected", peer=self.peer_id,
                       session_id=self.session_id.hex(), error=str(exc))
            raise

    async def close(self):
        await self.wire.close()


class SecureNode(StorageNode):
    def __init__(self, config: SecureConfig):
        super().__init__(config)
        self.server_context, self.client_context = contexts(self.state_dir, self.identity.node_id)
        self.pins = {(h, p): nid for h, p, nid in config.bootstrap_pins}
        self.replay = ReplayLedger(self.state_dir / "replay.sqlite3", config.max_replay_ids)

    async def start(self):
        if self.replay.db is None:
            self.replay = ReplayLedger(self.state_dir / "replay.sqlite3", self.config.max_replay_ids)
        return await super().start()

    async def open_server(self):
        return await asyncio.start_server(self.handle, self.c.host, self.c.port, limit=8192,
            ssl=self.server_context, ssl_handshake_timeout=self.c.timeout,
            ssl_shutdown_timeout=self.c.timeout)

    async def dial_tls(self, host, port):
        return await asyncio.wait_for(asyncio.open_connection(
            host, port, ssl=self.client_context, server_hostname=host,
            ssl_handshake_timeout=self.c.timeout, ssl_shutdown_timeout=self.c.timeout), self.c.timeout)

    def log_session(self, conn, role):
        self.event("tls_handshake", role=role, peer=conn.peer_id,
                   session_id=conn.session_id.hex(), version="TLSv1.3", cipher=conn.cipher,
                   resumed=False, early_data=False)

    async def accept_connection(self, reader, writer):
        peer, public, cipher = authenticated_peer(writer)
        if peer == self.identity.node_id:
            raise ProtocolError("self TLS connection not permitted")
        wire = Connection(reader, writer, self.c)
        sid = secrets.token_bytes(16)
        await wire.send(Frame.make(Type.SESSION_HELLO, {"session_id": sid.hex(),
            "server_node_id": self.identity.node_id, "client_node_id": peer},
            version=self.c.version))
        conn = SecureConnection(wire, sid, peer, public, cipher, self.event)
        self.log_session(conn, "server")
        return conn

    async def open_rpc_connection(self, host, port, expected):
        expected_id = expected.node_id if expected is not None else self.pins.get((host, port))
        if expected_id is None:
            raise ProtocolError("no trusted NodeID pin for bootstrap endpoint")
        validate_id(expected_id)
        writer = None
        try:
            reader, writer = await self.dial_tls(host, port)
            peer, public, cipher = authenticated_peer(writer)
            if peer != expected_id or (expected is not None and public != expected.public_key):
                raise ProtocolError("TLS peer does not match expected NodeID/key")
            wire = Connection(reader, writer, self.c)
            hello = await wire.receive()
            if hello is None or hello.type != Type.SESSION_HELLO or hello.flags != 0:
                raise ProtocolError("missing session hello")
            data = hello.object()
            if set(data) != {"session_id", "server_node_id", "client_node_id"}:
                raise ProtocolError("invalid session hello")
            sid = data["session_id"]
            if (not isinstance(sid, str) or len(sid) != 32
                    or any(ch not in "0123456789abcdef" for ch in sid)
                    or data["server_node_id"] != peer or data["client_node_id"] != self.identity.node_id):
                raise ProtocolError("session hello identity mismatch")
            conn = SecureConnection(wire, bytes.fromhex(sid), peer, public, cipher, self.event)
            self.log_session(conn, "client")
            return conn
        except asyncio.CancelledError:
            if writer is not None:
                await Connection(None, writer, self.c).close()
            raise
        except (OSError, TimeoutError, ValueError) as exc:
            self.event("tls_rejected", expected_peer=expected_id, error=str(exc))
            if writer is not None:
                await Connection(None, writer, self.c).close()
            raise

    def verify_sender(self, conn, sender):
        if not isinstance(conn, SecureConnection):
            raise ProtocolError("plaintext DHT connection forbidden")
        if sender.node_id != conn.peer_id or sender.public_key != conn.peer_public:
            self.event("identity_rejected", peer=conn.peer_id, claimed=sender.node_id)
            raise ProtocolError("RPC sender does not match authenticated certificate")

    def before_dispatch(self, conn, request, sender):
        try:
            self.replay.claim(conn.peer_id, request.request_id)
        except ProtocolError as exc:
            self.event("replay_rejected", peer=conn.peer_id, message_id=request.request_id.hex(),
                       session_id=conn.session_id.hex(), error=str(exc))
            raise

    async def stop(self):
        try:
            await super().stop()
        finally:
            self.replay.close()
