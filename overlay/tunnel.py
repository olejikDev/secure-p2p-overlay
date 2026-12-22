"""Stage 5: a single, authenticated two-relay byte tunnel with independent TLS."""
import asyncio
from dataclasses import dataclass
import hashlib
import itertools
import json
import sqlite3
import ssl
import time
import uuid

from cryptography import x509

from .discovery import RPC_ERRORS
from .pki import identity_from_certificate
from .protocol import Decoder, Frame, ProtocolError, Type, correlate
from .routing import Contact, validate_id
from .secure import SecureConnection, SecureNode, SESSION_HEADER

MAX_TEXT = 4096  # UTF-8 bytes
MAX_TTL = 300
RELAY_COUNT = 2
MAX_EXPERIMENTAL_RELAYS = 4


def id32(value):
    if (not isinstance(value, str) or len(value) != 32
            or any(c not in "0123456789abcdef" for c in value)):
        raise ProtocolError("invalid 128-bit identifier")
    return value


def text_digest(text):
    if not isinstance(text, str) or not text or len(text.encode("utf-8")) > MAX_TEXT:
        raise ProtocolError("text must contain 1..4096 UTF-8 bytes")
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class Route:
    tunnel_id: str
    contacts: tuple
    expires_at: float
    max_hops: int = 3

    def __post_init__(self):
        id32(self.tunnel_id)
        if (not RELAY_COUNT + 2 <= len(self.contacts) <= MAX_EXPERIMENTAL_RELAYS + 2
                or type(self.max_hops) is not int or self.max_hops != len(self.contacts) - 1):
            raise ProtocolError("invalid relay count or hop limit")
        if len(set(self.ids)) != len(self.ids):
            raise ProtocolError("route loop or duplicate NodeID")
        if len({(c.host, c.port) for c in self.contacts}) != len(self.contacts):
            raise ProtocolError("duplicate route endpoint")
        if (type(self.expires_at) not in (int, float)
                or not time.time() < self.expires_at <= time.time() + MAX_TTL):
            raise ProtocolError("expired or invalid tunnel TTL")

    @property
    def ids(self):
        return [c.node_id for c in self.contacts]

    @classmethod
    def new(cls, contacts, ttl=120):
        contacts = tuple(contacts)
        return cls(uuid.uuid4().hex, contacts, time.time() + ttl, len(contacts) - 1)

    def as_dict(self):
        return {"tunnel_id": self.tunnel_id, "route": [c.as_dict() for c in self.contacts],
                "expires_at": self.expires_at, "max_hops": self.max_hops}

    @classmethod
    def from_dict(cls, raw):
        if not isinstance(raw, dict) or set(raw) != {"tunnel_id", "route", "expires_at", "max_hops"}:
            raise ProtocolError("invalid route fields")
        if not isinstance(raw["route"], list) or not RELAY_COUNT + 2 <= len(raw["route"]) <= MAX_EXPERIMENTAL_RELAYS + 2:
            raise ProtocolError("invalid route length")
        return cls(raw["tunnel_id"], tuple(Contact.from_dict(c) for c in raw["route"]),
                   raw["expires_at"], raw["max_hops"])

    def position(self, own, sender, index):
        if type(index) is not int or not 1 <= index <= self.max_hops:
            raise ProtocolError("invalid hop index")
        if self.contacts[index] != own or self.contacts[index - 1] != sender:
            raise ProtocolError("route previous hop or destination mismatch")
        if self.expires_at <= time.time():
            raise ProtocolError("tunnel TTL expired")


def event_route(node, event, route, **data):
    node.event(event, tunnel_id=route.tunnel_id, route=route.ids, **data)


async def receive_chunk(conn):
    frame = await conn.receive()
    if frame is None:
        raise ProtocolError("tunnel link closed")
    if frame.type != Type.TUNNEL_DATA or frame.flags != 0 or not frame.payload:
        raise ProtocolError("expected tunnel ciphertext frame")
    return frame.payload


async def send_chunk(conn, data):
    size = min(8192, conn.wire.c.MAX_FRAME_PAYLOAD - SESSION_HEADER.size)
    if size < 1:
        raise ProtocolError("tunnel frame limit too small")
    for start in range(0, len(data), size):
        await conn.send(Frame(Type.TUNNEL_DATA, uuid.uuid4().bytes, data[start:start + size],
                              version=conn.wire.c.version))


class InnerTLS:
    """SSLObject + MemoryBIO: TLS records travel only through the tunnel."""
    def __init__(self, node, conn, route, server=False):
        self.node, self.conn, self.route = node, conn, route
        self.expected = route.contacts[0 if server else -1]
        self.incoming, self.outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        context = node.server_context if server else node.client_context
        self.ssl = context.wrap_bio(self.incoming, self.outgoing, server_side=server,
                                    server_hostname=None if server else self.expected.host)
        self.decoder = Decoder(16384, node.c.version)
        self.pending = []

    async def flush(self):
        while self.outgoing.pending:
            await send_chunk(self.conn, self.outgoing.read())

    async def operation(self, action):
        while True:
            if time.time() >= self.route.expires_at:
                raise ProtocolError("tunnel TTL expired")
            try:
                result = action()
            except ssl.SSLWantReadError:
                await self.flush()
                self.incoming.write(await receive_chunk(self.conn))
            except ssl.SSLWantWriteError:
                await self.flush()
            else:
                await self.flush()
                return result

    async def handshake(self):
        await self.operation(self.ssl.do_handshake)
        if self.ssl.version() != "TLSv1.3" or self.ssl.session_reused:
            raise ProtocolError("fresh end-to-end TLS 1.3 required")
        der = self.ssl.getpeercert(binary_form=True)
        if not der:
            raise ProtocolError("inner certificate required")
        nid, public = identity_from_certificate(x509.load_der_x509_certificate(der))
        if (nid, public) != (self.expected.node_id, self.expected.public_key):
            raise ProtocolError("inner TLS endpoint identity mismatch")
        event_route(self.node, "tunnel_e2e_tls", self.route, peer=nid,
                    version=self.ssl.version(), cipher=self.ssl.cipher()[0], resumed=False)

    async def send(self, frame):
        raw = frame.encode(16384)
        while raw:
            written = await self.operation(lambda: self.ssl.write(raw))
            raw = raw[written:]

    async def receive(self):
        while not self.pending:
            data = await self.operation(lambda: self.ssl.read(16384))
            if not data:
                raise ProtocolError("inner TLS closed")
            self.pending.extend(self.decoder.feed(data))
        return self.pending.pop(0)

    async def exchange(self, kind, body, expected):
        req = Frame.make(kind, body, version=self.node.c.version)
        await self.send(req)
        return correlate(req, await self.receive(), expected)


class History:
    """Durable deduplication at the receiving endpoint, never at relays."""
    def __init__(self, path):
        self.db = sqlite3.connect(path)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute("CREATE TABLE IF NOT EXISTS received(peer TEXT, id TEXT, digest TEXT, text TEXT, at REAL, PRIMARY KEY(peer,id))")
        self.db.execute("CREATE TABLE IF NOT EXISTS sent(peer TEXT, id TEXT, digest TEXT, text TEXT, result TEXT, at REAL)")
        self.db.commit()

    def receive(self, peer, mid, text):
        digest = text_digest(text)
        row = self.db.execute("SELECT digest FROM received WHERE peer=? AND id=?", (peer, mid)).fetchone()
        if row:
            if row[0] != digest:
                raise ProtocolError("message_id reused with different text")
            return True
        if self.db.execute("SELECT COUNT(*) FROM received").fetchone()[0] >= 100000:
            raise ProtocolError("message history limit reached")
        with self.db:
            self.db.execute("INSERT INTO received VALUES(?,?,?,?,?)", (peer, mid, digest, text, time.time()))
        return False

    def sent(self, peer, mid, text, result):
        with self.db:
            self.db.execute("INSERT INTO sent VALUES(?,?,?,?,?,?)",
                            (peer, mid, text_digest(text), text, json.dumps(result), time.time()))

    def received_metadata(self):
        return [{"sender": peer, "message_id": mid, "sha256": digest, "timestamp": at}
                for peer, mid, digest, at in self.db.execute("SELECT peer,id,digest,at FROM received ORDER BY at")]

    def close(self):
        if self.db is not None:
            self.db.close()
            self.db = None


class TunnelNode(SecureNode):
    def __init__(self, config, *, relay_observer=None, heartbeat=1.0, ttl=120):
        super().__init__(config)
        self.history = History(self.state_dir / "messages.sqlite3")
        self.relay_observer = relay_observer
        self._streams = set()
        self.manager = TunnelManager(self, heartbeat, ttl)

    async def start(self):
        if self.history.db is None:
            self.history = History(self.state_dir / "messages.sqlite3")
        return await super().start()

    async def stop(self):
        await self.manager.stop()
        # Fail-stop: break active relay links before waiting for handlers.
        for stream in tuple(self._streams):
            stream.wire.writer.transport.abort()
        try:
            await super().stop()
        finally:
            self.history.close()

    async def open_hop(self, route, index):
        peer = route.contacts[index]
        conn = await self.open_rpc_connection(peer.host, peer.port, peer)
        try:
            req = Frame.make(Type.TUNNEL_BUILD, {"sender": self.contact.as_dict(),
                             "path": route.as_dict(), "index": index}, version=self.c.version)
            await conn.send(req)
            frame = await conn.receive()
            if frame is None:
                raise ProtocolError("tunnel build disconnected")
            if frame.type == Type.TUNNEL_BUILD_FAIL:
                raise ProtocolError("downstream rejected tunnel: " + correlate(req, frame, Type.TUNNEL_BUILD_FAIL).get("error", "unknown"))
            ack = correlate(req, frame, Type.TUNNEL_BUILD_OK)
            if ack != {"tunnel_id": route.tunnel_id, "confirmed": route.ids[index:]}:
                raise ProtocolError("invalid tunnel build acknowledgement")
            return conn
        except BaseException:
            await conn.close()
            raise

    async def handle_special(self, conn, request, obj, sender):
        if request.type != Type.TUNNEL_BUILD:
            return False
        if not isinstance(conn, SecureConnection):
            raise ProtocolError("tunnel requires authenticated hop")
        if set(obj) != {"sender", "path", "index"}:
            raise ProtocolError("invalid tunnel build request")
        route = Route.from_dict(obj["path"])
        if not self.config.experimental_parameters and len(route.contacts) != RELAY_COUNT + 2:
            raise ProtocolError("baseline accepts exactly two relays")
        index = obj["index"]
        route.position(self.contact, sender, index)
        following = None
        self._streams.add(conn)
        event_route(self, "tunnel_hop_building", route, index=index, previous=sender.node_id)
        try:
            if index < route.max_hops:
                following = await self.open_hop(route, index + 1)
                self._streams.add(following)
        except RPC_ERRORS as exc:
            await conn.send(Frame.make(Type.TUNNEL_BUILD_FAIL, {"error": str(exc)[:300]},
                                       request.request_id, 1, self.c.version))
            event_route(self, "tunnel_hop_failed", route, index=index, error=str(exc))
            self._streams.discard(conn)
            return True
        except BaseException:
            self._streams.discard(conn)
            raise
        try:
            await conn.send(Frame.make(Type.TUNNEL_BUILD_OK, {"tunnel_id": route.tunnel_id,
                      "confirmed": route.ids[index:]}, request.request_id, 1, self.c.version))
            event_route(self, "tunnel_hop_confirmed", route, index=index)
            async with asyncio.timeout(max(0, route.expires_at - time.time())):
                if following is None:
                    await self.serve_inner(conn, route)
                else:
                    await self.forward(conn, following, route, index)
        finally:
            self._streams.discard(conn)
            if following is not None:
                self._streams.discard(following)
                await following.close()
            event_route(self, "tunnel_hop_closed", route, index=index)
        return True

    async def forward(self, incoming, following, route, index):
        async def pump(src, dst, direction):
            while True:
                data = await receive_chunk(src)
                if self.relay_observer:
                    self.relay_observer(self, route, direction, data)
                await send_chunk(dst, data)
                event_route(self, "tunnel_forward", route, index=index, direction=direction,
                            previous=route.ids[index-1], next=route.ids[index+1],
                            bytes=len(data), sha256=hashlib.sha256(data).hexdigest())
        tasks = [asyncio.create_task(pump(incoming, following, "client_to_server")),
                 asyncio.create_task(pump(following, incoming, "server_to_client"))]
        try:
            done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            for task in done:
                task.result()
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

    async def serve_inner(self, conn, route):
        inner = InnerTLS(self, conn, route, server=True)
        await inner.handshake()
        while True:
            req = await inner.receive()
            if req.flags != 0:
                raise ProtocolError("invalid inner flags")
            body = req.object()
            if req.type == Type.PING and body == {}:
                response, kind = {}, Type.PONG
            elif req.type == Type.TUNNEL_CLOSE and body == {}:
                await inner.send(Frame.make(Type.TUNNEL_ACK, {}, req.request_id, 1, self.c.version))
                return
            elif req.type == Type.APP_MESSAGE and set(body) == {"message_id", "text"}:
                mid, text = id32(body["message_id"]), body["text"]
                duplicate = self.history.receive(route.ids[0], mid, text)
                response = {"message_id": mid, "sha256": text_digest(text), "delivered": True,
                            "duplicate": duplicate}
                kind = Type.APP_ACK
                event_route(self, "message_duplicate" if duplicate else "message_received", route,
                            message_id=mid, sender=route.ids[0], sha256=response["sha256"])
            else:
                raise ProtocolError("invalid end-to-end application request")
            await inner.send(Frame.make(kind, response, req.request_id, 1, self.c.version))


class TunnelManager:
    """At most one active outgoing tunnel. Heartbeats rebuild even when idle."""
    def __init__(self, node, heartbeat, ttl):
        if not 0 < heartbeat < node.c.timeout or not heartbeat * 2 < ttl <= MAX_TTL:
            raise ValueError("invalid tunnel timing")
        self.node, self.heartbeat, self.ttl = node, heartbeat, ttl
        self.lock = asyncio.Lock()
        self.route = self.conn = self.inner = self.target = self.task = None
        self.state = "DEAD"
        self.last_relays = []
        self.relay_count = RELAY_COUNT

    def transition(self, state, reason):
        allowed = {"DEAD": {"BUILDING"}, "BUILDING": {"ACTIVE", "DEAD"},
                   "ACTIVE": {"DEGRADED", "CLOSING"}, "DEGRADED": {"CLOSING"},
                   "CLOSING": {"DEAD"}}
        if state not in allowed[self.state]:
            raise RuntimeError(f"invalid state {self.state}->{state}")
        old, self.state = self.state, state
        event_route(self.node, "tunnel_state", self.route, old=old, state=state, reason=reason)

    async def set_relay_count(self, count):
        if (type(count) is not int or not RELAY_COUNT <= count <= MAX_EXPERIMENTAL_RELAYS
                or (count != RELAY_COUNT and not self.node.config.experimental_parameters)):
            raise ValueError("experimental relay count must be 2..4")
        async with self.lock:
            old = self.relay_count
            if count != old:
                await self.close("operator changed relay count")
                self.target = None
                self.relay_count = count
            return old

    async def build(self, target):
        trace = await self.node.lookup_node(validate_id(target))
        if trace.result is None or target == self.node.identity.node_id:
            raise ProtocolError("recipient NodeID not resolved")
        dest = Contact.from_dict(trace.result)
        candidates = {c.node_id: c for c in self.node.routing.all_contacts()}
        candidates.update({c["node_id"]: Contact.from_dict(c) for c in trace.closest})
        candidates = [c for c in candidates.values() if c.node_id not in {target, self.node.identity.node_id}]
        candidates.sort(key=lambda c: (c.node_id in self.last_relays, c.node_id))
        live = []
        for candidate in candidates:
            if await self.node.probe(candidate):
                live.append(candidate)
            else:
                self.node.event("tunnel_candidate_rejected", candidate=candidate.node_id, reason="unreachable")
        count = self.relay_count
        if not self.node.config.experimental_parameters and count != RELAY_COUNT:
            raise ProtocolError("baseline requires exactly two relays")
        if len(live) < count:
            raise ProtocolError(f"fewer than {count} live relay candidates")
        for relays in itertools.islice(itertools.combinations(live, count), 12):
            self.route = Route.new((self.node.contact, *relays, dest), self.ttl)
            self.transition("BUILDING", f"select {count} live relays")
            try:
                self.conn = await self.node.open_hop(self.route, 1)
                self.inner = InnerTLS(self.node, self.conn, self.route)
                async with asyncio.timeout(self.node.c.timeout * 2):
                    await self.inner.handshake()
                self.transition("ACTIVE", "all hops confirmed and endpoint TLS verified")
                self.last_relays = self.route.ids[1:-1]
                return
            except RPC_ERRORS as exc:
                if self.conn is not None:
                    await self.conn.close()
                self.conn = self.inner = None
                self.transition("DEAD", str(exc))
            except BaseException:
                if self.conn is not None:
                    await self.conn.close()
                self.conn = self.inner = None
                self.transition("DEAD", "build cancelled")
                raise
        raise ProtocolError(f"could not build {count}-relay tunnel")

    async def close(self, reason, failed=False):
        if self.state != "ACTIVE":
            return
        if failed:
            self.transition("DEGRADED", reason)
        self.transition("CLOSING", reason)
        try:
            if not failed:
                try:
                    await self.inner.exchange(Type.TUNNEL_CLOSE, {}, Type.TUNNEL_ACK)
                except RPC_ERRORS:
                    pass
        finally:
            await self.conn.close()
            self.conn = self.inner = None
            self.transition("DEAD", reason)

    async def ensure(self, target):
        if self.state == "ACTIVE" and (target != self.target or self.route.expires_at - time.time() < self.heartbeat):
            await self.close("recipient changed or TTL nearly expired")
        self.target = target
        if self.state != "ACTIVE":
            await self.build(target)

    async def send(self, target, text, message_id=None):
        mid = uuid.uuid4().hex if message_id is None else id32(message_id)
        digest = text_digest(text)
        validate_id(target)
        if self.task is None:
            self.task = asyncio.create_task(self.monitor())
        async with self.lock:
            for attempt in range(2):
                start = time.perf_counter()
                try:
                    await self.ensure(target)
                    ack = await self.inner.exchange(Type.APP_MESSAGE,
                           {"message_id": mid, "text": text}, Type.APP_ACK)
                    if (set(ack) != {"message_id", "sha256", "delivered", "duplicate"}
                            or ack["message_id"] != mid or ack["sha256"] != digest
                            or ack["delivered"] is not True or type(ack["duplicate"]) is not bool):
                        raise ProtocolError("invalid end-to-end delivery acknowledgement")
                    result = {**ack, "route": self.route.ids, "tunnel_id": self.route.tunnel_id,
                              "duration_ms": (time.perf_counter() - start) * 1000, "attempt": attempt+1}
                    self.node.history.sent(target, mid, text, result)
                    event_route(self.node, "message_sent", self.route, message_id=mid,
                                duplicate=ack["duplicate"], duration_ms=result["duration_ms"])
                    return result
                except RPC_ERRORS as exc:
                    await self.close(str(exc), failed=True)
                    if attempt:
                        result = {"message_id": mid, "delivered": False, "error": str(exc)}
                        self.node.history.sent(target, mid, text, result)
                        raise
        raise AssertionError("unreachable")

    async def monitor(self):
        while True:
            await asyncio.sleep(self.heartbeat)
            async with self.lock:
                if self.target is None:
                    continue
                try:
                    await self.ensure(self.target)
                    if await self.inner.exchange(Type.PING, {}, Type.PONG) != {}:
                        raise ProtocolError("invalid tunnel heartbeat")
                except RPC_ERRORS as exc:
                    await self.close(str(exc), failed=True)
                    try:
                        await self.build(self.target)
                    except RPC_ERRORS as rebuild:
                        self.node.event("tunnel_rebuild_pending", error=str(rebuild))

    async def stop(self):
        if self.task:
            self.task.cancel()
            await asyncio.gather(self.task, return_exceptions=True)
            self.task = None
        async with self.lock:
            await self.close("local shutdown")
