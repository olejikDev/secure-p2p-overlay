"""Stage 2: independent TCP peers and iterative lookup.

Stage 2 traffic is plaintext. The public-key digest is checked but does not
prove possession of a private key. Mutual TLS is added in stage 4.
"""
import asyncio
from dataclasses import dataclass, field
import ipaddress
import json
import logging
from pathlib import Path
import secrets
import time
import uuid

from .config import Config
from .identity import Identity
from .protocol import Frame, Type, ProtocolError, correlate
from .routing import Contact, RoutingTable, distance, validate_address, validate_id
from .transport import Connection

log = logging.getLogger("discovery")
EXPERIMENTAL_K_MAX = 8
RPC_ERRORS = (OSError, TimeoutError, ValueError)


@dataclass(frozen=True)
class DiscoveryConfig:
    transport: Config
    state_dir: Path
    bootstrap: tuple = ()
    k: int = 3
    alpha: int = 3
    refresh_interval: float = 30.0
    max_lookup_rpc: int = 96
    max_candidates: int = 256
    experimental_parameters: bool = field(default=False, kw_only=True)

    def __post_init__(self):
        if (type(self.experimental_parameters) is not bool or type(self.k) is not int
                or self.alpha != 3 or (not self.experimental_parameters and self.k != 3)
                or not 2 <= self.k <= EXPERIMENTAL_K_MAX):
            raise ValueError("baseline k=3, ALPHA=3; experimental k=2..8")
        if self.refresh_interval <= 0 or self.max_lookup_rpc < self.alpha or self.max_candidates < self.k:
            raise ValueError("invalid discovery limits")
        for host, port in self.bootstrap:
            validate_address(host, port)

    @classmethod
    def load(cls, path):
        path = Path(path)
        obj = json.loads(path.read_text(encoding="utf-8"))
        transport = Config(**obj.pop("transport"))
        state_dir = path.parent / obj.pop("state_dir")
        bootstrap = tuple((item["host"], item["port"]) for item in obj.pop("bootstrap", []))
        if not (0 < transport.MAX_FRAME_PAYLOAD <= 65536 and transport.timeout > 0
                and transport.max_connections > 0 and transport.max_frames > 0
                and 0 < transport.version < 256 and 0 <= transport.port <= 65535):
            raise ValueError("invalid transport configuration")
        return cls(transport, state_dir, bootstrap, **obj)


@dataclass
class LookupResult:
    lookup_id: str
    initiator: str
    target: str
    initial_known: bool
    iterations: list = field(default_factory=list)
    rpc_count: int = 0
    errors: list = field(default_factory=list)
    result: dict | None = None
    closest: list = field(default_factory=list)
    duration_ms: float = 0
    termination: str = ""
    lookup_alpha: int = 3
    experimental: bool = False

    def as_dict(self):
        return {**vars(self), "iteration_count": len(self.iterations),
                "success": self.result is not None}


class DiscoveryNode:
    def __init__(self, config: DiscoveryConfig):
        self.config = config
        self.c = config.transport
        self.identity = Identity.load_or_create(config.state_dir)
        self.routing = RoutingTable(self.identity.node_id, config.k)
        self.server = None
        self.contact = None
        self.active = 0
        self._maintenance = None
        self._handlers = set()
        self._refresh_cursor = 0
        self.state_dir = Path(config.state_dir)
        self.events_path = self.state_dir / "events.jsonl"

    def event(self, kind, **data):
        entry = {"timestamp": time.time(), "node_id": self.identity.node_id, "event": kind, **data}
        with self.events_path.open("a", encoding="utf-8") as file:
            file.write(json.dumps(entry, ensure_ascii=False) + "\n")

    async def open_server(self):
        return await asyncio.start_server(self.handle, self.c.host, self.c.port, limit=8192)

    async def accept_connection(self, reader, writer):
        return Connection(reader, writer, self.c)

    async def open_rpc_connection(self, host, port, expected):
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), self.c.timeout)
        return Connection(reader, writer, self.c)

    def verify_sender(self, conn, sender):
        pass

    def before_dispatch(self, conn, request, sender):
        pass

    async def handle_special(self, conn, request, obj, sender):
        """Optional authenticated streaming service; ordinary RPCs return False."""
        return False

    async def start(self):
        if self.server is not None:
            raise RuntimeError("already started")
        self.server = await self.open_server()
        port = self.server.sockets[0].getsockname()[1]
        host, port = validate_address(self.c.host, port)
        self.contact = Contact(self.identity.node_id, self.identity.public_key.hex(), host, port)
        self.event("ready", contact=self.contact.as_dict())
        log.info("READY %s %s:%s id=%s", self.c.name, host, port, self.identity.node_id)
        return self

    async def stop(self):
        if self._maintenance:
            self._maintenance.cancel()
            await asyncio.gather(self._maintenance, return_exceptions=True)
            self._maintenance = None
        if self.server:
            self.server.close()
            await self.server.wait_closed()
            self.server = None
        handlers = list(self._handlers)
        for task in handlers:
            task.cancel()
        await asyncio.gather(*handlers, return_exceptions=True)
        self.event("stopped")

    async def observe(self, contact):
        action = await self.routing.observe(contact, self.probe)
        self.event("routing", contact=contact.node_id, action=action)

    async def probe(self, contact):
        # A probe never updates either routing table; this prevents a recursive
        # eviction/PING cycle or lock re-entry.
        try:
            await self.ping(contact.host, contact.port, expected=contact, probe=True)
            return True
        except RPC_ERRORS:
            return False

    async def handle(self, reader, writer):
        conn = Connection(reader, writer, self.c)
        task = asyncio.current_task()
        self._handlers.add(task)
        if self.active >= self.c.max_connections:
            self._handlers.discard(task)
            await conn.close()
            return
        self.active += 1
        try:
            conn = await self.accept_connection(reader, writer)
            for _ in range(self.c.max_frames):
                req = await conn.receive()
                if req is None:
                    return
                if req.flags != 0:
                    raise ProtocolError("unexpected flags")
                obj = req.object()
                sender = Contact.from_dict(obj.get("sender"))
                if ipaddress.ip_address(sender.host) != ipaddress.ip_address(writer.get_extra_info("peername")[0]):
                    raise ProtocolError("sender address does not match TCP peer")
                self.verify_sender(conn, sender)
                probe = obj.get("probe", False)
                if type(probe) is not bool:
                    raise ProtocolError("invalid probe")
                self.before_dispatch(conn, req, sender)
                if await self.handle_special(conn, req, obj, sender):
                    return
                kind, body = await self.dispatch(req.type, obj, sender)
                await conn.send(Frame.make(kind, body, req.request_id, 1, self.c.version))
                self.event("rpc_received", rpc=req.type.name, request_id=req.request_id.hex(), sender=sender.node_id)
                if not probe:
                    # Response is sent before eviction probes; the caller can
                    # complete its RPC independently of this routing update.
                    await self.observe(sender)
        except RPC_ERRORS as exc:
            self.event("connection_rejected", error=str(exc))
        finally:
            self.active -= 1
            self._handlers.discard(task)
            await conn.close()

    def nearest_contacts(self, target, exclude=None):
        target = validate_id(target)
        candidates = [self.contact] + self.routing.all_contacts()
        unique = {c.node_id: c for c in candidates if c.node_id != exclude}
        return sorted(unique.values(), key=lambda c: distance(c.node_id, target))[:self.config.k]

    async def dispatch(self, kind, obj, sender):
        if kind == Type.PING:
            if set(obj) != {"sender", "probe"}:
                raise ProtocolError("invalid PING fields")
            return Type.PONG, {"sender": self.contact.as_dict()}
        if kind == Type.FIND_NODE_REQUEST:
            if set(obj) != {"sender", "target"}:
                raise ProtocolError("invalid FIND_NODE fields")
            nearest = self.nearest_contacts(obj.get("target"), sender.node_id)
            return Type.FIND_NODE_RESPONSE, {
                "sender": self.contact.as_dict(), "contacts": [c.as_dict() for c in nearest]
            }
        raise ProtocolError("unsupported discovery RPC")

    def parse_contacts(self, raw, target):
        if not isinstance(raw, list) or len(raw) > (EXPERIMENTAL_K_MAX if self.config.experimental_parameters else self.config.k):
            raise ProtocolError("invalid contact list")
        contacts = [Contact.from_dict(item) for item in raw]
        ids = [c.node_id for c in contacts]
        if len(ids) != len(set(ids)) or ids != sorted(ids, key=lambda x: distance(x, target)):
            raise ProtocolError("unsorted or duplicate contacts")
        return contacts

    async def rpc(self, host, port, kind, obj, expected=None):
        validate_address(host, port)
        conn = await self.open_rpc_connection(host, port, expected)
        req = Frame.make(kind, {"sender": self.contact.as_dict(), **obj}, version=self.c.version)
        try:
            await conn.send(req)
            response = await conn.receive()
            if response is None:
                raise ProtocolError("missing response")
            expected_type = {Type.PING: Type.PONG, Type.FIND_NODE_REQUEST: Type.FIND_NODE_RESPONSE,
                             Type.STORE_REQUEST: Type.STORE_RESPONSE,
                             Type.FIND_VALUE_REQUEST: Type.FIND_VALUE_RESPONSE}[kind]
            body = correlate(req, response, expected_type)
            sender = Contact.from_dict(body.get("sender"))
            self.verify_sender(conn, sender)
            if (sender.host, sender.port) != (host, port):
                raise ProtocolError("responder address mismatch")
            if expected is not None and sender.node_id != expected.node_id:
                raise ProtocolError("unexpected responder NodeID")
            self.event("rpc_sent", rpc=kind.name, request_id=req.request_id.hex(), peer=sender.node_id)
            return sender, body
        finally:
            await conn.close()

    async def ping(self, host, port, expected=None, probe=False):
        sender, body = await self.rpc(host, port, Type.PING, {"probe": probe}, expected)
        if set(body) != {"sender"}:
            raise ProtocolError("invalid PONG fields")
        if not probe:
            await self.observe(sender)
        return sender

    async def find_node(self, contact, target):
        sender, body = await self.rpc(contact.host, contact.port, Type.FIND_NODE_REQUEST,
                                      {"target": validate_id(target)}, contact)
        if set(body) != {"sender", "contacts"}:
            raise ProtocolError("invalid FIND_NODE_RESPONSE fields")
        contacts = self.parse_contacts(body.get("contacts"), target)
        await self.observe(sender)
        return sender, contacts

    async def lookup_node(self, target, *, experimental_alpha=None):
        """Normal lookup always uses config.alpha=3.

        Only the local benchmark may opt in to ALPHA=1 or 3 for this call.
        No peer-supplied field sets this value; join/refresh/storage/CLI retain
        the validated baseline configuration.
        """
        target = validate_id(target)
        if experimental_alpha is not None and (type(experimental_alpha) is not int
                                               or experimental_alpha not in (1, 3)):
            raise ValueError("experimental lookup ALPHA must equal 1 or 3")
        alpha = self.config.alpha if experimental_alpha is None else experimental_alpha
        t0 = time.perf_counter()
        trace = LookupResult(uuid.uuid4().hex, self.identity.node_id, target,
                             self.routing.contains(target), lookup_alpha=alpha,
                             experimental=experimental_alpha is not None)
        candidates = {c.node_id: c for c in self.routing.closest(target, self.config.max_candidates)}
        queried, successful, failed = set(), {}, set()
        try:
            while trace.rpc_count < self.config.max_lookup_rpc:
                ordered = sorted((c for c in candidates.values() if c.node_id not in failed),
                                 key=lambda c: distance(c.node_id, target))
                closest = ordered[:self.config.k]
                batch = [c for c in closest if c.node_id not in queried][:min(
                    alpha, self.config.max_lookup_rpc - trace.rpc_count)]
                if not batch:
                    trace.termination = "closest_exhausted"
                    break
                queried.update(c.node_id for c in batch)
                trace.rpc_count += len(batch)
                replies = await asyncio.gather(*(self.find_node(c, target) for c in batch),
                                               return_exceptions=True)
                iteration = {"queried": [c.node_id for c in batch], "responses": []}
                for c, result in zip(batch, replies):
                    if isinstance(result, BaseException):
                        if not isinstance(result, RPC_ERRORS):
                            raise result
                        failed.add(c.node_id)
                        error = {"peer": c.node_id, "type": type(result).__name__, "detail": str(result)}
                        trace.errors.append(error)
                        iteration["responses"].append({"peer": c.node_id, "error": error})
                        continue
                    sender, referrals = result
                    successful[sender.node_id] = sender
                    iteration["responses"].append({"peer": c.node_id, "contacts": [r.node_id for r in referrals]})
                    for item in referrals:
                        if item.node_id != self.identity.node_id and item.node_id not in queried:
                            candidates.setdefault(item.node_id, item)
                    if sender.node_id == target:
                        trace.result = sender.as_dict()
                trace.iterations.append(iteration)
                # Retain only nearest bounded candidates. This temporary
                # shortlist is discarded at the end of lookup.
                ranked = sorted(candidates.values(), key=lambda c: distance(c.node_id, target))
                candidates = {c.node_id: c for c in ranked[:self.config.max_candidates]}
                if trace.result is not None:
                    trace.termination = "target_confirmed"
                    break
            else:
                trace.termination = "rpc_budget"
            if target == self.identity.node_id:
                trace.result = self.contact.as_dict()
                trace.termination = "self_lookup"
            trace.closest = [c.as_dict() for c in sorted(successful.values(),
                             key=lambda c: distance(c.node_id, target))[:self.config.k]]
            return trace
        finally:
            trace.duration_ms = (time.perf_counter() - t0) * 1000
            self.event("lookup", **trace.as_dict())

    async def join(self, bootstrap=None):
        for host, port in self.config.bootstrap if bootstrap is None else bootstrap:
            try:
                await self.ping(host, port)
            except RPC_ERRORS as exc:
                self.event("bootstrap_error", host=host, port=port, error=str(exc))
        trace = await self.lookup_node(self.identity.node_id)
        self.event("joined", contacts=len(self.routing.all_contacts()))
        if self._maintenance is None:
            self._maintenance = asyncio.create_task(self._refresh_loop())
        return trace

    async def refresh_once(self):
        nonempty = [i for i, bucket in enumerate(self.routing.buckets) if bucket]
        if not nonempty:
            for host, port in self.config.bootstrap:
                try:
                    await self.ping(host, port)
                except RPC_ERRORS:
                    continue
            return await self.lookup_node(self.identity.node_id)
        i = nonempty[self._refresh_cursor % len(nonempty)]
        self._refresh_cursor += 1
        # Generate a random target inside the selected XOR distance bucket.
        value = int(self.identity.node_id, 16) ^ ((1 << i) | secrets.randbits(i))
        return await self.lookup_node(f"{value:064x}")

    async def _refresh_loop(self):
        while True:
            await asyncio.sleep(self.config.refresh_interval)
            try:
                await self.refresh_once()
            except RPC_ERRORS as exc:
                self.event("refresh_error", error=str(exc))

    def export(self):
        return {"contact": self.contact.as_dict(), "k": self.config.k, "alpha": self.config.alpha,
                "total_contacts": len(self.routing.all_contacts()), "buckets": self.routing.export()}
