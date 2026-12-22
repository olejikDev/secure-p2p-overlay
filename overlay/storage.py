"""Stage 3: signed DHT records, replica selection, iterative value lookup."""

import asyncio
from dataclasses import dataclass, field
import time
import uuid

from .discovery import DiscoveryConfig, DiscoveryNode, RPC_ERRORS
from .protocol import ProtocolError, Type
from .records import MAX_TTL, MIN_TTL, NodeRecord, RecordError, RecordStore, Sequence, record_key
from .routing import Contact, distance, validate_id


@dataclass(frozen=True)
class StorageConfig(DiscoveryConfig):
    replication_factor: int = 3
    record_ttl: int = 180
    republish_interval: float = 60.0
    cleanup_interval: float = 15.0
    max_record_keys: int = 2048

    def __post_init__(self):
        super().__post_init__()
        if (type(self.replication_factor) is not int
                or not 1 <= self.replication_factor <= min(8, self.k + 1)
                or (not self.experimental_parameters and self.replication_factor != 3)):
            raise ValueError("baseline R=3; experimental R=1..min(8,k+1)")
        if type(self.record_ttl) is not int or not MIN_TTL <= self.record_ttl <= MAX_TTL:
            raise ValueError("invalid record TTL")
        if not 0 < self.republish_interval <= self.record_ttl / 2:
            raise ValueError("republish interval must be at most half TTL")
        if not 0 < self.cleanup_interval <= self.record_ttl or self.max_record_keys < 1:
            raise ValueError("invalid storage limits")


@dataclass
class StoreResult:
    key: str
    sequence_number: int
    selected: list
    acknowledgements: list
    lookup: dict
    replication_factor: int = 3

    @property
    def success(self):
        return (len(self.selected) == self.replication_factor
                and sum(a["accepted"] for a in self.acknowledgements) >= self.replication_factor // 2 + 1)

    def as_dict(self):
        return {**vars(self), "ack_count": sum(a["accepted"] for a in self.acknowledgements),
                "success": self.success}


@dataclass
class ValueLookupResult:
    lookup_id: str
    initiator: str
    key: str
    iterations: list = field(default_factory=list)
    rpc_count: int = 0
    errors: list = field(default_factory=list)
    record: dict | None = None
    duration_ms: float = 0
    termination: str = ""

    def as_dict(self):
        return {**vars(self), "iteration_count": len(self.iterations), "success": self.record is not None}


class StorageNode(DiscoveryNode):
    def __init__(self, config: StorageConfig):
        super().__init__(config)
        self.records = RecordStore(self.state_dir / "records.json", config.max_record_keys)
        self.sequence = Sequence(self.state_dir / "sequence.json")
        self._cleanup_task = None
        self._republish_task = None
        self._publish_lock = asyncio.Lock()

    async def start(self):
        await super().start()
        self._cleanup_task = asyncio.create_task(self._cleanup_loop())
        return self

    async def stop(self):
        tasks = [t for t in (self._cleanup_task, self._republish_task) if t is not None]
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        self._cleanup_task = self._republish_task = None
        await super().stop()

    async def dispatch(self, kind, obj, sender):
        if kind == Type.STORE_REQUEST:
            if set(obj) != {"sender", "key", "record"}:
                raise ProtocolError("invalid STORE fields")
            key = validate_id(obj.get("key"))
            try:
                record = NodeRecord.from_dict(obj.get("record"), key)
                self.records.put(key, record)
                self.event("store_received", key=key, sequence_number=record.sequence_number,
                           from_peer=sender.node_id, accepted=True)
                accepted, error = True, None
            except RecordError as exc:
                accepted, error = False, str(exc)[:200]
                self.event("store_received", key=key, from_peer=sender.node_id,
                           accepted=False, error=error)
            return Type.STORE_RESPONSE, {"sender": self.contact.as_dict(),
                                         "key": key, "accepted": accepted, "error": error}
        if kind == Type.FIND_VALUE_REQUEST:
            if set(obj) != {"sender", "key"}:
                raise ProtocolError("invalid FIND_VALUE fields")
            key = validate_id(obj.get("key"))
            record = self.records.get(key)
            contacts = self.nearest_contacts(key, sender.node_id)
            self.event("find_value_received", key=key, from_peer=sender.node_id, found=record is not None)
            return Type.FIND_VALUE_RESPONSE, {"sender": self.contact.as_dict(), "key": key,
                                              "record": record.as_dict() if record else None,
                                              "contacts": [c.as_dict() for c in contacts]}
        return await super().dispatch(kind, obj, sender)

    async def store_rpc(self, contact, key, record):
        # The receiver must validate independently; the normal put_record
        # entry point also validates before sending.
        data = record.as_dict() if isinstance(record, NodeRecord) else record
        sender, body = await self.rpc(contact.host, contact.port, Type.STORE_REQUEST,
                                      {"key": validate_id(key), "record": data}, contact)
        if (set(body) != {"sender", "key", "accepted", "error"} or body["key"] != key
                or type(body["accepted"]) is not bool
                or (body["accepted"] and body["error"] is not None)
                or (not body["accepted"] and not isinstance(body["error"], str))):
            raise ProtocolError("invalid STORE_RESPONSE")
        await self.observe(sender)
        return body["accepted"], body["error"]

    async def find_value(self, contact, key):
        sender, body = await self.rpc(contact.host, contact.port, Type.FIND_VALUE_REQUEST,
                                      {"key": validate_id(key)}, contact)
        if set(body) != {"sender", "key", "record", "contacts"} or body["key"] != key:
            raise ProtocolError("invalid FIND_VALUE_RESPONSE")
        contacts = self.parse_contacts(body["contacts"], key)
        record = None
        if body["record"] is not None:
            record = NodeRecord.from_dict(body["record"], key)
            self.records.check(key, record)
        await self.observe(sender)
        return sender, record, contacts

    async def put_record(self, key, signed_record, ttl=None):
        key = validate_id(key)
        record = signed_record if isinstance(signed_record, NodeRecord) else NodeRecord.from_dict(signed_record, key)
        self.records.check(key, record)
        if ttl is not None and ttl != record.expires_at - record.issued_at:
            raise RecordError("ttl must match the signed record")
        replication_factor = self.config.replication_factor
        trace = await self.lookup_node(key)
        candidates = [self.contact] + [Contact.from_dict(c) for c in trace.closest]
        unique = {c.node_id: c for c in candidates}
        selected = sorted(unique.values(), key=lambda c: distance(c.node_id, key))[:replication_factor]

        async def attempt(contact):
            try:
                if contact.node_id == self.identity.node_id:
                    self.records.put(key, record)
                    self.event("store_received", key=key, sequence_number=record.sequence_number,
                               from_peer=self.identity.node_id, accepted=True)
                    accepted, error = True, None
                else:
                    accepted, error = await self.store_rpc(contact, key, record)
                return {"node_id": contact.node_id, "accepted": accepted, "error": error}
            except RPC_ERRORS as exc:
                return {"node_id": contact.node_id, "accepted": False,
                        "error": f"{type(exc).__name__}: {exc}"}

        acks = await asyncio.gather(*(attempt(c) for c in selected))
        result = StoreResult(key, record.sequence_number, [c.as_dict() for c in selected], acks, trace.as_dict(), replication_factor)
        self.event("store_result", **result.as_dict())
        return result

    async def lookup_value(self, key):
        key = validate_id(key)
        start = time.perf_counter()
        trace = ValueLookupResult(uuid.uuid4().hex, self.identity.node_id, key)
        candidates = {c.node_id: c for c in self.routing.closest(key, self.config.max_candidates)}
        queried, failed = set(), set()
        values = []
        local = self.records.get(key)
        if local is not None:
            values.append(local)
        try:
            while trace.rpc_count < self.config.max_lookup_rpc:
                ordered = sorted((c for c in candidates.values() if c.node_id not in failed),
                                 key=lambda c: distance(c.node_id, key))
                closest = ordered[:self.config.k]
                batch = [c for c in closest if c.node_id not in queried][:min(
                    self.config.alpha, self.config.max_lookup_rpc - trace.rpc_count)]
                if not batch:
                    trace.termination = "closest_exhausted"
                    break
                queried.update(c.node_id for c in batch)
                trace.rpc_count += len(batch)
                replies = await asyncio.gather(*(self.find_value(c, key) for c in batch),
                                               return_exceptions=True)
                iteration = {"queried": [c.node_id for c in batch], "responses": []}
                for contact, reply in zip(batch, replies):
                    if isinstance(reply, BaseException):
                        if not isinstance(reply, RPC_ERRORS):
                            raise reply
                        failed.add(contact.node_id)
                        error = {"peer": contact.node_id, "type": type(reply).__name__, "detail": str(reply)}
                        trace.errors.append(error)
                        iteration["responses"].append({"peer": contact.node_id, "error": error})
                        continue
                    sender, record, referrals = reply
                    iteration["responses"].append({
                        "peer": sender.node_id, "found": record is not None,
                        "sequence_number": record.sequence_number if record else None,
                        "contacts": [r.node_id for r in referrals]})
                    if record is not None:
                        values.append(record)
                    for item in referrals:
                        if item.node_id != self.identity.node_id and item.node_id not in queried:
                            candidates.setdefault(item.node_id, item)
                trace.iterations.append(iteration)
                ranked = sorted(candidates.values(), key=lambda c: distance(c.node_id, key))
                candidates = {c.node_id: c for c in ranked[:self.config.max_candidates]}
            else:
                trace.termination = "rpc_budget"
            valid = []
            for value in values:
                try:
                    self.records.check(key, value)
                    valid.append(value)
                except RecordError as exc:
                    trace.errors.append({"type": "RecordError", "detail": str(exc)})
            if valid:
                highest = max(v.sequence_number for v in valid)
                latest = [v for v in valid if v.sequence_number == highest]
                if len({v.fingerprint for v in latest}) > 1:
                    trace.termination = "conflicting_highest_sequence"
                    trace.errors.append({"type": "RecordError", "detail": "conflicting highest versions"})
                else:
                    chosen = latest[0]
                    self.records.remember(key, chosen)
                    trace.record = chosen.as_dict()
            return trace
        finally:
            trace.duration_ms = (time.perf_counter() - start) * 1000
            self.event("value_lookup", **trace.as_dict())

    async def get_record(self, key):
        trace = await self.lookup_value(key)
        return NodeRecord.from_dict(trace.record, key) if trace.record else None

    async def publish_own_record(self, *, auto_republish=True):
        async with self._publish_lock:
            seq = self.sequence.next()
            record = NodeRecord.create(self.identity, ((self.contact.host, self.contact.port),),
                                       seq, self.config.record_ttl)
            self.records.remember(record.key, record)
            outcome = await self.put_record(record.key, record)
            self.event("publish", key=record.key, sequence_number=seq,
                       success=outcome.success, ack_count=outcome.as_dict()["ack_count"])
            if auto_republish and self._republish_task is None:
                self._republish_task = asyncio.create_task(self._republish_loop())
            return record, outcome

    async def cleanup_once(self):
        expired = self.records.purge()
        if expired:
            self.event("ttl_cleanup", keys=expired)
        return expired

    async def _cleanup_loop(self):
        while True:
            await asyncio.sleep(self.config.cleanup_interval)
            try:
                await self.cleanup_once()
            except RPC_ERRORS as exc:
                self.event("cleanup_error", error=str(exc))

    async def _republish_loop(self):
        interval = self.config.republish_interval
        loop = asyncio.get_running_loop()
        deadline = loop.time() + interval
        while True:
            await asyncio.sleep(max(0, deadline - loop.time()))
            try:
                await self.publish_own_record(auto_republish=False)
            except RPC_ERRORS as exc:
                self.event("republish_error", error=str(exc))
            deadline = max(deadline + interval, loop.time())

    def export(self):
        result = super().export()
        self.records.purge()
        result["records"] = {key: rec.as_dict() for key, rec in self.records.entries.items()}
        result["watermark_count"] = len(self.records.watermarks)
        return result
