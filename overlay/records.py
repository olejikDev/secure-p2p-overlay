"""Signed NodeRecord schema and persistent local DHT storage (stage 3)."""

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import tempfile
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .identity import node_id
from .routing import validate_address, validate_id

MAX_RECORD_BYTES = 4096
MIN_TTL = 120
MAX_TTL = 300
MAX_SEQUENCE = (1 << 63) - 1
CLOCK_SKEW = 5


class RecordError(ValueError):
    """Invalid, expired, conflicting or rolled-back record."""


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii")


def record_key(owner_id):
    return hashlib.sha256(b"node:" + validate_id(owner_id).encode("ascii")).hexdigest()


def strict_hex(value, length):
    if not isinstance(value, str) or len(value) != length or any(c not in "0123456789abcdef" for c in value):
        raise RecordError("invalid hex field")
    return bytes.fromhex(value)


def atomic_json(path, value):
    """Write state atomically, on the same filesystem, without replacing identity.key."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    name = None
    try:
        # Windows requires the temporary file to be closed before os.replace().
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent,
                                         prefix=".dht-", suffix=".tmp", delete=False) as file:
            name = Path(file.name)
            json.dump(value, file, ensure_ascii=True, separators=(",", ":"), sort_keys=True)
            file.write("\n")
            file.flush()
            os.fsync(file.fileno())
        os.replace(name, path)
    finally:
        if name is not None and name.exists():
            name.unlink()


@dataclass(frozen=True)
class NodeRecord:
    node_id: str
    identity_public_key: str
    addresses: tuple
    sequence_number: int
    issued_at: int
    expires_at: int
    signature: str

    def unsigned(self):
        return {"node_id": self.node_id, "identity_public_key": self.identity_public_key,
                "addresses": [{"host": host, "port": port} for host, port in self.addresses],
                "sequence_number": self.sequence_number, "issued_at": self.issued_at,
                "expires_at": self.expires_at}

    def as_dict(self):
        return {**self.unsigned(), "signature": self.signature}

    @property
    def key(self):
        return record_key(self.node_id)

    @property
    def fingerprint(self):
        return hashlib.sha256(canonical(self.unsigned())).hexdigest()

    @classmethod
    def create(cls, identity, addresses, sequence, ttl=180, now=None):
        now = int(time.time() if now is None else now)
        if type(ttl) is not int or not MIN_TTL <= ttl <= MAX_TTL:
            raise RecordError("TTL out of range")
        result = cls(identity.node_id, identity.public_key.hex(), tuple(addresses),
                     sequence, now, now + ttl, "")
        result = cls(result.node_id, result.identity_public_key, result.addresses,
                     result.sequence_number, result.issued_at, result.expires_at,
                     identity.private.sign(canonical(result.unsigned())).hex())
        result.validate(result.key, now)
        return result

    @classmethod
    def from_dict(cls, data, key, now=None, *, check_time=True):
        fields = {"node_id", "identity_public_key", "addresses", "sequence_number",
                  "issued_at", "expires_at", "signature"}
        if not isinstance(data, dict) or set(data) != fields:
            raise RecordError("invalid record schema")
        try:
            if len(canonical(data)) > MAX_RECORD_BYTES:
                raise RecordError("oversized record")
            raw = data["addresses"]
            if not isinstance(raw, list) or not 1 <= len(raw) <= 4:
                raise RecordError("invalid address list")
            addresses = []
            for addr in raw:
                if not isinstance(addr, dict) or set(addr) != {"host", "port"}:
                    raise RecordError("invalid address schema")
                host, port = validate_address(addr["host"], addr["port"])
                if host != addr["host"]:
                    raise RecordError("noncanonical address")
                addresses.append((host, port))
            record = cls(data["node_id"], data["identity_public_key"], tuple(addresses),
                         data["sequence_number"], data["issued_at"], data["expires_at"], data["signature"])
            record.validate(key, now, check_time=check_time)
            return record
        except (TypeError, ValueError, RecursionError) as exc:
            if isinstance(exc, RecordError):
                raise
            raise RecordError(str(exc)) from exc

    def validate(self, key, now=None, *, check_time=True):
        try:
            validate_id(self.node_id)
            if validate_id(key) != self.key:
                raise RecordError("DHT key does not match owner")
            public = strict_hex(self.identity_public_key, 64)
            if node_id(public) != self.node_id:
                raise RecordError("NodeID/public key mismatch")
            sig = strict_hex(self.signature, 128)
            if type(self.sequence_number) is not int or not 1 <= self.sequence_number <= MAX_SEQUENCE:
                raise RecordError("invalid sequence_number")
            if any(type(x) is not int or x < 0 or x > MAX_SEQUENCE for x in (self.issued_at, self.expires_at)):
                raise RecordError("invalid timestamp")
            if not MIN_TTL <= self.expires_at - self.issued_at <= MAX_TTL:
                raise RecordError("TTL out of range")
            if not 1 <= len(self.addresses) <= 4:
                raise RecordError("invalid address list")
            for host, port in self.addresses:
                if validate_address(host, port) != (host, port):
                    raise RecordError("invalid address")
            if len(set(self.addresses)) != len(self.addresses):
                raise RecordError("duplicate address")
            if len(canonical(self.as_dict())) > MAX_RECORD_BYTES:
                raise RecordError("oversized record")
            if check_time:
                current = time.time() if now is None else now
                if self.expires_at <= current:
                    raise RecordError("expired record")
                if self.issued_at > current + CLOCK_SKEW:
                    raise RecordError("record issued in future")
            Ed25519PublicKey.from_public_bytes(public).verify(sig, canonical(self.unsigned()))
        except InvalidSignature as exc:
            raise RecordError("invalid record signature") from exc
        except (TypeError, ValueError, RecursionError) as exc:
            if isinstance(exc, RecordError):
                raise
            raise RecordError(str(exc)) from exc


class Sequence:
    """Persist the owner's counter before publication; one owner per state directory."""
    def __init__(self, path):
        self.path = Path(path)

    def next(self):
        if self.path.exists():
            data = json.loads(self.path.read_text(encoding="utf-8"))
            if not isinstance(data, dict) or set(data) != {"last_sequence"}:
                raise RecordError("corrupt sequence state")
            previous = data["last_sequence"]
            if type(previous) is not int or not 0 <= previous < MAX_SEQUENCE:
                raise RecordError("invalid stored sequence")
        else:
            previous = 0
        value = previous + 1
        atomic_json(self.path, {"last_sequence": value})
        return value


class RecordStore:
    """Separate persistent entries and monotonic watermarks.

    Watermarks survive TTL cleanup and restart. Remembering a read version does
    not make this node a replica. Limit is fail-closed, not silent eviction of
    rollback protection.
    """
    def __init__(self, path, max_keys=2048, clock=time.time):
        self.path = Path(path)
        self.max_keys = max_keys
        self.clock = clock
        self.entries = {}
        self.watermarks = {}
        if self.path.exists():
            data = json.loads(self.path.read_text(encoding="utf-8"))
            if not isinstance(data, dict) or set(data) != {"entries", "watermarks"}:
                raise RecordError("invalid storage state")
            if not isinstance(data["entries"], dict) or not isinstance(data["watermarks"], dict):
                raise RecordError("invalid storage state")
            if len(data["watermarks"]) > self.max_keys:
                raise RecordError("storage key limit exceeded")
            for key, value in data["watermarks"].items():
                validate_id(key)
                if (not isinstance(value, dict) or set(value) != {"sequence_number", "fingerprint"}
                        or type(value["sequence_number"]) is not int
                        or not 1 <= value["sequence_number"] <= MAX_SEQUENCE):
                    raise RecordError("invalid watermark")
                strict_hex(value["fingerprint"], 64)
                self.watermarks[key] = value
            for key, raw in data["entries"].items():
                record = NodeRecord.from_dict(raw, key, check_time=False)
                saved = self.watermarks.get(key)
                if saved != self._mark(record):
                    raise RecordError("stored record/watermark mismatch")
                self.entries[key] = record
            self.purge()

    @staticmethod
    def _mark(record):
        return {"sequence_number": record.sequence_number, "fingerprint": record.fingerprint}

    def _commit(self, entries, watermarks):
        atomic_json(self.path, {"entries": {k: v.as_dict() for k, v in entries.items()},
                               "watermarks": watermarks})
        self.entries, self.watermarks = entries, watermarks

    def check(self, key, record):
        record.validate(key, self.clock())
        previous = self.watermarks.get(key)
        if previous is not None:
            if record.sequence_number < previous["sequence_number"]:
                raise RecordError("rollback: older sequence_number")
            if record.sequence_number == previous["sequence_number"] and record.fingerprint != previous["fingerprint"]:
                raise RecordError("conflict: same sequence, different record")
        elif len(self.watermarks) >= self.max_keys:
            raise RecordError("storage key limit exceeded")

    def _update(self, key, record, replica):
        self.check(key, record)
        entries, marks = dict(self.entries), dict(self.watermarks)
        mark = self._mark(record)
        marks[key] = mark
        if replica:
            entries[key] = record
        elif key in entries and self._mark(entries[key]) != mark:
            # Previously stored older version must not be served after learning
            # a newer version; reading itself does not create a replica.
            del entries[key]
        if entries != self.entries or marks != self.watermarks:
            self._commit(entries, marks)

    def put(self, key, record):
        self._update(key, record, True)

    def remember(self, key, record):
        self._update(key, record, False)

    def purge(self):
        now = self.clock()
        expired = [key for key, rec in self.entries.items() if rec.expires_at <= now]
        if expired:
            self._commit({k: v for k, v in self.entries.items() if k not in expired}, dict(self.watermarks))
        return expired

    def get(self, key):
        validate_id(key)
        self.purge()
        record = self.entries.get(key)
        if record is None:
            return None
        self.check(key, record)
        return record
