"""Kademlia-lite routing buckets, implemented without a DHT dependency."""
import asyncio
from contextlib import AsyncExitStack
from dataclasses import dataclass
import ipaddress
from .identity import node_id


def validate_id(value: str) -> str:
    if not isinstance(value, str) or len(value) != 64:
        raise ValueError("NodeID must be 64 lowercase hex characters")
    if any(c not in "0123456789abcdef" for c in value):
        raise ValueError("invalid NodeID")
    return value


def distance(a: str, b: str) -> int:
    return int(validate_id(a), 16) ^ int(validate_id(b), 16)


def validate_address(host, port):
    if not isinstance(host, str) or len(host) > 45:
        raise ValueError("invalid IP address")
    ip = ipaddress.ip_address(host)
    if ip.is_unspecified or ip.is_multicast or not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
        raise ValueError("invalid contact address")
    return str(ip), port


@dataclass(frozen=True)
class Contact:
    node_id: str
    public_key: str
    host: str
    port: int

    def __post_init__(self):
        validate_id(self.node_id)
        if not isinstance(self.public_key, str) or len(self.public_key) != 64:
            raise ValueError("invalid public key")
        raw = bytes.fromhex(self.public_key)
        if raw.hex() != self.public_key or node_id(raw) != self.node_id:
            raise ValueError("NodeID/public key mismatch")
        if validate_address(self.host, self.port)[0] != self.host:
            raise ValueError("noncanonical address")

    @classmethod
    def from_dict(cls, data):
        if not isinstance(data, dict) or set(data) != {"node_id", "public_key", "host", "port"}:
            raise ValueError("invalid contact schema")
        return cls(**data)

    def as_dict(self):
        return {"node_id": self.node_id, "public_key": self.public_key,
                "host": self.host, "port": self.port}


class RoutingTable:
    def __init__(self, own_id, k=3):
        self.own_id = validate_id(own_id)
        if not isinstance(k, int) or not 1 <= k <= 32:
            raise ValueError("invalid k")
        self.k = k
        self.buckets = [[] for _ in range(256)]
        self.locks = [asyncio.Lock() for _ in range(256)]

    def index(self, target):
        d = distance(self.own_id, target)
        return d.bit_length() - 1 if d else None

    def contains(self, target):
        i = self.index(target)
        return i is not None and any(c.node_id == target for c in self.buckets[i])

    async def observe(self, contact, probe):
        """Update only a directly observed contact; probe oldest before eviction."""
        i = self.index(contact.node_id)
        if i is None:
            return "self_ignored"
        async with self.locks[i]:
            bucket = self.buckets[i]
            for j, current in enumerate(bucket):
                if current.node_id == contact.node_id:
                    bucket.pop(j)
                    bucket.append(contact)
                    return "updated"
            if len(bucket) < self.k:
                bucket.append(contact)
                return "inserted"
            oldest = bucket[0]
            if await probe(oldest):
                bucket.pop(0)
                bucket.append(oldest)
                return "lru_alive_kept"
            bucket.pop(0)
            bucket.append(contact)
            return "lru_replaced"

    async def resize(self, k):
        """Keep most recently observed contacts; serialize against bucket updates."""
        if type(k) is not int or not 1 <= k <= 32:
            raise ValueError("invalid k")
        async with AsyncExitStack() as stack:
            for lock in self.locks:
                await stack.enter_async_context(lock)
            removed = []
            for bucket in self.buckets:
                excess = max(0, len(bucket) - k)
                removed.extend(c.node_id for c in bucket[:excess])
                del bucket[:excess]
            self.k = k
            return removed

    def all_contacts(self):
        return [c for bucket in self.buckets for c in bucket]

    def closest(self, target, limit=None):
        validate_id(target)
        return sorted(self.all_contacts(), key=lambda c: distance(c.node_id, target))[
            :self.k if limit is None else limit
        ]

    def export(self):
        return {str(i): [c.as_dict() for c in bucket]
                for i, bucket in enumerate(self.buckets) if bucket}
