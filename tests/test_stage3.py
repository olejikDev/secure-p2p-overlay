import asyncio
import hashlib
import json
from pathlib import Path
import tempfile
import time
import unittest

from overlay.config import Config
from overlay.identity import Identity
from overlay.records import NodeRecord, RecordStore, RecordError, Sequence, canonical, record_key
from overlay.storage import StorageConfig, StorageNode, StoreResult
from overlay.routing import distance


class RecordTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.owner = Identity.load_or_create(self.root / "owner")
        self.other = Identity.load_or_create(self.root / "other")
        self.now = 1_800_000_000
        self.addresses = (("127.0.0.1", 8101),)
        self.record = NodeRecord.create(self.owner, self.addresses, 1, now=self.now)
        self.key = self.record.key

    def sign(self, data):
        data = dict(data)
        data["signature"] = self.owner.private.sign(canonical({k: v for k, v in data.items() if k != "signature"})).hex()
        return data

    def test_record_schema_and_signature(self):
        self.assertEqual(self.key, hashlib.sha256(("node:" + self.owner.node_id).encode("ascii")).hexdigest())
        decoded = NodeRecord.from_dict(self.record.as_dict(), self.key, self.now)
        self.assertEqual(decoded, self.record)
        self.assertEqual(len(decoded.signature), 128)
        self.assertEqual(decoded.expires_at - decoded.issued_at, 180)

    def test_wrong_key_and_identity(self):
        with self.assertRaisesRegex(RecordError, "DHT key"):
            NodeRecord.from_dict(self.record.as_dict(), record_key(self.other.node_id), self.now)
        changed = self.sign({**self.record.as_dict(), "identity_public_key": self.other.public_key.hex()})
        with self.assertRaisesRegex(RecordError, "NodeID/public key mismatch"):
            NodeRecord.from_dict(changed, self.key, self.now)

    def test_bad_signature_and_changed_payload(self):
        altered = {**self.record.as_dict(), "sequence_number": 2}
        with self.assertRaisesRegex(RecordError, "signature"):
            NodeRecord.from_dict(altered, self.key, self.now)
        altered = {**self.record.as_dict(), "signature": "00" * 64}
        with self.assertRaisesRegex(RecordError, "signature"):
            NodeRecord.from_dict(altered, self.key, self.now)

    def test_size_address_and_schema_validation(self):
        oversized = {**self.record.as_dict(), "signature": "a" * 5000}
        with self.assertRaisesRegex(RecordError, "oversized"):
            NodeRecord.from_dict(oversized, self.key, self.now)
        for addresses in ([{"host": "0.0.0.0", "port": 8101}],
                          [{"host": "127.0.0.1", "port": 65536}],
                          [{"host": "127.0.0.1", "port": True}],
                          [{"host": "127.0.0.1", "port": 8101}] * 2, []):
            with self.assertRaises(RecordError):
                NodeRecord.from_dict(self.sign({**self.record.as_dict(), "addresses": addresses}), self.key, self.now)
        for sequence in (0, -1, True, 1.5, 1 << 63):
            with self.assertRaisesRegex(RecordError, "sequence"):
                NodeRecord.from_dict(self.sign({**self.record.as_dict(), "sequence_number": sequence}), self.key, self.now)

    def test_expired_future_and_wrong_ttl(self):
        with self.assertRaisesRegex(RecordError, "expired"):
            NodeRecord.from_dict(self.record.as_dict(), self.key, self.now + 180)
        with self.assertRaisesRegex(RecordError, "future"):
            NodeRecord.from_dict(self.record.as_dict(), self.key, self.now - 6)
        for expiry in (self.now + 119, self.now + 301, self.now - 1):
            with self.assertRaisesRegex(RecordError, "TTL"):
                NodeRecord.from_dict(self.sign({**self.record.as_dict(), "expires_at": expiry}), self.key, self.now)

    def test_rollback_conflict_and_idempotence(self):
        store = RecordStore(self.root / "records.json", clock=lambda: self.now)
        later = NodeRecord.create(self.owner, self.addresses, 2, now=self.now)
        store.put(self.key, self.record)
        store.put(self.key, later)
        store.put(self.key, later)  # retransmission of exactly same version is harmless
        self.assertEqual(store.get(self.key), later)
        with self.assertRaisesRegex(RecordError, "rollback"):
            store.put(self.key, self.record)
        conflict = NodeRecord.create(self.owner, (("127.0.0.1", 8200),), 2, now=self.now)
        with self.assertRaisesRegex(RecordError, "conflict"):
            store.put(self.key, conflict)
        self.assertEqual(store.get(self.key), later)

    def test_ttl_cleanup_and_rollback_after_restart(self):
        clock = [self.now]
        path = self.root / "records.json"
        old = NodeRecord.create(self.owner, self.addresses, 1, ttl=300, now=self.now)
        new = NodeRecord.create(self.owner, self.addresses, 2, ttl=120, now=self.now)
        store = RecordStore(path, clock=lambda: clock[0])
        store.put(self.key, new)
        clock[0] += 120
        self.assertEqual(store.purge(), [self.key])
        self.assertIsNone(store.get(self.key))
        restarted = RecordStore(path, clock=lambda: clock[0])
        self.assertIsNone(restarted.get(self.key))
        # Old version still individually within TTL, but a persistent
        # watermark rejects rollback even after newer version was purged.
        with self.assertRaisesRegex(RecordError, "rollback"):
            restarted.put(self.key, old)

    def test_read_watermark_does_not_create_replica(self):
        store = RecordStore(self.root / "records.json", clock=lambda: self.now)
        store.remember(self.key, self.record)
        self.assertIsNone(store.get(self.key))
        self.assertEqual(store.watermarks[self.key]["sequence_number"], 1)

    def test_sequence_persists(self):
        path = self.root / "sequence.json"
        self.assertEqual(Sequence(path).next(), 1)
        self.assertEqual(Sequence(path).next(), 2)
        path.write_text('{"last_sequence": "invalid"}', encoding="utf-8")
        with self.assertRaises(RecordError):
            Sequence(path).next()

    def test_quorum_requires_three_selected_two_acks(self):
        selected = [{"node_id": str(i)} for i in range(3)]
        self.assertTrue(StoreResult(self.key, 1, selected,
                        [{"accepted": True}, {"accepted": False}, {"accepted": True}], {}).success)
        self.assertFalse(StoreResult(self.key, 1, selected,
                         [{"accepted": True}, {"accepted": False}, {"accepted": False}], {}).success)
        self.assertFalse(StoreResult(self.key, 1, selected[:2],
                         [{"accepted": True}, {"accepted": True}], {}).success)


class StorageTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.nodes = []

    async def asyncTearDown(self):
        try:
            await asyncio.gather(*(n.stop() for n in self.nodes if n.server is not None))
        finally:
            self.tmp.cleanup()

    async def node(self, interval=60, cleanup=15):
        i = len(self.nodes)
        c = StorageConfig(Config(str(i), "127.0.0.1", 0, 0, 2.0, 1, 65536, 64, 1000),
                          Path(self.tmp.name) / str(i), republish_interval=interval,
                          cleanup_interval=cleanup)
        n = StorageNode(c)
        self.nodes.append(n)
        await n.start()
        return n

    async def connect(self, source, *nodes):
        for peer in nodes:
            await source.ping(peer.contact.host, peer.contact.port)

    def create(self, owner, seq, ttl=180):
        return NodeRecord.create(owner.identity, ((owner.contact.host, owner.contact.port),), seq, ttl)

    async def test_store_rpc_rejects_bad_signature_and_rollback(self):
        owner, replica = await self.node(), await self.node()
        first, second = self.create(owner, 1), self.create(owner, 2)
        ok, reason = await owner.store_rpc(replica.contact, second.key, {**second.as_dict(), "signature": "00" * 64})
        self.assertFalse(ok)
        self.assertIn("signature", reason)
        self.assertIsNone(replica.records.get(second.key))
        ok, _ = await owner.store_rpc(replica.contact, second.key, second)
        self.assertTrue(ok)
        ok, reason = await owner.store_rpc(replica.contact, first.key, first)
        self.assertFalse(ok)
        self.assertIn("rollback", reason)
        self.assertEqual(replica.records.get(second.key), second)

    async def test_store_network_quorum_two_of_three(self):
        owner, b, c = await self.node(), await self.node(), await self.node()
        await self.connect(owner, b, c)
        first = self.create(owner, 1)
        newer = self.create(owner, 2)
        b.records.put(newer.key, newer)
        result = await owner.put_record(first.key, first)
        self.assertEqual(len(result.selected), 3)
        self.assertEqual(sum(a["accepted"] for a in result.acknowledgements), 2)
        self.assertTrue(result.success)
        self.assertEqual(b.records.get(first.key), newer)
        c.records.put(newer.key, newer)
        result = await owner.put_record(first.key, first)
        self.assertEqual(sum(a["accepted"] for a in result.acknowledgements), 1)
        self.assertFalse(result.success)

    async def test_iterative_find_value_via_referral(self):
        owner, bridge, reader = await self.node(), await self.node(), await self.node()
        record = self.create(owner, 1)
        owner.records.put(record.key, record)
        await self.connect(bridge, owner)
        await self.connect(reader, bridge)
        self.assertFalse(reader.routing.contains(owner.identity.node_id))
        _, value, refs = await reader.find_value(bridge.contact, record.key)
        self.assertIsNone(value)
        self.assertIn(owner.identity.node_id, [c.node_id for c in refs])
        trace = await reader.lookup_value(record.key)
        self.assertEqual(trace.record, record.as_dict())
        self.assertGreaterEqual(trace.rpc_count, 2)
        self.assertIsNone(reader.records.get(record.key))

    async def test_three_replicas_and_read_after_holder_stop(self):
        owner, b, c, reader = [await self.node() for _ in range(4)]
        await self.connect(owner, b, c, reader)
        await self.connect(reader, owner, b, c)
        record, result = await owner.publish_own_record(auto_republish=False)
        self.assertTrue(result.success)
        self.assertEqual(sum(a["accepted"] for a in result.acknowledgements), 3)
        nearest = sorted(self.nodes, key=lambda n: distance(n.identity.node_id, record.key))[:3]
        self.assertEqual([x["node_id"] for x in result.selected], [n.identity.node_id for n in nearest])
        self.assertTrue(all(n.records.get(record.key) == record for n in nearest))
        # Use the sole non-holder as reader, so it must run FIND_VALUE.
        reader = next(n for n in self.nodes if n not in nearest)
        victim = next(n for n in nearest if n is not owner)
        await victim.stop()
        trace = await reader.lookup_value(record.key)
        self.assertEqual(trace.record, record.as_dict())
        self.assertGreater(trace.rpc_count, 0)
        self.assertTrue(any(r.get("found") for i in trace.iterations for r in i["responses"]))

    async def test_get_selects_highest_version_and_remembers_it(self):
        owner, a, b, reader = [await self.node() for _ in range(4)]
        old, new = self.create(owner, 1), self.create(owner, 2)
        a.records.put(old.key, old)
        b.records.put(new.key, new)
        await self.connect(reader, a, b)
        self.assertEqual(await reader.get_record(new.key), new)
        await b.stop()
        # Even if the remaining replica is cryptographically valid, the
        # reader must not return an older sequence than it observed.
        self.assertIsNone(await reader.get_record(new.key))

    async def test_conflicting_versions_not_used(self):
        owner, a, b, reader = [await self.node() for _ in range(4)]
        first = self.create(owner, 1)
        conflicting = NodeRecord.create(owner.identity, (("127.0.0.1", 8201),), 1,
                                        now=first.issued_at)
        a.records.put(first.key, first)
        b.records.put(first.key, conflicting)
        await self.connect(reader, a, b)
        result = await reader.lookup_value(first.key)
        self.assertIsNone(result.record)
        self.assertEqual(result.termination, "conflicting_highest_sequence")

    async def test_periodic_republication_and_sequence(self):
        owner, b, c = await self.node(interval=0.5), await self.node(), await self.node()
        await self.connect(owner, b, c)
        first, result = await owner.publish_own_record()
        self.assertTrue(result.success)
        async def wait():
            while True:
                second = b.records.get(first.key)
                events = [json.loads(line) for line in owner.events_path.read_text(encoding="utf-8").splitlines()]
                completed = [e["sequence_number"] for e in events if e["event"] == "publish"
                             and e["success"] and e["ack_count"] >= 2]
                if (second and second.sequence_number > first.sequence_number
                        and any(first.sequence_number < seq <= second.sequence_number for seq in completed)):
                    return second
                await asyncio.sleep(.1)
        second = await asyncio.wait_for(wait(), timeout=20)
        self.assertGreater(second.sequence_number, first.sequence_number)

    async def test_periodic_cleanup(self):
        node = await self.node(cleanup=.05)
        record = self.create(node, 1)
        node.records.put(record.key, record)
        node.records.clock = lambda: record.expires_at
        async def wait():
            while record.key in node.records.entries:
                await asyncio.sleep(.1)
        await asyncio.wait_for(wait(), timeout=10)
        self.assertIn(record.key, node.records.watermarks)
        events = [json.loads(line) for line in node.events_path.read_text(encoding="utf-8").splitlines()]
        self.assertTrue(any(e["event"] == "ttl_cleanup" for e in events))
