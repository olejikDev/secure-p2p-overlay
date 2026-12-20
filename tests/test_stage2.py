import asyncio
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from overlay.config import Config
from overlay.discovery import DiscoveryConfig, DiscoveryNode
from overlay.identity import Identity, node_id
from overlay.protocol import Frame, Type, ProtocolError
from overlay.routing import Contact, RoutingTable, distance
from overlay.transport import Connection
from scripts.stage2_demo import Pilot


def valid_contact(raw, port):
    # Identity test vectors use raw public-key bytes and independently
    # calculated SHA-256; no private key is necessary for hash validation.
    return Contact(hashlib.sha256(raw).hexdigest(), raw.hex(), "127.0.0.1", port)


class IdentityTests(unittest.TestCase):
    def test_persistent_identity_restart(self):
        with tempfile.TemporaryDirectory() as d:
            first = Identity.load_or_create(d)
            second = Identity.load_or_create(d)
            self.assertEqual(first.node_id, second.node_id)
            self.assertEqual(first.public_key, second.public_key)
            self.assertEqual(first.node_id, hashlib.sha256(first.public_key).hexdigest())
            self.assertEqual(len((Path(d) / "identity.key").read_bytes()), 32)

    def test_damaged_identity_not_regenerated(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "identity.key"
            path.write_bytes(b"bad")
            with self.assertRaises(ValueError):
                Identity.load_or_create(d)
            self.assertEqual(path.read_bytes(), b"bad")

    def test_hash_vector_and_key_mismatch(self):
        # SHA-256 of bytes 00 through 1f.
        raw = bytes(range(32))
        self.assertEqual(node_id(raw), "630dcd2966c4336691125448bbb25b4ff412a49c732db2c8abc1b8581bd710dd")
        contact = valid_contact(raw, 8001)
        altered = {**contact.as_dict(), "public_key": (b"x" * 32).hex()}
        with self.assertRaisesRegex(ValueError, "mismatch"):
            Contact.from_dict(altered)
        with self.assertRaises(ValueError):
            Contact.from_dict({**contact.as_dict(), "port": 70000})
        with self.assertRaises(ValueError):
            Contact.from_dict({**contact.as_dict(), "host": "0.0.0.0"})
        with self.assertRaises(ValueError):
            Contact.from_dict({**contact.as_dict(), "node_id": "z" * 64})


class RoutingTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.own = valid_contact(bytes(32), 8000)
        self.table = RoutingTable(self.own.node_id, 3)
        # Find four deterministic IDs within one bucket.
        groups = {}
        for i in range(1, 200):
            c = valid_contact(i.to_bytes(32, "big"), 8000 + i)
            bucket = groups.setdefault(self.table.index(c.node_id), [])
            bucket.append(c)
            if len(bucket) == 4:
                self.contacts = bucket
                break

    async def fill(self):
        async def unexpected(c):
            self.fail("probe should not be necessary")
        for c in self.contacts[:3]:
            self.assertEqual(await self.table.observe(c, unexpected), "inserted")
        self.assertEqual(await self.table.observe(self.own, unexpected), "self_ignored")

    async def test_xor_and_dedup(self):
        self.assertEqual(distance("0" * 64, "0" * 63 + "f"), 15)
        self.assertEqual(distance("0" * 63 + "a", "0" * 63 + "3"), 9)
        await self.fill()
        async def unexpected(c):
            self.fail("duplicate must not cause probe")
        self.assertEqual(await self.table.observe(self.contacts[0], unexpected), "updated")
        self.assertEqual(len(self.table.all_contacts()), 3)
        self.assertEqual(self.table.buckets[self.table.index(self.contacts[0].node_id)][-1], self.contacts[0])
        target = self.contacts[3].node_id
        nearby = self.table.closest(target)
        self.assertEqual(nearby, sorted(self.contacts[:3], key=lambda c: distance(c.node_id, target)))

    async def test_full_bucket_live_lru_kept(self):
        await self.fill()
        probed = []
        async def probe(c):
            probed.append(c)
            return True
        self.assertEqual(await self.table.observe(self.contacts[3], probe), "lru_alive_kept")
        self.assertEqual(probed, [self.contacts[0]])
        self.assertTrue(self.table.contains(self.contacts[0].node_id))
        self.assertFalse(self.table.contains(self.contacts[3].node_id))
        self.assertEqual(len(self.table.all_contacts()), 3)

    async def test_full_bucket_dead_lru_replaced(self):
        await self.fill()
        probed = []
        async def probe(c):
            probed.append(c)
            return False
        self.assertEqual(await self.table.observe(self.contacts[3], probe), "lru_replaced")
        self.assertEqual(probed, [self.contacts[0]])
        self.assertFalse(self.table.contains(self.contacts[0].node_id))
        self.assertTrue(self.table.contains(self.contacts[3].node_id))
        self.assertEqual(len(self.table.all_contacts()), 3)


class DiscoveryTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.nodes = []

    async def asyncTearDown(self):
        await asyncio.gather(*(n.stop() for n in self.nodes if n.server is not None))
        self.tmp.cleanup()

    async def node(self, refresh=30):
        i = len(self.nodes)
        c = DiscoveryConfig(Config(str(i), "127.0.0.1", 0, 0, 0.5, 1, 65536, 64, 1000),
                            Path(self.tmp.name) / str(i), refresh_interval=refresh)
        n = DiscoveryNode(c)
        self.nodes.append(n)
        await n.start()
        return n

    async def test_ping_find_node_multihop(self):
        a, b, c = await self.node(), await self.node(), await self.node()
        await b.ping(c.contact.host, c.contact.port)
        await a.join([(b.contact.host, b.contact.port)])
        # Self-lookup may learn C, so isolate the exact controlled initial
        # condition with a fourth node that has only pinged B.
        d = await self.node()
        await d.ping(b.contact.host, b.contact.port)
        self.assertFalse(d.routing.contains(c.identity.node_id))
        trace = await d.lookup_node(c.identity.node_id)
        self.assertEqual(trace.result, c.contact.as_dict())
        self.assertFalse(trace.initial_known)
        self.assertEqual(trace.iterations[0]["queried"], [b.identity.node_id])
        self.assertGreaterEqual(trace.rpc_count, 2)
        self.assertTrue(all(len(i["queried"]) <= 3 for i in trace.iterations))
        _, contacts = await d.find_node(b.contact, c.identity.node_id)
        self.assertLessEqual(len(contacts), 3)
        self.assertEqual(contacts, sorted(contacts, key=lambda x: distance(x.node_id, c.identity.node_id)))

    async def test_reject_bad_sender_over_tcp(self):
        a, b = await self.node(), await self.node()
        r, w = await asyncio.open_connection(b.contact.host, b.contact.port)
        conn = Connection(r, w, a.c)
        try:
            sender = {**a.contact.as_dict(), "public_key": "aa" * 32}
            await conn.send(Frame.make(Type.PING, {"sender": sender, "probe": False}))
            self.assertIsNone(await conn.receive())
            self.assertFalse(b.routing.contains(a.identity.node_id))
        finally:
            await conn.close()
        self.assertEqual(await a.ping(b.contact.host, b.contact.port), b.contact)

    async def test_rpc_wrong_request_id_and_expected_identity(self):
        a, b, c = await self.node(), await self.node(), await self.node()
        with self.assertRaisesRegex(ProtocolError, "unexpected responder"):
            await a.ping(b.contact.host, b.contact.port, expected=c.contact)
        async def wrong(reader, writer):
            conn = Connection(reader, writer, a.c)
            try:
                req = await conn.receive()
                await conn.send(Frame.make(Type.FIND_NODE_RESPONSE, {}, b"x"*16, 1))
            finally:
                await conn.close()
        server = await asyncio.start_server(wrong, "127.0.0.1", 0)
        async with server:
            with self.assertRaisesRegex(ProtocolError, "correlation"):
                await a.rpc("127.0.0.1", server.sockets[0].getsockname()[1],
                            Type.FIND_NODE_REQUEST, {"target": b.identity.node_id})

    async def test_failed_candidate_does_not_abort_lookup(self):
        a, b, c, d = await self.node(), await self.node(), await self.node(), await self.node()
        await b.ping(c.contact.host, c.contact.port)
        await a.ping(b.contact.host, b.contact.port)
        await a.ping(d.contact.host, d.contact.port)
        await d.stop()
        trace = await a.lookup_node(c.identity.node_id)
        self.assertTrue(trace.result)
        self.assertIn(d.identity.node_id, [e["peer"] for e in trace.errors])
        self.assertEqual(trace.result["node_id"], c.identity.node_id)

    async def test_periodic_refresh(self):
        a, b = await self.node(0.025), await self.node()
        await a.join([(b.contact.host, b.contact.port)])

        async def wait_for_refresh():
            while True:
                events = [
                    json.loads(line)
                    for line in a.events_path.read_text().splitlines()
                ]

                if sum(e["event"] == "lookup" for e in events) >= 2:
                    return

                await asyncio.sleep(0.1)

        await asyncio.wait_for(wait_for_refresh(), timeout=10)
    async def test_pilot_after_seed_stop(self):
        pilot = Pilot("ring", 15, Path(self.tmp.name) / "pilot")
        try:
            await pilot.start()
            traces = await pilot.unknown_searches(minimum=1)
            self.assertTrue(any(t["success"] and t["intermediate"] and not t["initial_known"] for t in traces))
            await pilot.nodes[0].stop()
            a, b = pilot.nodes[1], pilot.nodes[-1]
            self.assertIsNone(pilot.nodes[0].server)
            trace = await a.lookup_node(b.identity.node_id)
            self.assertEqual(trace.result, b.contact.as_dict())
        finally:
            await pilot.stop()
