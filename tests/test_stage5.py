import asyncio
from dataclasses import replace
import json
from pathlib import Path
import tempfile
import time
import unittest

from overlay.identity import Identity
from overlay.protocol import Frame, ProtocolError, Type
from overlay.routing import Contact
from overlay.tunnel import History, Route
from scripts.stage5_demo import TunnelPilot, scenario


class RouteTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.contacts = []
        for i in range(4):
            identity = Identity.load_or_create(Path(self.tmp.name) / str(i))
            self.contacts.append(Contact(identity.node_id, identity.public_key.hex(), "127.0.0.1", 8501+i))

    def test_validate_route(self):
        route = Route.new(self.contacts)
        self.assertEqual(Route.from_dict(route.as_dict()), route)
        for i in range(1, 4):
            route.position(self.contacts[i], self.contacts[i-1], i)

    def test_reject_loop_short_expired_and_hop_limit(self):
        route = Route.new(self.contacts)
        for contacts in (self.contacts[:3], self.contacts[:3]+[self.contacts[0]]):
            with self.assertRaises(ProtocolError):
                Route.new(contacts)
        for changes in ({"expires_at": time.time()-1}, {"expires_at": float("nan")},
                        {"max_hops": 2}, {"max_hops": True}, {"tunnel_id": "invalid"}):
            with self.assertRaises(ProtocolError):
                replace(route, **changes)

    def test_reject_wrong_hop(self):
        route = Route.new(self.contacts)
        for own, sender, index in ((self.contacts[2], self.contacts[0], 2),
                                   (self.contacts[3], self.contacts[0], 1),
                                   (self.contacts[1], self.contacts[0], 0)):
            with self.assertRaises(ProtocolError):
                route.position(own, sender, index)

    def test_persistent_dedup_and_conflict(self):
        path = Path(self.tmp.name) / "messages.sqlite3"
        peer, mid = self.contacts[0].node_id, "a"*32
        history = History(path)
        try:
            self.assertFalse(history.receive(peer, mid, "test"))
        finally:
            history.close()
        history = History(path)
        try:
            self.assertTrue(history.receive(peer, mid, "test"))
            with self.assertRaises(ProtocolError):
                history.receive(peer, mid, "different")
            self.assertEqual(len(history.received_metadata()), 1)
        finally:
            history.close()


class TunnelTests(unittest.IsolatedAsyncioTestCase):
    async def test_real_two_hops_ack_duplicate_capture_and_idle_rebuild(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "out").mkdir()
            result = await scenario(root / "out", root / "state", nodes=7)
            self.assertTrue(result["delivery_before"])
            self.assertTrue(result["delivery_after"])
            self.assertTrue(result["duplicate_rejected_for_processing"])
            self.assertEqual(result["unique_received"], 2)
            self.assertEqual(len(result["relay_captures"]), 4)
            self.assertTrue(all(c["known_plaintext_markers_absent"] for c in result["relay_captures"]))
            self.assertFalse(result["direct_fallback"])
            failure = json.loads((root / "out" / "failure.json").read_text())
            self.assertNotEqual(failure["old_tunnel"], failure["new_tunnel"])
            self.assertNotIn(failure["stopped_node"], failure["new_route"])

    async def test_direct_app_and_insufficient_relays_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            pilot = TunnelPilot(Path(tmp))
            try:
                a = await pilot.add()
                b = await pilot.add(a)
                await a.join()
                await b.join()
                conn = await a.open_rpc_connection(b.contact.host, b.contact.port, b.contact)
                try:
                    await conn.send(Frame.make(Type.APP_MESSAGE,
                        {"sender": a.contact.as_dict(), "message_id": "a"*32, "text": "direct"}))
                    try:
                        self.assertIsNone(await conn.receive())
                    except (OSError, ProtocolError):
                        pass
                finally:
                    await conn.close()
                with self.assertRaises(ProtocolError):
                    await a.manager.send(b.identity.node_id, "no fallback")
                self.assertEqual(b.history.received_metadata(), [])
            finally:
                await pilot.stop()
