import asyncio
from dataclasses import replace
import json
from pathlib import Path
import ssl
import tempfile
import unittest

from overlay.config import Config
from overlay.pki import Authority
from overlay.protocol import Frame, Type, ProtocolError
from overlay.records import NodeRecord
from overlay.secure import SecureConfig, SecureNode, SESSION_HEADER
from overlay.wire_capture import WireProxy

TLS_ERRORS = (OSError, TimeoutError, ValueError)


def events(node, kind):
    return [e for line in node.events_path.read_text(encoding="utf-8").splitlines()
            if (e := json.loads(line))["event"] == kind]


class SecureTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.authority = Authority.load_or_create(self.root / "ca")
        self.nodes = []
        self.proxies = []
        # Negative TLS handshake tests intentionally trigger asyncio's server
        # transport errors. Keep the diagnostic, without full expected traces.
        self.loop = asyncio.get_running_loop()
        self.previous_handler = self.loop.get_exception_handler()
        def report(loop, context):
            if (context.get("message") == "Error on transport creation for incoming connection"
                    and isinstance(context.get("exception"), (ssl.SSLError, ConnectionResetError, TimeoutError))):
                print("TLS NEGATIVE:", type(context["exception"]).__name__, str(context["exception"]), flush=True)
            elif self.previous_handler is not None:
                self.previous_handler(loop, context)
            else:
                loop.default_exception_handler(context)
        self.loop.set_exception_handler(report)

    async def asyncTearDown(self):
        try:
            await asyncio.gather(*(p.stop() for p in self.proxies))
            await asyncio.gather(*(n.stop() for n in self.nodes if n.server is not None))
        finally:
            self.loop.set_exception_handler(self.previous_handler)
            self.tmp.cleanup()

    async def node(self, authority=None, bootstrap=()):
        i = len(self.nodes)
        state = self.root / f"node{i}"
        (authority or self.authority).issue(state, "127.0.0.1")
        pins = tuple((n.contact.host, n.contact.port, n.identity.node_id) for n in bootstrap)
        config = SecureConfig(Config(str(i), "127.0.0.1", 0, 0, 5, 1, 65536, 64, 1000),
                              state, tuple((h, p) for h, p, _ in pins), bootstrap_pins=pins)
        n = SecureNode(config)
        self.nodes.append(n)
        await n.start()
        return n

    async def connect(self, source, *nodes):
        for peer in nodes:
            await source.ping(peer.contact.host, peer.contact.port, expected=peer.contact)

    def record(self, owner, seq=1):
        return NodeRecord.create(owner.identity, ((owner.contact.host, owner.contact.port),), seq)

    def store_frame(self, owner, record, claimed=None):
        sender = claimed or owner
        return Frame.make(Type.STORE_REQUEST, {"sender": sender.contact.as_dict(),
                          "key": record.key, "record": record.as_dict()})

    async def session(self, a, b):
        return await a.open_rpc_connection(b.contact.host, b.contact.port, b.contact)

    async def proxy(self, a, b, **kwargs):
        proxy = WireProxy(b.contact.host, b.contact.port, **kwargs)
        self.proxies.append(proxy)
        port = await proxy.start()
        dial = a.dial_tls

        async def through_proxy(host, original_port):
            self.assertEqual(original_port, b.contact.port)
            return await dial(host, port)

        a.dial_tls = through_proxy
        return proxy

    async def assert_closed(self, conn):
        try:
            self.assertIsNone(await conn.receive())
        except TimeoutError:
            self.fail("peer did not close rejected connection before timeout")
        except (OSError, ProtocolError):
            pass

    async def test_mutual_tls13_and_bootstrap_pin(self):
        b = await self.node()
        a = await self.node(bootstrap=(b,))
        await a.join()
        self.assertTrue(a.routing.contains(b.identity.node_id))
        self.assertTrue(b.routing.contains(a.identity.node_id))
        self.assertEqual(a.server_context.minimum_version, ssl.TLSVersion.TLSv1_3)
        self.assertEqual(a.server_context.maximum_version, ssl.TLSVersion.TLSv1_3)
        self.assertEqual(a.server_context.verify_mode, ssl.CERT_REQUIRED)
        self.assertEqual(a.server_context.num_tickets, 0)
        self.assertTrue(a.client_context.check_hostname)
        self.assertTrue(all(e["version"] == "TLSv1.3" and not e["resumed"] and not e["early_data"]
                            for node in (a, b) for e in events(node, "tls_handshake")))
        self.assertTrue(events(a, "tls_handshake"))
        self.assertTrue(events(b, "tls_handshake"))

    async def test_missing_pin_and_wrong_expected_nodeid(self):
        a, b, c = await self.node(), await self.node(), await self.node()
        with self.assertRaisesRegex(ProtocolError, "no trusted NodeID pin"):
            await a.ping(b.contact.host, b.contact.port)
        with self.assertRaisesRegex(ProtocolError, "expected NodeID"):
            await a.ping(b.contact.host, b.contact.port, expected=c.contact)
        self.assertEqual(events(b, "rpc_received"), [])

    async def test_untrusted_certificate_and_missing_client_certificate(self):
        a = await self.node()
        foreign = Authority.load_or_create(self.root / "foreign_ca")
        b = await self.node(authority=foreign)
        with self.assertRaises(TLS_ERRORS):
            await a.ping(b.contact.host, b.contact.port, expected=b.contact)
        c = await self.node()
        client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        client.minimum_version = client.maximum_version = ssl.TLSVersion.TLSv1_3
        client.load_verify_locations(cafile=str(c.state_dir / "ca.crt"))
        try:
            r, w = await asyncio.wait_for(asyncio.open_connection(c.contact.host, c.contact.port,
                ssl=client, server_hostname=c.contact.host), 5)
            try:
                self.assertEqual(await asyncio.wait_for(r.read(1), 5), b"")
            finally:
                w.close()
                try:
                    await w.wait_closed()
                except OSError:
                    pass
        except TLS_ERRORS:
            pass
        self.assertEqual(events(b, "rpc_received"), [])
        self.assertEqual(events(c, "rpc_received"), [])

    async def test_plaintext_and_tls12_rejected(self):
        a, b = await self.node(), await self.node()
        r, w = await asyncio.open_connection(b.contact.host, b.contact.port)
        try:
            w.write(Frame.make(Type.PING, {"sender": a.contact.as_dict(), "probe": False}).encode())
            await w.drain()
            try:
                self.assertEqual(await asyncio.wait_for(r.read(1), 5), b"")
            except OSError:
                pass
        finally:
            w.close()
            try:
                await w.wait_closed()
            except OSError:
                pass
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_verify_locations(cafile=str(a.state_dir / "ca.crt"))
        ctx.load_cert_chain(str(a.state_dir / "node.crt"), str(a.state_dir / "tls.key"))
        with self.assertRaises(TLS_ERRORS):
            await asyncio.wait_for(asyncio.open_connection(b.contact.host, b.contact.port,
                ssl=ctx, server_hostname=b.contact.host), 5)
        self.assertEqual(events(b, "rpc_received"), [])

    async def test_certificate_identity_substitution_and_wrong_claim(self):
        a, b, c = await self.node(), await self.node(), await self.node()
        record = self.record(a)
        conn = await self.session(a, b)
        try:
            await conn.send(self.store_frame(a, record, claimed=c))
            await self.assert_closed(conn)
        finally:
            await conn.close()
        self.assertIsNone(b.records.get(record.key))
        self.assertTrue(events(b, "identity_rejected"))
        # Provisioned local certificate cannot silently replace persistent identity.
        (c.state_dir / "node.crt").write_bytes((a.state_dir / "node.crt").read_bytes())
        from overlay.secure import contexts
        with self.assertRaisesRegex(ValueError, "local certificate"):
            contexts(c.state_dir, c.identity.node_id)

    async def test_same_session_replay(self):
        a, b = await self.node(), await self.node()
        rec = self.record(a)
        conn = await self.session(a, b)
        try:
            protected = conn.envelope(self.store_frame(a, rec))
            await conn.wire.send(protected)
            self.assertTrue((await conn.receive()).object()["accepted"])
            await conn.wire.send(protected)
            await self.assert_closed(conn)
        finally:
            await conn.close()
        self.assertEqual(len(events(b, "store_received")), 1)
        self.assertTrue(any("counter" in e["error"] for e in events(b, "secure_frame_rejected")))

    async def test_cross_session_replay_and_rewrapped_id(self):
        a, b = await self.node(), await self.node()
        rec = self.record(a)
        frame = self.store_frame(a, rec)
        first = await self.session(a, b)
        old_id = first.session_id
        protected = first.envelope(frame)
        await first.wire.send(protected)
        self.assertTrue((await first.receive()).object()["accepted"])
        await first.close()
        second = await self.session(a, b)
        self.assertNotEqual(second.session_id, old_id)
        try:
            await second.wire.send(protected)
            await self.assert_closed(second)
        finally:
            await second.close()
        third = await self.session(a, b)
        try:
            await third.send(frame)
            await self.assert_closed(third)
        finally:
            await third.close()
        self.assertEqual(len(events(b, "store_received")), 1)
        self.assertTrue(any("session_id" in e["error"] for e in events(b, "secure_frame_rejected")))
        self.assertTrue(events(b, "replay_rejected"))

    async def test_persistent_replay_ledger_after_restart(self):
        a, b = await self.node(), await self.node()
        rec = self.record(a)
        frame = self.store_frame(a, rec)
        conn = await self.session(a, b)
        await conn.send(frame)
        self.assertTrue((await conn.receive()).object()["accepted"])
        await conn.close()
        config = b.config
        await b.stop()
        restarted = SecureNode(config)
        self.nodes.append(restarted)
        await restarted.start()
        conn = await self.session(a, restarted)
        try:
            await conn.send(frame)
            await self.assert_closed(conn)
        finally:
            await conn.close()
        self.assertEqual(len(events(restarted, "store_received")), 1)
        self.assertTrue(events(restarted, "replay_rejected"))

    async def test_secure_header_message_id_modified(self):
        a, b = await self.node(), await self.node()
        rec = self.record(a)
        conn = await self.session(a, b)
        try:
            protected = conn.envelope(self.store_frame(a, rec))
            altered = replace(protected, request_id=b"x" * 16)
            await conn.wire.send(altered)
            await self.assert_closed(conn)
        finally:
            await conn.close()
        self.assertIsNone(b.records.get(rec.key))
        self.assertTrue(any("message_id/header" in e["error"] for e in events(b, "secure_frame_rejected")))

    async def test_ciphertext_tamper_rejected_by_tls(self):
        a, b = await self.node(), await self.node()
        proxy = await self.proxy(a, b)
        rec = self.record(a)
        conn = await self.session(a, b)
        try:
            proxy.tamper_next_application = True
            await conn.send(self.store_frame(a, rec))
            await self.assert_closed(conn)
        finally:
            await conn.close()
        self.assertTrue(proxy.tampered)
        self.assertIsNone(b.records.get(rec.key))
        self.assertEqual(events(b, "store_received"), [])

    async def test_handshake_transcript_tamper_rejected(self):
        a, b = await self.node(), await self.node()
        proxy = await self.proxy(a, b, tamper_hello=True)
        with self.assertRaises(TLS_ERRORS):
            await self.session(a, b)
        self.assertTrue(proxy.tampered)
        self.assertEqual(events(b, "rpc_received"), [])

    async def test_tls_wire_contains_no_dht_plaintext(self):
        a, b = await self.node(), await self.node()
        proxy = await self.proxy(a, b)
        rec = self.record(a)
        accepted, _ = await a.store_rpc(b.contact, rec.key, rec)
        self.assertTrue(accepted)
        self.assertEqual(b.records.get(rec.key), rec)
        raw = proxy.ciphertext()
        self.assertGreater(len(raw), 0)
        for marker in (rec.signature.encode(), rec.key.encode(), b'"sequence_number":', b'"sender":'):
            self.assertNotIn(marker, raw)
        proxy.export(self.root / "capture")
        self.assertTrue((self.root / "capture" / "tls_wire.pcap").exists())

    async def test_secure_dht_full_regression(self):
        owner, b, c, reader = [await self.node() for _ in range(4)]
        await self.connect(owner, b, c, reader)
        await self.connect(reader, owner, b, c)
        rec, result = await owner.publish_own_record(auto_republish=False)
        self.assertTrue(result.success)
        self.assertEqual(sum(a["accepted"] for a in result.acknowledgements), 3)
        holders = [n for n in self.nodes if n.records.get(rec.key) == rec]
        reader = next(n for n in self.nodes if n not in holders)
        victim = next(n for n in holders if n is not owner)
        await victim.stop()
        self.assertEqual(await reader.get_record(rec.key), rec)
        types = {e["rpc"] for n in self.nodes for e in events(n, "rpc_received")}
        self.assertTrue({"PING", "FIND_NODE_REQUEST", "STORE_REQUEST", "FIND_VALUE_REQUEST"} <= types)
        self.assertTrue(all(events(n, "tls_handshake") for n in self.nodes))

    async def test_bad_signature_and_rollback_over_tls(self):
        a, b = await self.node(), await self.node()
        old, new = self.record(a, 1), self.record(a, 2)
        accepted, _ = await a.store_rpc(b.contact, new.key, new)
        self.assertTrue(accepted)
        accepted, reason = await a.store_rpc(b.contact, new.key, {**new.as_dict(), "signature": "00"*64})
        self.assertFalse(accepted)
        self.assertIn("signature", reason)
        accepted, reason = await a.store_rpc(b.contact, old.key, old)
        self.assertFalse(accepted)
        self.assertIn("rollback", reason)
        self.assertEqual(b.records.get(new.key), new)
