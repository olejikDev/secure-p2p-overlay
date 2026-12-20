"""Secure DHT pilot, replay evidence, and actual TLS wire capture."""
import argparse
import asyncio
import json
from pathlib import Path
import platform
import ssl
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from overlay.config import Config
from overlay.pki import Authority
from overlay.protocol import Frame, Type, ProtocolError
from overlay.records import NodeRecord
from overlay.secure import SecureConfig, SecureNode
from overlay.wire_capture import WireProxy
from scripts.stage2_demo import dump

TLS_ERRORS = (OSError, TimeoutError, ValueError)


def events(node, kind):
    return [e for line in node.events_path.read_text(encoding="utf-8").splitlines()
            if (e := json.loads(line))["event"] == kind]


class SecurePilot:
    def __init__(self, state):
        self.state = Path(state)
        self.ca = Authority.load_or_create(self.state / "authority")
        self.nodes = []
        self.edges = []

    async def add(self, seed=None):
        i = len(self.nodes) + 1
        state = self.state / f"node{i}"
        self.ca.issue(state, "127.0.0.1")
        pins = () if seed is None else ((seed.contact.host, seed.contact.port, seed.identity.node_id),)
        config = SecureConfig(Config(f"node{i}", "127.0.0.1", 0, 0, 5, 1, 65536, 64, 1000),
                              state, tuple((h, p) for h, p, _ in pins), bootstrap_pins=pins)
        node = SecureNode(config)
        self.nodes.append(node)
        await node.start()
        if seed:
            self.edges.append({"from": node.identity.node_id, "to": seed.identity.node_id})
        return node

    async def stop(self):
        await asyncio.gather(*(n.stop() for n in self.nodes if n.server is not None))

    def export(self, folder):
        logs, certs = folder / "events", folder / "certificates"
        logs.mkdir(exist_ok=True)
        certs.mkdir(exist_ok=True)
        (certs / "ca.crt").write_bytes((self.ca.path / "ca.crt").read_bytes())
        for node in self.nodes:
            if node.events_path.exists():
                (logs / f"{node.c.name}.jsonl").write_text(node.events_path.read_text(encoding="utf-8"), encoding="utf-8")
            (certs / f"{node.c.name}.crt").write_bytes((node.state_dir / "node.crt").read_bytes())


async def dht(output, state, count):
    folder = output / "secure_dht"
    folder.mkdir()
    pilot = SecurePilot(state / "dht")
    try:
        for i in range(count):
            node = await pilot.add(pilot.nodes[0] if i else None)
            await node.join()
        for _ in range(2):
            for node in pilot.nodes:
                await node.refresh_once()
        dump(folder / "configuration.json", {"N": count, "k": 3, "ALPHA": 3, "R": 3,
             "bootstrap_scheme": "star", "bootstrap_edges": pilot.edges, "tls_min": "TLSv1.3",
             "tls_max": "TLSv1.3", "verify_mode": "CERT_REQUIRED", "client_check_hostname": True,
             "server_num_tickets": 0, "timeout_seconds": 5})
        dump(folder / "routing_before.json", [n.export() for n in pilot.nodes])
        owner = pilot.nodes[0]
        record, result = await owner.publish_own_record(auto_republish=False)
        dump(folder / "store.json", result.as_dict())
        holders = [n for n in pilot.nodes if n.records.get(record.key) == record]
        if not result.success or len(holders) != 3:
            raise RuntimeError("secure replication did not create three holders")
        reader = next(n for n in reversed(pilot.nodes) if n not in holders and n is not owner)
        before = await reader.lookup_value(record.key)
        dump(folder / "find_before.json", before.as_dict())
        victim = next(n for n in holders if n is not owner)
        await victim.stop()
        after = await reader.lookup_value(record.key)
        dump(folder / "find_after_failure.json", {"stopped_holder": victim.identity.node_id, **after.as_dict()})
        if before.record != record.as_dict() or after.record != record.as_dict():
            raise RuntimeError("secure read before/after holder failure did not succeed")
        if not any(r.get("found") for iteration in after.iterations for r in iteration["responses"]):
            raise RuntimeError("post-failure lookup did not obtain a live RPC result")
        all_events = [e for n in pilot.nodes for e in events(n, "tls_handshake")]
        types = {e["rpc"] for n in pilot.nodes for e in events(n, "rpc_received")}
        required = {"PING", "FIND_NODE_REQUEST", "STORE_REQUEST", "FIND_VALUE_REQUEST"}
        if not required <= types or not all_events or not all(
            e["version"] == "TLSv1.3" and not e["resumed"] and not e["early_data"] for e in all_events
        ):
            raise RuntimeError("secure RPC/handshake evidence incomplete")
        return {"nodes": count, "scheme": "star", "tls_version": "TLSv1.3",
                "handshake_events": len(all_events), "unique_sessions": len({e["session_id"] for e in all_events}),
                "mutual_authentication": True, "early_data": False, "plaintext_fallback": False,
                "rpc_types": sorted(required), "replicas": len(holders), "store_acks": result.as_dict()["ack_count"],
                "read_before_failure": True, "read_after_failure": True}
    finally:
        await pilot.stop()
        pilot.export(folder)


async def close_rejected(conn):
    try:
        data = await conn.receive()
        if data is not None:
            raise RuntimeError("rejected operation unexpectedly returned application response")
    except TimeoutError as exc:
        raise RuntimeError("timed out waiting for rejection") from exc
    except (OSError, ProtocolError):
        pass
    finally:
        await conn.close()


async def security(output, state, capture_port=0):
    folder = output / "security"
    folder.mkdir()
    pilot = SecurePilot(state / "security")
    proxies = []
    try:
        a, b, c = await pilot.add(), await pilot.add(), await pilot.add()
        original_dial = a.dial_tls

        async def route(listen_port=0, **kwargs):
            p = WireProxy(b.contact.host, b.contact.port, **kwargs)
            proxies.append(p)
            port = await p.start(listen_port)

            async def through(host, target_port):
                if target_port != b.contact.port:
                    raise RuntimeError("unexpected capture target")
                return await original_dial(host, port)

            a.dial_tls = through
            return p

        async def session():
            return await a.open_rpc_connection(b.contact.host, b.contact.port, b.contact)

        def make_frame(record, sender=None):
            return Frame.make(Type.STORE_REQUEST, {"sender": (sender or a).contact.as_dict(),
                              "key": record.key, "record": record.as_dict()})

        capture = await route(capture_port)
        record = NodeRecord.create(a.identity, ((a.contact.host, a.contact.port),), 1)
        frame = make_frame(record)
        conn = await session()
        old_id = conn.session_id
        protected = conn.envelope(frame)
        await conn.wire.send(protected)
        if not (await conn.receive()).object()["accepted"]:
            raise RuntimeError("positive STORE failed")
        await conn.wire.send(protected)
        await close_rejected(conn)
        conn = await session()
        if conn.session_id == old_id:
            raise RuntimeError("session IDs repeated")
        await conn.wire.send(protected)
        await close_rejected(conn)
        conn = await session()
        await conn.send(frame)
        await close_rejected(conn)
        if len(events(b, "store_received")) != 1:
            raise RuntimeError("replay caused duplicate STORE action")
        _, retrieved, _ = await a.find_value(b.contact, record.key)
        if retrieved != record:
            raise RuntimeError("secure lookup in capture failed")
        markers = [record.key.encode(), record.signature.encode(), b'"sequence_number":', b'"sender":']
        raw = capture.ciphertext()
        captured_count = len(capture.records)
        if not raw or any(marker in raw for marker in markers):
            raise RuntimeError("DHT plaintext found in TLS capture")
        capture.export(folder / "capture")
        dump(folder / "captured_record.json", record.as_dict())
        dump(folder / "capture" / "plaintext_check.json", {
            "bytes_observed": len(raw), "tls_records": captured_count,
            "marker_names": ["DHT key", "Ed25519 signature", "sequence_number JSON field", "sender JSON field"],
            "all_markers_absent": True,
            "capture_kind": "actual TLS wire records from TCP proxy, USER0 pcap; not OS packet headers"})
        # The next authenticated sender must not be able to claim another node.
        conn = await session()
        await conn.send(make_frame(record, sender=c))
        await close_rejected(conn)
        if not events(b, "identity_rejected"):
            raise RuntimeError("spoofed identity not rejected")
        try:
            await a.open_rpc_connection(b.contact.host, b.contact.port, c.contact)
        except ProtocolError:
            pass
        else:
            raise RuntimeError("wrong expected NodeID accepted")
        # Integrity and rollback of genuine DHT records remain enforced under TLS.
        record2 = NodeRecord.create(a.identity, ((a.contact.host, a.contact.port),), 2)
        accepted, _ = await a.store_rpc(b.contact, record2.key, record2)
        if not accepted:
            raise RuntimeError("second version not stored")
        forged, forged_reason = await a.store_rpc(b.contact, record2.key,
                {**record2.as_dict(), "signature": "00"*64})
        old, old_reason = await a.store_rpc(b.contact, record.key, record)
        if forged or old:
            raise RuntimeError("invalid signature or old version accepted")
        # Mutate a TLS ciphertext record only after the handshake has completed.
        tamper = await route()
        conn = await session()
        tamper.tamper_next_application = True
        record3 = NodeRecord.create(a.identity, ((a.contact.host, a.contact.port),), 3)
        await conn.send(make_frame(record3))
        await close_rejected(conn)
        if not tamper.tampered or b.records.get(record.key) != record2:
            raise RuntimeError("ciphertext mutation not blocked")
        # Mutate the handshake transcript in a separate connection.
        hello = await route(tamper_hello=True)
        try:
            await session()
        except TLS_ERRORS:
            pass
        else:
            raise RuntimeError("modified handshake accepted")
        if not hello.tampered:
            raise RuntimeError("handshake fault injection not applied")
        rejects = events(b, "secure_frame_rejected")
        if not any("counter" in e["error"] for e in rejects) or not any("session_id" in e["error"] for e in rejects):
            raise RuntimeError("replay rejection evidence incomplete")
        if not events(b, "replay_rejected"):
            raise RuntimeError("cross-session message-id dedup not recorded")
        return {"mutual_tls": True, "same_session_replay_rejected": True, "old_session_replay_rejected": True,
                "rewrapped_message_id_rejected": True, "wrong_nodeid_rejected": True,
                "claimed_identity_rejected": True, "invalid_signature_rejected": not forged,
                "invalid_signature_reason": forged_reason, "rollback_rejected": not old,
                "rollback_reason": old_reason, "ciphertext_tamper_rejected": True,
                "handshake_tamper_rejected": True, "wire_plaintext_markers_absent": True,
                "wire_capture_bytes": len(raw), "wire_capture_records": captured_count}
    finally:
        await asyncio.gather(*(p.stop() for p in proxies))
        await pilot.stop()
        pilot.export(folder)


async def main(args):
    run_id = time.strftime("%Y%m%d_%H%M%S") + "_" + uuid.uuid4().hex[:6]
    output = Path(args.output) if args.output else ROOT / "results" / f"stage4_run_{run_id}"
    output.mkdir(parents=True, exist_ok=False)
    state = ROOT / "state" / "stage4" / run_id
    dump(output / "manifest.json", {"stage": 4, "run_id": run_id, "platform": platform.platform(),
         "python": platform.python_version(), "openssl": ssl.OPENSSL_VERSION, "N": args.nodes,
         "k": 3, "ALPHA": 3, "R": 3, "bootstrap": "star", "tls": "1.3 only",
         "identity": "individual persisted Ed25519 keys, offline CA",
         "capture": "actual TLS records of controlled loopback proxy, LINKTYPE_USER0; no session secrets"})
    dht_result = await dht(output, state, args.nodes)
    security_result = await security(output, state, args.capture_port)
    dump(output / "summary.json", {"secure_dht": dht_result, "security": security_result})
    print(json.dumps(dht_result, ensure_ascii=False))
    print(json.dumps(security_result, ensure_ascii=False))
    print(f"STAGE 4 PILOT OK: {output}")


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--nodes", type=int, default=15, choices=range(5, 16))
    p.add_argument("--output", help="new directory for public evidence")
    p.add_argument("--capture-port", type=int, default=0, help="fixed loopback proxy port for optional native capture")
    a = p.parse_args()
    if a.capture_port and not 1024 <= a.capture_port <= 65535:
        p.error("invalid capture port")
    asyncio.run(main(a))
