"""15-node tunnel pilot and actual inner TLS record observation at each relay."""
import argparse
import asyncio
import hashlib
import json
from pathlib import Path
import platform
import ssl
import struct
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from overlay.config import Config
from overlay.secure import SecureConfig
from overlay.tunnel import TunnelNode
from scripts.stage4_demo import SecurePilot, events
from scripts.stage2_demo import dump


class RelayCapture:
    def __init__(self):
        self.buffers = {}
        self.records = {}

    def __call__(self, node, route, direction, data):
        key = (node.identity.node_id, route.tunnel_id)
        buffer = self.buffers.setdefault((*key, direction), bytearray())
        buffer.extend(data)
        while len(buffer) >= 5:
            size = int.from_bytes(buffer[3:5], "big")
            if size > 18432 or buffer[0] not in (20, 21, 22, 23):
                raise ValueError("invalid observed TLS header")
            if len(buffer) < size + 5:
                break
            record = bytes(buffer[:size+5])
            del buffer[:size+5]
            self.records.setdefault(key, []).append((time.time_ns(), direction, record))

    def export(self, directory, relay, tunnel, markers):
        directory.mkdir(parents=True, exist_ok=True)
        records = self.records[(relay, tunnel)]
        raw = {}
        meta = []
        with (directory / "inner_tls.pcap").open("wb") as file:
            file.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 147))
            for timestamp, direction, record in records:
                sec, ns = divmod(timestamp, 1_000_000_000)
                file.write(struct.pack("<IIII", sec, ns//1000, len(record), len(record)))
                file.write(record)
                raw.setdefault(direction, bytearray()).extend(record)
                meta.append({"timestamp_ns": timestamp, "direction": direction,
                             "tls_content_type": record[0], "length": len(record)})
        for direction, data in raw.items():
            (directory / (direction + ".bin")).write_bytes(data)
        result = {"relay": relay, "tunnel_id": tunnel, "capture_kind": "actual inner TLS records observed inside forwarding relay; USER0, not native IP/TCP",
                  "records": len(records), "bytes": sum(len(x[2]) for x in records),
                  "directions": list(raw), "application_records": sum(r[2][0] == 23 for r in records),
                  "known_plaintext_markers_absent": all(m not in data for m in markers for data in raw.values()),
                  "records_metadata": meta}
        dump(directory / "verification.json", result)
        if not result["known_plaintext_markers_absent"] or len(raw) != 2 or not result["application_records"]:
            raise RuntimeError("relay capture evidence failed")
        return {k: v for k, v in result.items() if k != "records_metadata"}


class TunnelPilot(SecurePilot):
    def __init__(self, state, *, base_port=0, capture=None, heartbeat=1, ttl=120):
        super().__init__(state)
        self.base_port, self.capture, self.heartbeat, self.ttl = base_port, capture, heartbeat, ttl

    async def add(self, seed=None):
        i = len(self.nodes) + 1
        state = self.state / f"node{i}"
        self.ca.issue(state, "127.0.0.1")
        pins = () if seed is None else ((seed.contact.host, seed.contact.port, seed.identity.node_id),)
        config = SecureConfig(Config(f"node{i}", "127.0.0.1", self.base_port+i if self.base_port else 0,
                                    0, 5, 1, 65536, 64, 1000),
                              state, tuple((h, p) for h, p, _ in pins), bootstrap_pins=pins)
        node = TunnelNode(config, relay_observer=self.capture, heartbeat=self.heartbeat, ttl=self.ttl)
        self.nodes.append(node)
        await node.start()
        if seed:
            self.edges.append({"from": node.identity.node_id, "to": seed.identity.node_id})
        return node


async def wait_rebuilt(source, old, timeout=40):
    until = time.monotonic() + timeout
    while time.monotonic() < until:
        if source.manager.state == "ACTIVE" and source.manager.route.tunnel_id != old:
            return source.manager.route
        await asyncio.sleep(.1)
    raise RuntimeError("automatic rebuild timeout")


async def scenario(output, state, nodes=15, base_port=0):
    output = Path(output)
    capture = RelayCapture()
    pilot = TunnelPilot(state, base_port=base_port, capture=capture)
    try:
        for i in range(nodes):
            node = await pilot.add(pilot.nodes[0] if i else None)
            await node.join()
        for _ in range(2):
            for node in pilot.nodes:
                await node.refresh_once()
        source, dest = pilot.nodes[0], pilot.nodes[-1]
        dump(output / "topology.json", {"N": nodes, "bootstrap": "star", "bootstrap_edges": pilot.edges,
             "contacts": [n.contact.as_dict() for n in pilot.nodes]})
        text = "stage5-private-text-" + uuid.uuid4().hex + " Привет!"
        other = "stage5-after-relay-stop-" + uuid.uuid4().hex
        first = await source.manager.send(dest.identity.node_id, text)
        duplicate = await source.manager.send(dest.identity.node_id, text, first["message_id"])
        if not duplicate["duplicate"] or len(dest.history.received_metadata()) != 1:
            raise RuntimeError("duplicate was processed twice")
        route = first["route"]
        by_id = {n.identity.node_id: n for n in pilot.nodes}
        if len(set(route)) != 4 or route[0] != source.identity.node_id or route[-1] != dest.identity.node_id:
            raise RuntimeError("incorrect route")
        original = first["tunnel_id"]
        before = time.time()
        timer = time.perf_counter()
        victim = by_id[route[1]]
        await victim.stop()
        replacement = await wait_rebuilt(source, original)
        recovery_ms = (time.perf_counter() - timer) * 1000
        after = await source.manager.send(dest.identity.node_id, other)
        if victim.identity.node_id in replacement.ids or after["tunnel_id"] == original:
            raise RuntimeError("dead relay reused")
        if len(dest.history.received_metadata()) != 2:
            raise RuntimeError("incorrect receiver history")
        dump(output / "receiver_history.json", dest.history.received_metadata())
        dump(output / "delivery.json", {"first": first, "duplicate": duplicate, "after_failure": after})
        dump(output / "failure.json", {"stopped_node": victim.identity.node_id, "stopped_port": victim.contact.port,
             "failure_timestamp": before, "recovery_timestamp": time.time(),
             "recovery_ms": recovery_ms, "old_tunnel": original, "new_tunnel": replacement.tunnel_id,
             "old_route": route, "new_route": replacement.ids, "automatic_idle_rebuild": True})
        markers = [text.encode(), other.encode(), b"stage5-private-text-", b"stage5-after-relay-stop-", b'"text":']
        evidence = []
        for tunnel, ids in ((original, route), (after["tunnel_id"], after["route"])):
            for relay in ids[1:-1]:
                n = by_id[relay]
                forwards = [e for e in events(n, "tunnel_forward") if e["tunnel_id"] == tunnel]
                confirmations = [e for e in events(n, "tunnel_hop_confirmed") if e["tunnel_id"] == tunnel]
                if not confirmations or {e["direction"] for e in forwards} != {"client_to_server", "server_to_client"}:
                    raise RuntimeError("missing actual relay forwarding evidence")
                result = capture.export(output / "captures" / tunnel / n.c.name, relay, tunnel, markers)
                result["actual_forward_events"] = len(forwards)
                result["listen_port"] = n.contact.port
                evidence.append(result)
        states = events(source, "tunnel_state")
        if not {"BUILDING", "ACTIVE", "DEGRADED", "CLOSING", "DEAD"} <= {e["state"] for e in states}:
            raise RuntimeError("missing state transitions")
        dump(output / "fsm.json", states)
        summary = {"nodes": nodes, "relays_per_route": 2, "one_active_outgoing_tunnel": True,
                   "end_to_end_tls": "TLSv1.3", "delivery_before": first["delivered"],
                   "duplicate_rejected_for_processing": duplicate["duplicate"], "delivery_after": after["delivered"],
                   "unique_received": len(dest.history.received_metadata()), "recovery_ms": recovery_ms,
                   "automatic_idle_rebuild": True, "direct_fallback": False, "relay_captures": evidence}
        return summary
    finally:
        await pilot.stop()
        pilot.export(output)


async def main(args):
    run_id = time.strftime("%Y%m%d_%H%M%S") + "_" + uuid.uuid4().hex[:6]
    output = Path(args.output) if args.output else ROOT / "results" / f"stage5_run_{run_id}"
    output.mkdir(parents=True, exist_ok=False)
    dump(output / "manifest.json", {"run_id": run_id, "platform": platform.platform(),
         "python": platform.python_version(), "openssl": ssl.OPENSSL_VERSION, "N": args.nodes,
         "k": 3, "ALPHA": 3, "R": 3, "relays": 2, "base_port": args.base_port,
         "heartbeat_seconds": 1, "ttl_seconds": 120, "capture": "inside relay, actual inner TLS records"})
    result = await scenario(output, ROOT / "state" / "stage5" / run_id, args.nodes, args.base_port)
    dump(output / "summary.json", result)
    print(json.dumps({k: v for k, v in result.items() if k != "relay_captures"}, ensure_ascii=False))
    print("STAGE 5 PILOT OK:", output)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--output", help="new directory for public evidence")
    p.add_argument("--nodes", type=int, default=15, choices=range(5, 16))
    p.add_argument("--base-port", type=int, default=0, help="fixed lab port base for optional native capture")
    a = p.parse_args()
    if a.base_port and not 1024 <= a.base_port <= 65535-a.nodes:
        p.error("invalid base port")
    asyncio.run(main(a))
