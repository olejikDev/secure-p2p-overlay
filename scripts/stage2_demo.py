"""Reproducible pilot of independent logical nodes over actual TCP sockets."""
import argparse
import asyncio
import csv
import json
import logging
from pathlib import Path
import platform
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from overlay.config import Config
from overlay.discovery import DiscoveryConfig, DiscoveryNode


def dump(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


class Pilot:
    def __init__(self, scheme, count, state_dir, timeout=1.0, refresh_interval=30.0):
        self.scheme, self.count = scheme, count
        self.state_dir = Path(state_dir)
        self.timeout, self.refresh_interval = timeout, refresh_interval
        self.nodes = []
        self.edges = []

    async def start(self):
        for i in range(self.count):
            peers = () if i == 0 else (
                self.nodes[0 if self.scheme == "star" else i - 1].contact,
            )
            addresses = tuple((p.host, p.port) for p in peers)
            config = DiscoveryConfig(
                Config(f"node{i+1}", "127.0.0.1", 0, 0, self.timeout, 1, 65536, 64, 1000),
                self.state_dir / f"node{i+1}", addresses, refresh_interval=self.refresh_interval,
            )
            node = DiscoveryNode(config)
            self.nodes.append(node)
            await node.start()
            self.edges.extend({"from": node.identity.node_id, "to": p.node_id} for p in peers)
            await node.join()
        if self.scheme == "ring":
            # Join in a chain; close the cycle explicitly after the final start.
            first, last = self.nodes[0], self.nodes[-1]
            await first.join([(last.contact.host, last.contact.port)])
            self.edges.append({"from": first.identity.node_id, "to": last.identity.node_id})
        # Pilot warm-up: each node uses only its own routing table.
        for _ in range(2):
            for node in self.nodes:
                await node.refresh_once()

    async def stop(self):
        await asyncio.gather(*(n.stop() for n in self.nodes if n.server is not None))

    def tables(self):
        return [n.export() for n in self.nodes if n.server is not None]

    async def unknown_searches(self, minimum=3):
        traces = []
        # The orchestrator knows all IDs only for selecting test targets.
        # No node receives the complete set of contacts.
        for source in self.nodes:
            if source.server is None:
                continue
            for target in self.nodes:
                if target.server is None or source is target or source.routing.contains(target.identity.node_id):
                    continue
                trace = await source.lookup_node(target.identity.node_id)
                record = trace.as_dict()
                record["intermediate"] = any(
                    peer != trace.target for iteration in trace.iterations for peer in iteration["queried"]
                )
                traces.append(record)
                if sum(t["success"] and t["intermediate"] and not t["initial_known"] for t in traces) >= minimum:
                    return traces
        return traces


async def scenario(scheme, count, output, state):
    pilot = Pilot(scheme, count, state / scheme)
    folder = output / scheme
    folder.mkdir()
    t0 = time.perf_counter()
    try:
        await pilot.start()
        elapsed = (time.perf_counter() - t0) * 1000
        dump(folder / "configuration.json", {
            "scheme": scheme, "N": count, "k": 3, "ALPHA": 3,
            "timeout_seconds": pilot.timeout, "refresh_interval_seconds": pilot.refresh_interval,
            "bootstrap_edges": pilot.edges, "startup_order": [n.contact.as_dict() for n in pilot.nodes],
        })
        dump(folder / "routing_before.json", pilot.tables())
        traces = await pilot.unknown_searches()
        dump(folder / "lookup.json", traces)
        seed = pilot.nodes[0]
        await seed.stop()
        after = await pilot.unknown_searches(minimum=1)
        # If all currently known targets are covered, still verify a search
        # of an online peer without the bootstrap node.
        if not any(t["success"] for t in after):
            for a in pilot.nodes[1:]:
                for b in pilot.nodes[1:]:
                    if a is b:
                        continue
                    trace = await a.lookup_node(b.identity.node_id)
                    after.append(trace.as_dict())
                    if trace.result:
                        break
                if any(t["success"] for t in after):
                    break
        dump(folder / "after_seed_stop.json", {"stopped": seed.identity.node_id, "lookups": after})
        dump(folder / "routing_after.json", pilot.tables())
        success = sum(t["success"] and t["intermediate"] and not t["initial_known"] for t in traces)
        status = {"scheme": scheme, "nodes": count, "startup_warmup_ms": elapsed,
                  "lookup_attempts": len(traces), "unknown_multihop_successes": success,
                  "seed_offline_success": any(t["success"] for t in after)}
        if success < 3 or not status["seed_offline_success"]:
            raise RuntimeError(f"Pilot criteria not met: {status}; raw traces retained")
        return status
    finally:
        await pilot.stop()
        logs = folder / "events"
        logs.mkdir(exist_ok=True)
        for node in pilot.nodes:
            if node.events_path.exists():
                (logs / f"{node.c.name}.jsonl").write_text(node.events_path.read_text(encoding="utf-8"), encoding="utf-8")


async def run(args):
    run_id = time.strftime("%Y%m%d_%H%M%S") + "_" + uuid.uuid4().hex[:6]
    output = Path(args.output) if args.output else ROOT / "results" / f"stage2_run_{run_id}"
    output.mkdir(parents=True, exist_ok=False)
    state = ROOT / "state" / "stage2" / run_id
    dump(output / "manifest.json", {"stage": 2, "run_id": run_id, "platform": platform.platform(),
        "python": platform.python_version(), "time_base": "time.perf_counter for durations; Unix time for events",
        "identity_generation": "OS random; persisted independently per logical node",
        "N": args.nodes, "k": 3, "ALPHA": 3, "schemes": args.scheme})
    rows = []
    for scheme in args.scheme:
        result = await scenario(scheme, args.nodes, output, state)
        rows.append(result)
        print(json.dumps(result, ensure_ascii=False), flush=True)
    dump(output / "summary.json", rows)
    with (output / "summary.csv").open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    print(f"STAGE 2 PILOT OK: {output}")


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--nodes", type=int, default=15, choices=range(5, 16))
    p.add_argument("--scheme", nargs="+", choices=["star", "ring"], default=["star", "ring"])
    p.add_argument("--output", help="new directory for public evidence; keys stay in state/")
    a = p.parse_args()
    logging.basicConfig(level=logging.WARNING)
    asyncio.run(run(a))
