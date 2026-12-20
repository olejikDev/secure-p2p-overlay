"""Stage 3 acceptance pilot over real TCP, with public reproducibility evidence."""
import argparse
import asyncio
import csv
import json
from pathlib import Path
import platform
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from overlay.config import Config
from overlay.records import NodeRecord
from overlay.routing import distance
from overlay.storage import StorageConfig, StorageNode
from scripts.stage2_demo import Pilot, dump


class StoragePilot(Pilot):
    def __init__(self, scheme, count, state_dir, republish_interval=60.0, cleanup_interval=15.0):
        super().__init__(scheme, count, state_dir, timeout=2.0)
        self.republish_interval, self.cleanup_interval = republish_interval, cleanup_interval

    async def start(self):
        for i in range(self.count):
            peers = () if i == 0 else (self.nodes[0 if self.scheme == "star" else i - 1].contact,)
            addresses = tuple((p.host, p.port) for p in peers)
            config = StorageConfig(
                Config(f"node{i+1}", "127.0.0.1", 0, 0, self.timeout, 1, 65536, 64, 1000),
                self.state_dir / f"node{i+1}", addresses, refresh_interval=self.refresh_interval,
                republish_interval=self.republish_interval, cleanup_interval=self.cleanup_interval)
            node = StorageNode(config)
            self.nodes.append(node)
            await node.start()
            self.edges.extend({"from": node.identity.node_id, "to": p.node_id} for p in peers)
            await node.join()
        if self.scheme == "ring":
            first, last = self.nodes[0], self.nodes[-1]
            await first.join([(last.contact.host, last.contact.port)])
            self.edges.append({"from": first.identity.node_id, "to": last.identity.node_id})
        for _ in range(2):
            for node in self.nodes:
                await node.refresh_once()


def artifacts(pilot, folder):
    events = folder / "events"
    events.mkdir(exist_ok=True)
    for node in pilot.nodes:
        if node.events_path.exists():
            (events / f"{node.c.name}.jsonl").write_text(
                node.events_path.read_text(encoding="utf-8"), encoding="utf-8")


async def replica_scenario(output, state, scheme, count):
    folder = output / "replication"
    folder.mkdir()
    pilot = StoragePilot(scheme, count, state / "replication")
    try:
        await pilot.start()
        dump(folder / "configuration.json", {"N": count, "k": 3, "ALPHA": 3, "R": 3, "TTL": 180,
             "republish_interval": 60, "scheme": scheme, "timeout_seconds": 2,
             "order": [n.contact.as_dict() for n in pilot.nodes], "bootstrap_edges": pilot.edges})
        dump(folder / "routing_before.json", pilot.tables())
        owner = pilot.nodes[0]
        record1, store1 = await owner.publish_own_record(auto_republish=False)
        dump(folder / "initial_store.json", store1.as_dict())
        dump(folder / "initial_record.json", record1.as_dict())
        # Only the external experiment orchestrator knows all NodeIDs. It
        # validates the distributed result, but never feeds a full list to nodes.
        true_nearest = sorted(pilot.nodes, key=lambda n: distance(n.identity.node_id, record1.key))[:3]
        expected = [n.identity.node_id for n in true_nearest]
        dump(folder / "oracle.json", {"key": record1.key, "expected_nearest": expected})
        if not store1.success or sum(a["accepted"] for a in store1.acknowledgements) != 3:
            raise RuntimeError("initial replica placement did not obtain three acknowledgements")
        if [c["node_id"] for c in store1.selected] != expected:
            raise RuntimeError("distributed nearest set does not match the test oracle")
        record, store = await owner.publish_own_record(auto_republish=False)
        dump(folder / "store.json", store.as_dict())
        dump(folder / "record.json", record.as_dict())
        if not store.success or sum(a["accepted"] for a in store.acknowledgements) != 3:
            raise RuntimeError("new version did not obtain three acknowledgements")
        holders = [n for n in pilot.nodes if n.identity.node_id in [c["node_id"] for c in store.selected]]
        if [c["node_id"] for c in store.selected] != expected:
            raise RuntimeError("updated placement does not match the test oracle")
        snapshots = folder / "holders_before"
        snapshots.mkdir()
        for holder in holders:
            local = holder.records.get(record.key)
            if local != record:
                raise RuntimeError("holder lacks the expected record")
            dump(snapshots / f"{holder.c.name}.json",
                 {"holder": holder.contact.as_dict(), "record": local.as_dict()})
        # Test both rejected requests through TCP, not just local validation.
        victim = next(n for n in holders if n is not owner)
        forged = {**record.as_dict(), "signature": "00" * 64}
        bad, bad_reason = await owner.store_rpc(victim.contact, record.key, forged)
        old, old_reason = await owner.store_rpc(victim.contact, record.key, record1)
        dump(folder / "negative_rpc.json", {"tampered_accepted": bad, "tampered_reason": bad_reason,
             "rollback_accepted": old, "rollback_reason": old_reason,
             "stored_sequence": victim.records.get(record.key).sequence_number})
        if bad or old or victim.records.get(record.key) != record:
            raise RuntimeError("invalid STORE changed replica state")
        reader = next(n for n in reversed(pilot.nodes) if n not in holders and n is not owner)
        before = await reader.lookup_value(record.key)
        dump(folder / "lookup_before.json", before.as_dict())
        if before.record != record.as_dict() or reader.records.get(record.key) is not None:
            raise RuntimeError("non-holder read failed or became an unintended replica")
        stopped_id = victim.identity.node_id
        await victim.stop()
        after = await reader.lookup_value(record.key)
        dump(folder / "lookup_after_failure.json",
             {"stopped_holder": stopped_id, "reader": reader.identity.node_id, **after.as_dict()})
        if after.record != record.as_dict() or not any(
            reply.get("found") and reply["peer"] != stopped_id
            for iteration in after.iterations for reply in iteration["responses"]
        ):
            raise RuntimeError("post-failure lookup failed to obtain a live replica over TCP")
        return {"scheme": scheme, "nodes": count, "selected_replicas": len(holders),
                "acks": sum(a["accepted"] for a in store.acknowledgements), "nearest_oracle_match": True,
                "signature_rejected": not bad, "rollback_rejected": not old,
                "read_before_failure": before.record is not None, "read_after_failure": after.record is not None,
                "lookup_before_rpc": before.rpc_count, "lookup_after_rpc": after.rpc_count,
                "lookup_before_ms": before.duration_ms, "lookup_after_ms": after.duration_ms}
    finally:
        await pilot.stop()
        artifacts(pilot, folder)


async def lifecycle_scenario(output, state):
    folder = output / "lifecycle"
    folder.mkdir()
    # Accelerated maintenance test only: signed TTL remains 180 s. Cleanup is
    # tested with an explicitly controlled storage-time source, not a forged TTL.
    pilot = StoragePilot("ring", 3, state / "lifecycle", republish_interval=1.0, cleanup_interval=.25)
    try:
        await pilot.start()
        owner, replica = pilot.nodes[:2]
        first, stored = await owner.publish_own_record()
        if not stored.success:
            raise RuntimeError("lifecycle publication failed")
        async def wait_republish():
            while True:
                current = replica.records.get(first.key)
                events = [json.loads(line) for line in owner.events_path.read_text(encoding="utf-8").splitlines()]
                completed = [e for e in events if e["event"] == "publish"
                             and e["success"] and e["ack_count"] >= 2]
                if current is not None and current.sequence_number > first.sequence_number:
                    for event in completed:
                        if first.sequence_number < event["sequence_number"] <= current.sequence_number:
                            return current, event["ack_count"], event["sequence_number"]
                await asyncio.sleep(.1)
        latest, republish_acks, confirmed_sequence = await asyncio.wait_for(wait_republish(), 30)
        task = owner._republish_task
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        owner._republish_task = None
        # Refresh the final observed value before moving this store's clock.
        latest = replica.records.get(first.key)
        if latest is None:
            raise RuntimeError("republished record absent")
        replica.records.clock = lambda: latest.expires_at
        async def wait_cleanup():
            while first.key in replica.records.entries:
                await asyncio.sleep(.1)
        await asyncio.wait_for(wait_cleanup(), 10)
        watermark = replica.records.watermarks[first.key]
        result = {"test_profile": "accelerated maintenance; controlled local storage clock",
                  "record_ttl_seconds": 180, "republish_interval_seconds": 1.0, "cleanup_interval_seconds": .25,
                  "first_sequence": first.sequence_number, "republished_sequence": latest.sequence_number,
                  "republished": latest.sequence_number > first.sequence_number, "republish_ack_count": republish_acks, "confirmed_republish_sequence": confirmed_sequence,
                  "simulated_storage_unix_time": latest.expires_at,
                  "expired_record_removed": first.key not in replica.records.entries,
                  "watermark_retained": watermark["sequence_number"] == latest.sequence_number}
        dump(folder / "lifecycle.json", result)
        if not all(result[key] for key in ("republished", "expired_record_removed", "watermark_retained")):
            raise RuntimeError("maintenance checks failed")
        return result
    finally:
        await pilot.stop()
        artifacts(pilot, folder)


async def main(args):
    run_id = time.strftime("%Y%m%d_%H%M%S") + "_" + uuid.uuid4().hex[:6]
    output = Path(args.output) if args.output else ROOT / "results" / f"stage3_run_{run_id}"
    output.mkdir(parents=True, exist_ok=False)
    state = ROOT / "state" / "stage3" / run_id
    dump(output / "manifest.json", {"stage": 3, "run_id": run_id, "platform": platform.platform(),
         "python": platform.python_version(), "N": args.nodes, "k": 3, "ALPHA": 3, "R": 3,
         "ttl_seconds": 180, "republish_interval_seconds": 60, "scheme": args.scheme,
         "identity_generation": "OS random; persisted independently",
         "time_base": "monotonic perf_counter for durations, Unix time for record validity",
         "lifecycle_profile": "separate 3-node accelerated timer test; controlled storage clock for TTL"})
    result = await replica_scenario(output, state, args.scheme, args.nodes)
    lifecycle = await lifecycle_scenario(output, state)
    dump(output / "summary.json", {"replication": result, "lifecycle": lifecycle})
    with (output / "summary.csv").open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=list(result))
        writer.writeheader()
        writer.writerow(result)
    print(json.dumps(result, ensure_ascii=False))
    print(json.dumps(lifecycle, ensure_ascii=False))
    print(f"STAGE 3 PILOT OK: {output}")


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--nodes", type=int, default=15, choices=range(5, 16))
    p.add_argument("--scheme", choices=["ring", "star"], default="ring")
    p.add_argument("--output", help="new directory for public evidence; no keys included")
    asyncio.run(main(p.parse_args()))
