"""15-node secure scale pilot; the orchestrator never serves DHT referrals."""
import argparse
import asyncio
import csv
from dataclasses import replace
import json
from pathlib import Path
import platform
import random
import ssl
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from overlay.config import Config
from overlay.records import record_key
from overlay.routing import distance
from overlay.secure import SecureConfig
from overlay.tunnel import TunnelNode
from scripts.stage2_demo import dump
from scripts.stage4_demo import SecurePilot, events
from scripts.stage5_demo import wait_rebuilt


def load_profile(path):
    profile = json.loads(Path(path).read_text(encoding="utf-8"))
    if (profile["scheme"] not in ("star", "ring") or not 12 <= profile["nodes"] <= 15
            or (profile["k"], profile["alpha"], profile["replication_factor"]) != (3, 3, 3)
            or profile["control_lookups"] < 30 or profile["max_rounds"] < 2
            or profile["observation_window"] <= 0 or profile["min_lookup_success"] != .95
            or profile["max_contact_drift"] != .10):
        raise ValueError("invalid simplified scale profile")
    return profile


def bootstrap_indices(scheme, count):
    if scheme == "star":
        return [None] + [0] * (count - 1)
    if scheme == "ring":
        return [count - 1] + list(range(count - 1))
    raise ValueError("unknown bootstrap scheme")


def nondegenerate(tables, count):
    if len(tables) != count:
        raise ValueError("incomplete routing snapshot")
    seen = set()
    sizes = []
    for table in tables:
        nid = table["contact"]["node_id"]
        if nid in seen:
            raise ValueError("duplicate node")
        seen.add(nid)
        contacts = [c["node_id"] for entries in table["buckets"].values() for c in entries]
        if (nid in contacts or len(contacts) != len(set(contacts))
                or len(contacts) != table["total_contacts"]
                or any(len(entries) > 3 for entries in table["buckets"].values())):
            raise ValueError("invalid routing table")
        sizes.append(len(contacts))
    fraction = sum(s < count - 1 for s in sizes) / count
    return {"node_count": count, "contact_counts": sizes, "contact_total": sum(sizes),
            "fraction_nonfull": fraction, "threshold": .8, "passed": fraction >= .8}


def convergence_pass(previous, current, profile):
    drift = abs(current["contacts"]-previous["contacts"])/max(previous["contacts"], 1)
    ready = (previous["success_rate"] >= profile["min_lookup_success"]
             and current["success_rate"] >= profile["min_lookup_success"]
             and drift <= profile["max_contact_drift"]
             and current["ended_monotonic"] - previous["ended_monotonic"] >= profile["observation_window"])
    return ready, drift


def control_row(trace, before):
    row = trace.as_dict()
    queried = [p for iteration in row["iterations"] for p in iteration["queried"]]
    row["intermediate"] = any(p != row["target"] for p in queried)
    row["intermediate_replied"] = any(r.get("peer") != row["target"] and "error" not in r
                                      for i in row["iterations"] for r in i["responses"])
    row["contacts_before"] = before
    row["control_pass"] = (row["success"] and not row["initial_known"]
                           and row["target"] not in before and row["intermediate_replied"]
                           and row["iteration_count"] >= 2 and row["rpc_count"] >= 2)
    return row


class ScalePilot(SecurePilot):
    def __init__(self, state, profile):
        super().__init__(state)
        self.profile = profile

    async def start(self):
        p = self.profile
        # Allocate independent bound sockets first, before any join or DHT RPC.
        # The orchestrator supplies exactly one configured bootstrap pin, never
        # a directory. No addresses are changed after this initialization.
        for i in range(p["nodes"]):
            state = self.state / f"node{i+1}"
            self.ca.issue(state, "127.0.0.1")
            config = SecureConfig(Config(f"node{i+1}", "127.0.0.1", 0, 0,
                                  p["timeout"], 1, 65536, 64, 1000), state,
                                  k=p["k"], alpha=p["alpha"],
                                  replication_factor=p["replication_factor"],
                                  refresh_interval=p["refresh_interval"], record_ttl=p["record_ttl"],
                                  republish_interval=p["republish_interval"], cleanup_interval=p["cleanup_interval"])
            node = TunnelNode(config, heartbeat=p["heartbeat"], ttl=p["tunnel_ttl"])
            self.nodes.append(node)
            await node.start()
        self.node_configs = []
        for i, index in enumerate(bootstrap_indices(p["scheme"], p["nodes"])):
            node = self.nodes[i]
            contact = self.nodes[index].contact if index is not None else None
            pins = ((contact.host, contact.port, contact.node_id),) if contact else ()
            node.config = replace(node.config, bootstrap=tuple((h, port) for h, port, _ in pins),
                                  bootstrap_pins=pins)
            node.pins = {(h, port): nid for h, port, nid in pins}
            if contact:
                self.edges.append({"from": node.identity.node_id, "to": contact.node_id})
            self.node_configs.append({"name": node.c.name, "node_id": node.identity.node_id,
                       "host": node.contact.host, "port": node.contact.port,
                       "state_name": node.c.name, "bootstrap": [
                           {"host": h, "port": port, "node_id": nid} for h, port, nid in pins]})
        for node in self.nodes:
            await node.join()

    def online(self):
        return [n for n in self.nodes if n.server is not None]

    def tables(self):
        return [n.export() for n in self.online()]

    async def maintenance_round(self):
        for node in self.online():
            await node.refresh_once()


def pairs(nodes):
    # Round robin pairs by index. The test oracle gives only the target ID to
    # lookup_node; target endpoints are never supplied to a working node.
    for offset in range(1, len(nodes)):
        for i, source in enumerate(nodes):
            yield source, nodes[(i+offset) % len(nodes)]


async def converge(pilot, folder, t0):
    p, nodes = pilot.profile, pilot.nodes
    workload = [(n, nodes[(i + len(nodes)//2) % len(nodes)]) for i, n in enumerate(nodes)]
    dump(folder / "convergence_workload.json", [{"source": a.identity.node_id, "target": b.identity.node_id}
                                                for a,b in workload])
    rounds = []
    for number in range(1, p["max_rounds"]+1):
        await pilot.maintenance_round()
        if rounds:
            await asyncio.sleep(p["observation_window"])
        started = time.perf_counter()
        traces = [(await source.lookup_node(target.identity.node_id)).as_dict() for source, target in workload]
        end = time.perf_counter()
        row = {"round": number, "started_monotonic": started, "ended_monotonic": end,
               "elapsed_ms": (end-t0)*1000, "success_rate": sum(t["success"] for t in traces)/len(traces),
               "contacts": sum(len(n.routing.all_contacts()) for n in nodes), "lookups": traces}
        row["ready"], row["contact_drift"] = convergence_pass(rounds[-1], row, p) if rounds else (False, None)
        rounds.append(row)
        dump(folder / "convergence.json", rounds)
        if row["ready"]:
            return row["elapsed_ms"], rounds
    raise RuntimeError("operational convergence not reached; see convergence.json")


async def lookup_series(pilot, folder, *, order_seed=None):
    rows, skipped = [], []
    # The control list is fixed before the series, using the converged snapshot.
    ordered = list(pilot.nodes)
    if order_seed is not None:
        offset = random.Random(order_seed).randrange(len(ordered))
        ordered = ordered[offset:] + ordered[:offset]
    plan = [(a,b) for a,b in pairs(ordered) if not a.routing.contains(b.identity.node_id)]
    dump(folder / "control_workload.json", [{"source": a.identity.node_id,"target": b.identity.node_id}
                                             for a,b in plan])
    for source, target in plan:
        before = [c.node_id for c in source.routing.all_contacts()]
        if target.identity.node_id in before:
            skipped.append({"initiator": source.identity.node_id,"target": target.identity.node_id,
                            "reason": "learned during preceding lookup"})
            continue
        row = control_row(await source.lookup_node(target.identity.node_id), before)
        rows.append(row)
        if len(rows) == pilot.profile["control_lookups"]:
            break
    dump(folder / "lookup.json", rows)
    dump(folder / "control_skipped.json", skipped)
    with (folder / "lookup.csv").open("w", newline="", encoding="utf-8") as file:
        fields = ["lookup_id","initiator","target","initial_known","success","intermediate",
                  "intermediate_replied","rpc_count","iteration_count","duration_ms","termination","control_pass"]
        writer = csv.DictWriter(file, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)
    if len(rows) != pilot.profile["control_lookups"] or not all(r["control_pass"] for r in rows):
        raise RuntimeError("control search criterion failed; all attempted traces retained")
    return rows


async def seed_and_holder(pilot, folder):
    nodes, seed = pilot.nodes, pilot.nodes[0]
    # Preselect a record whose oracle-nearest replicas do not include seed.
    # This selection is only experiment setup; STORE uses ordinary DHT lookup.
    owner = next((node for node in nodes[1:] if seed not in sorted(
        nodes, key=lambda n: distance(n.identity.node_id, record_key(node.identity.node_id)))[:3]), None)
    if owner is None:
        raise RuntimeError("no test record with three non-seed nearest replicas")
    record, store = await owner.publish_own_record(auto_republish=False)
    holders = [n for n in nodes if n.records.get(record.key) == record]
    dump(folder / "store.json", {"owner": owner.identity.node_id, "record": record.as_dict(),
                                  "store": store.as_dict(), "holders": [h.identity.node_id for h in holders]})
    if not store.success or len(holders) != 3 or seed in holders or store.as_dict()["ack_count"] != 3:
        raise RuntimeError("three non-seed replicas not obtained")
    reader = next(n for n in reversed(nodes) if n not in holders and n is not seed and n is not owner)
    first = await reader.lookup_value(record.key)
    if first.record != record.as_dict():
        raise RuntimeError("baseline read failed")
    dump(folder / "find_before_failure.json", first.as_dict())
    timestamp = time.time()
    await seed.stop()
    # Perform ordinary lookup using only live routing contacts after seed stops.
    target = owner if owner is not reader else next(n for n in pilot.online() if n is not reader)
    trace = await reader.lookup_node(target.identity.node_id)
    value = await reader.lookup_value(record.key)
    seed_result = {"stopped_node": seed.identity.node_id, "failure_timestamp": timestamp,
                   "find_node": trace.as_dict(), "find_value": value.as_dict(),
                   "success": trace.result is not None and value.record == record.as_dict()
                     and any(r.get("found") and r["peer"] != seed.identity.node_id
                             for i in value.iterations for r in i["responses"])}
    dump(folder / "seed_failure.json", seed_result)
    if not seed_result["success"]:
        raise RuntimeError("DHT did not survive seed stop")
    holder = next(h for h in holders if h is not owner)
    timestamp = time.time()
    await holder.stop()
    after = await reader.lookup_value(record.key)
    holder_result = {"stopped_node": holder.identity.node_id, "failure_timestamp": timestamp,
                     "surviving_holders": [h.identity.node_id for h in holders if h is not holder],
                     "find_value": after.as_dict(),
                     "success": after.record == record.as_dict() and any(
                         r.get("found") and r["peer"] != holder.identity.node_id
                         for i in after.iterations for r in i["responses"])}
    dump(folder / "holder_failure.json", holder_result)
    if not holder_result["success"]:
        raise RuntimeError("no live replica after holder stop")
    return seed_result, holder_result


async def candidate_failure(pilot, folder):
    live = {n.identity.node_id:n for n in pilot.online()}
    # Choose a currently unknown target and an actually scheduled live,
    # non-target candidate in the initial lookup batch.
    selected = None
    for source,target in pairs(pilot.online()):
        if source.routing.contains(target.identity.node_id):
            continue
        batch = source.routing.closest(target.identity.node_id, source.config.k)
        eligible = [c for c in batch if c.node_id in live and c.node_id != target.identity.node_id]
        if len(eligible) >= 2:
            selected = source,target,live[eligible[0].node_id]
            break
    if selected is None:
        raise RuntimeError("no suitable live candidate for fault injection")
    source,target,victim = selected
    original = source.find_node
    fault = {}
    async def during_lookup(contact, target_id):
        # The lookup itself selects this contact. Stop the actual server
        # before this one scheduled network RPC; do not fabricate replies.
        if contact.node_id == victim.identity.node_id and not fault:
            fault.update({"timestamp": time.time(), "candidate": contact.as_dict()})
            await victim.stop()
        return await original(contact, target_id)
    before = [c.node_id for c in source.routing.all_contacts()]
    source.find_node = during_lookup
    try:
        row = control_row(await source.lookup_node(target.identity.node_id), before)
    finally:
        source.find_node = original
    result = {"injection": fault, "stopped_node": victim.identity.node_id, "lookup": row,
              "success": bool(fault) and row["control_pass"] and any(
                  e["peer"] == victim.identity.node_id for e in row["errors"])}
    dump(folder / "candidate_failure.json", result)
    if not result["success"]:
        raise RuntimeError("lookup did not survive the injected candidate failure")
    return result


async def relay_failure(pilot, folder, *, active_messages=1):
    live = {n.identity.node_id:n for n in pilot.online()}
    source = max(live.values(), key=lambda n: sum(c.node_id in live for c in n.routing.all_contacts()))
    target = next(n for n in reversed(pilot.online()) if n is not source)
    # Measure real build invocation using the monotonic clock, including
    # recipient lookup, candidate checks and endpoint TLS handshake.
    original_build = source.manager.build
    build_durations = []
    async def timed_build(target_id):
        started = time.perf_counter()
        await original_build(target_id)
        build_durations.append((time.perf_counter()-started)*1000)
    source.manager.build = timed_build
    try:
        first = await source.manager.send(target.identity.node_id, "stage6-initial-"+uuid.uuid4().hex)
    finally:
        source.manager.build = original_build
    build_ms = build_durations[-1]
    deliveries = [{"phase":"cold", "index":0, **first}]
    dump(folder / "message_delivery.json", deliveries)
    active_deliveries = []
    for index in range(1, active_messages+1):
        active = await source.manager.send(target.identity.node_id, "stage6-active-"+uuid.uuid4().hex)
        active_deliveries.append(active)
        deliveries.append({"phase":"active","index":index,**active})
        dump(folder / "message_delivery.json", deliveries)
        if (active["tunnel_id"] != first["tunnel_id"] or active["route"] != first["route"]
                or active["attempt"] != 1 or active["duplicate"]):
            raise RuntimeError("active tunnel latency was measured across different tunnels or retries")
    active = active_deliveries[0]
    victim = live[first["route"][1]]
    started = time.perf_counter()
    timestamp = time.time()
    await victim.stop()
    route = await wait_rebuilt(source, first["tunnel_id"], timeout=60)
    rebuilt_ms = (time.perf_counter()-started)*1000
    after = await source.manager.send(target.identity.node_id, "stage6-recovered-"+uuid.uuid4().hex)
    recovery_ms = (time.perf_counter()-started)*1000
    deliveries.append({"phase":"after_recovery","index":active_messages+1,**after})
    dump(folder / "message_delivery.json", deliveries)
    states = events(source, "tunnel_state")
    builds = [e for e in states if e["tunnel_id"] == first["tunnel_id"] and e["state"] == "BUILDING"]
    active_events = [e for e in states if e["tunnel_id"] == first["tunnel_id"] and e["state"] == "ACTIVE"]
    chain_build_ms = (active_events[0]["timestamp"]-builds[0]["timestamp"])*1000
    result = {"stopped_node": victim.identity.node_id, "failure_timestamp": timestamp,
              "first": first, "active": active, "active_deliveries": active_deliveries,
              "after": after, "tunnel_build_ms": build_ms,
              "chain_build_ms_event_clock": chain_build_ms, "cold_delivery_ms": first["duration_ms"],
              "active_delivery_ms": active["duration_ms"], "rebuilt_ms": rebuilt_ms,
              "recovery_ms": recovery_ms, "states": states,
              "success": all(r["delivered"] for r in (first,*active_deliveries,after))
                 and first["tunnel_id"] != after["tunnel_id"] == route.tunnel_id
                 and victim.identity.node_id not in after["route"]
                 and all(len(set(r["route"])) == 4 for r in (first,active,after))
                 and any(e["state"]=="DEGRADED" and e["tunnel_id"]==first["tunnel_id"] for e in states)
                 and len(target.history.received_metadata()) == active_messages+2}
    dump(folder / "relay_failure.json", result)
    if not result["success"]:
        raise RuntimeError("relay recovery failed")
    return result


async def scenario(output, state, profile, *, active_messages=1, lookup_seed=None):
    folder = Path(output)/profile["scheme"]
    folder.mkdir()
    t0 = time.perf_counter()
    pilot = ScalePilot(Path(state)/profile["scheme"], profile)
    try:
        await pilot.start()
        dump(folder / "configuration.json", {**profile, "bootstrap_edges": pilot.edges,
                                               "node_configs": pilot.node_configs})
        elapsed, rounds = await converge(pilot, folder, t0)
        tables = pilot.tables()
        dump(folder / "routing_before.json", tables)
        degree = nondegenerate(tables, profile["nodes"])
        dump(folder / "nondegenerate.json", degree)
        if not degree["passed"]:
            raise RuntimeError("DHT is degenerate")
        rows = await lookup_series(pilot, folder, order_seed=lookup_seed)
        seed, holder = await seed_and_holder(pilot, folder)
        candidate = await candidate_failure(pilot, folder)
        relay = await relay_failure(pilot, folder, active_messages=active_messages)
        dump(folder / "routing_after.json", pilot.tables())
        result = {"scheme": profile["scheme"], "nodes": profile["nodes"],
                  "convergence_ms": elapsed, "convergence_rounds": len(rounds),
                  "nonfull_fraction": degree["fraction_nonfull"], "total_contacts": degree["contact_total"],
                  "lookup_attempts": len(rows), "unknown_multihop_successes": sum(r["control_pass"] for r in rows),
                  "seed_offline": seed["success"], "holder_failure": holder["success"],
                  "candidate_failure": candidate["success"], "relay_failure": relay["success"],
                  "tunnel_build_ms": relay["tunnel_build_ms"], "cold_delivery_ms": relay["cold_delivery_ms"],
                  "active_delivery_ms": relay["active_delivery_ms"],
                  "recovery_ms": relay["recovery_ms"], "live_after_failures": len(pilot.online())}
        dump(folder / "summary.json", result)
        return result
    finally:
        await pilot.stop()
        pilot.export(folder)


async def main(args):
    run_id = time.strftime("%Y%m%d_%H%M%S")+"_"+uuid.uuid4().hex[:6]
    output = Path(args.output) if args.output else ROOT/"results"/f"stage6_run_{run_id}"
    output.mkdir(parents=True, exist_ok=False)
    profiles = [load_profile(ROOT/"configs"/"stage6"/f"{name}.json") for name in args.scheme]
    if len(profiles) == 2 and {k:v for k,v in profiles[0].items() if k != "scheme"} != {
                              k:v for k,v in profiles[1].items() if k != "scheme"}:
        raise ValueError("Star/Ring parameters differ")
    dump(output/"manifest.json", {"stage":6,"run_id":run_id,"platform":platform.platform(),
         "python":platform.python_version(),"openssl":ssl.OPENSSL_VERSION, "profiles":profiles,
         "identity_generation":"fresh independent Ed25519 keys; separate state/; public export only",
         "time_base":"perf_counter durations; Unix timestamps for events",
         "fault_model":"four cumulative fail-stop injections per scheme; no address edits",
         "convergence":"fixed workload, two consecutive >=95% success rounds, <=10% contact change; min observation window 1s"})
    rows = []
    for profile in profiles:
        result = await scenario(output, ROOT/"state"/"stage6"/run_id, profile)
        rows.append(result)
        print(json.dumps(result, ensure_ascii=False), flush=True)
    dump(output/"summary.json", rows)
    with (output/"summary.csv").open("w",newline="",encoding="utf-8") as file:
        writer=csv.DictWriter(file,fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    print("STAGE 6 PILOT OK:", output)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--scheme", nargs="+", choices=["star","ring"], default=["star","ring"])
    p.add_argument("--output", help="new directory for public evidence")
    a = p.parse_args()
    if len(set(a.scheme)) != len(a.scheme):
        p.error("duplicate scheme")
    asyncio.run(main(a))
