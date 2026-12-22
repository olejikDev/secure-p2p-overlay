"""Interactive defense of the unchanged simplified overlay implementation."""
import argparse
import asyncio
import csv
import importlib.metadata
import json
from pathlib import Path
import platform
import ssl
import subprocess
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts.stage2_demo import dump
from scripts.stage4_demo import events
from scripts.stage5_demo import RelayCapture, wait_rebuilt
from scripts.stage6_demo import (ScalePilot, load_profile, converge, nondegenerate,
                                 lookup_series, seed_and_holder)
from scripts.stage8_demo import code_version, utc_now, hashes
from scripts.stage9_check import source_digest
from scripts.stage8_report import collect, describe, fmt
from scripts.verify_stage5_capture import verify
from scripts.verify_stage6_evidence import check, verify_lookup


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT, text=True).strip()


def preflight(args, folder):
    profile = load_profile(ROOT/"configs/stage6"/f"{args.scheme}.json")
    deps = {name: importlib.metadata.version(name) for name in ("msgpack", "cryptography")}
    pinned = dict(line.split("==") for line in (ROOT/"requirements.txt").read_text().splitlines() if line)
    prior = json.loads(args.stage9.read_text(encoding="utf-8-sig"))
    check(prior["status"] == "passed" and prior["tests_run"] >= 78, "stage 9 not passed")
    version = code_version()
    baseline = None
    if not args.diagnostic:
        check(deps == pinned and prior["dependencies_exact"], "exact dependencies required")
        check(not git("status", "--porcelain", "--", "overlay", "scripts", "configs", "tests",
                      "tools", "main.py", "requirements.txt"), "commit source and configs first")
        if prior["source_sha256"] == source_digest():
            # The current source was re-verified after a later update. Git
            # identity is the current clean commit; source equality is checked.
            baseline = git("rev-parse", "HEAD")
        else:
            baseline = git("rev-parse", args.baseline)
            subprocess.run(["git", "merge-base", "--is-ancestor", baseline, "HEAD"], cwd=ROOT, check=True)
            changed = git("diff", "--name-only", baseline, "HEAD", "--", "overlay", "scripts",
                          "configs", "tests", "main.py", "requirements.txt").splitlines()
            check(changed == ["scripts/stage10_defense.py"],
                  "source changed: rerun stage9_check and supply --stage9 NEW_SUMMARY")
    manifest = {"stage": 10, "run_id": uuid.uuid4().hex, "started_utc": utc_now(),
                "platform": platform.platform(), "python": sys.version, "openssl": ssl.OPENSSL_VERSION,
                "dependencies": deps, "dependencies_exact": deps == pinned, "profile": profile,
                "code_version": version, "stage9_verified_commit": baseline,
                "stage9_source_sha256": prior["source_sha256"], "diagnostic": args.diagnostic,
                "fault_trigger": "interactive operator selection; logical-node fail-stop"}
    dump(folder/"manifest.json", manifest)
    # Recompute the published metric from all immutable raw runs; show the
    # specific observation and the median without altering the stage-8 report.
    exp, attempts, rows = collect(args.experiment)
    obs = [r for r in rows if r["metric"] == args.metric and r["scheme"] == args.scheme]
    check(bool(obs), "metric not found")
    stat = describe([r["value"] for r in obs])
    if not args.diagnostic:
        with (ROOT/"docs/stage8_windows_summary.csv").open(encoding="utf-8-sig", newline="") as f:
            published = next(r for r in csv.DictReader(f) if r["metric"] == args.metric and r["scheme"] == args.scheme)
        check(float(published["median"]) == float(fmt(stat["median"])) and int(published["n"]) == stat["n"],
              "published Windows metric differs from the original experiment")
        current_profile = json.loads((ROOT/"configs/stage6"/f"{args.scheme}.json").read_text())
        check(exp["profiles"][args.scheme] == current_profile, "experiment profile changed")
    else:
        published = None
    idx = args.observation - 1
    check(0 <= idx < len(obs), "observation index outside available data")
    chosen = obs[idx]
    raw_name = {"lookup_ms": "lookup.json", "active_delivery_ms": "message_delivery.json",
                "relay_recovery_ms":"relay_failure.json", "convergence_ms":"convergence.json"}[args.metric]
    raw_path = args.experiment/"runs"/chosen["run_id"]/chosen["attempt"]/args.scheme/raw_name
    trace = {"metric": args.metric, "scheme": args.scheme, "observation": chosen,
             "raw_file": raw_path.relative_to(ROOT).as_posix() if raw_path.is_relative_to(ROOT) else str(raw_path),
             "recomputed_statistics": stat, "published_windows": published,
             "processing_script": "scripts/stage8_report.py",
             "experiment_source_sha256": exp["code_version"]["source_sha256"]}
    dump(folder/"stage8_trace.json",trace)
    print("STAGE 8 RAW TRACE:", json.dumps(trace, ensure_ascii=False),flush=True)
    return profile, manifest


async def run(args, folder, profile, manifest):
    capture = RelayCapture()
    pilot = ScalePilot(ROOT/"state/stage10"/manifest["run_id"], profile)
    try:
        print("Starting 15-node network; waiting for convergence...",flush=True)
        timer = time.perf_counter()
        await pilot.start()
        for node in pilot.nodes:
            node.relay_observer = capture
        by_id = {n.identity.node_id:n for n in pilot.nodes}
        dump(folder/"configuration.json", {**profile, "node_configs":pilot.node_configs,
                                               "bootstrap_edges":pilot.edges})
        elapsed, _ = await converge(pilot, folder, timer)
        tables = pilot.tables()
        dump(folder/"routing_before.json", tables)
        degree = nondegenerate(tables, profile["nodes"])
        dump(folder/"nondegenerate.json",degree)
        check(degree["passed"], "DHT is degenerate")
        rows = await lookup_series(pilot, folder)
        for row in rows:
            verify_lookup(row)
        example = rows[0]
        print("DHT OK:", json.dumps({"nodes":profile["nodes"],"nonfull_fraction":degree["fraction_nonfull"],
          "lookup_verified":len(rows),"source":by_id[example["initiator"]].c.name,
          "target":by_id[example["target"]].c.name,"initial_known":example["initial_known"],
          "iterations":example["iteration_count"], "rpc_count":example["rpc_count"]}),flush=True)
        seed, holder = await seed_and_holder(pilot, folder)
        stored = json.loads((folder/"store.json").read_text())
        print("STORE/FIND_VALUE OK:",json.dumps({"replicas":len(stored["holders"]),
             "holder_stopped":by_id[holder["stopped_node"]].c.name,"read_after_failure":holder["success"]}),flush=True)
        live = pilot.online()
        source = max(live,key=lambda n:len(n.routing.all_contacts()))
        dest = next(n for n in reversed(live) if n is not source)
        marker = "stage5-private-text-"+uuid.uuid4().hex
        after_marker = "stage5-after-relay-stop-"+uuid.uuid4().hex
        first = await source.manager.send(dest.identity.node_id, marker)
        duplicate = await source.manager.send(dest.identity.node_id,marker,first["message_id"])
        old = first["tunnel_id"]
        route = first["route"]
        check(len(set(route))==4 and not first["duplicate"] and duplicate["duplicate"]
              and duplicate["tunnel_id"]==old and len(dest.history.received_metadata())==1, "replay/route failed")
        dump(folder/"delivery_before.json",{"first":first,"duplicate":duplicate})
        print("DELIVERY AND REPLAY OK:",json.dumps({"route":[by_id[n].c.name for n in route],
              "tunnel_id":old,"delivered":first["delivered"],"duplicate":duplicate["duplicate"],"unique_received":1}),flush=True)
        # Keep network tasks running while the teacher/operator chooses the
        # active relay in the console; the monitor is not invoked manually.
        choice = await asyncio.to_thread(input, f"Stop an ACTIVE relay now: 1={by_id[route[1]].c.name}, 2={by_id[route[2]].c.name}. Enter 1 or 2: ")
        check(choice.strip() in ("1","2"), "invalid relay selection")
        check(source.manager.state=="ACTIVE" and source.manager.route.tunnel_id==old,
              "displayed tunnel changed before selection; evidence is not a valid induced fault")
        victim = by_id[route[int(choice.strip())]]
        fail_start=time.perf_counter()
        timestamp=time.time()
        print("Stopping",victim.c.name,"port",victim.contact.port,flush=True)
        dump(folder/"operator_fault.json",{"selection":int(choice.strip()),"stopped_node":victim.identity.node_id,
              "stopped_name":victim.c.name,"stopped_port":victim.contact.port,"old_tunnel":old,"timestamp":timestamp})
        await victim.stop()
        replacement = await wait_rebuilt(source,old,timeout=60)
        rebuilt_ms=(time.perf_counter()-fail_start)*1000
        # Only send after the monitor itself has rebuilt the tunnel.
        after=await source.manager.send(dest.identity.node_id,after_marker)
        recovery_ms=(time.perf_counter()-fail_start)*1000
        states=events(source,"tunnel_state")
        check(after["delivered"] and not after["duplicate"] and len(set(after["route"]))==4
              and after["tunnel_id"]==replacement.tunnel_id!=old
              and victim.identity.node_id not in after["route"]
              and len(dest.history.received_metadata())==2
              and any(e["state"]=="DEGRADED" and e["tunnel_id"]==old for e in states),
              "automatic recovery not verified")
        history=dest.history.received_metadata()
        dump(folder/"receiver_history.json",history)
        dump(folder/"delivery.json",{"first":first,"duplicate":duplicate,"after_failure":after})
        dump(folder/"fsm.json",states)
        dump(folder/"failure.json",{"stopped_node":victim.identity.node_id,"old_tunnel":old,
             "new_tunnel":after["tunnel_id"],"old_route":route,"new_route":after["route"],
             "rebuilt_ms":rebuilt_ms,"recovery_ms":recovery_ms,"states":states})
        checks=[]
        for tunnel, ids in ((old,route),(after["tunnel_id"],after["route"])):
            for nid in ids[1:-1]:
                n=by_id[nid]
                forwards=[e for e in events(n,"tunnel_forward") if e["tunnel_id"]==tunnel]
                check({e["direction"] for e in forwards}=={"client_to_server","server_to_client"},
                      "missing real relay forwarding")
                directory=folder/"captures"/tunnel/n.c.name
                capture.export(directory,nid,tunnel,[marker.encode(),after_marker.encode(),b'"text":'])
                check(not any(m.encode() in (directory/"inner_tls.pcap").read_bytes()
                              for m in (marker,after_marker)), "plaintext found in pcap")
                checks.append(verify(directory))
        dump(folder/"capture_verification.json",checks)
        summary={"status":"diagnostic_passed" if args.diagnostic else "passed",
                 "nodes":profile["nodes"],"scheme":profile["scheme"],"convergence":True,
                 "nonfull_fraction":degree["fraction_nonfull"],"control_lookups_verified":len(rows),
                 "store_replicas":len(stored["holders"]),"holder_read_after_failure":holder["success"],
                 "replay_deduplicated":duplicate["duplicate"],"unique_received":len(history),
                 "relays_per_route":2,"manual_selection":int(choice.strip()),
                 "stopped_relay":victim.c.name,"old_route":[by_id[n].c.name for n in route],
                 "new_route":[by_id[n].c.name for n in after["route"]],
                 "old_tunnel":old,"new_tunnel":after["tunnel_id"],"automatic_rebuild":True,
                 "recovery_ms":recovery_ms,"relay_captures_verified":len(checks),"finished_utc":utc_now()}
        return summary
    finally:
        await pilot.stop()
        pilot.export(folder)


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output",type=Path,required=True)
    p.add_argument("--scheme",choices=["star","ring"],default="star")
    p.add_argument("--stage9",type=Path,default=ROOT/"results/stage9_windows/summary.json")
    p.add_argument("--experiment",type=Path,default=ROOT/"results/stage8_windows")
    p.add_argument("--baseline",default="86ee4e2")
    p.add_argument("--metric",choices=["lookup_ms","active_delivery_ms","relay_recovery_ms","convergence_ms"],default="lookup_ms")
    p.add_argument("--observation",type=int,default=1,help="1-based index for the selected metric and scheme")
    p.add_argument("--diagnostic",action="store_true",help="local diagnostics only; not final acceptance")
    args=p.parse_args()
    folder=args.output.resolve()
    folder.mkdir(parents=True,exist_ok=False)
    try:
        profile,manifest=preflight(args,folder)
        summary=asyncio.run(run(args,folder,profile,manifest))
        dump(folder/"summary.json",summary)
        dump(folder/"evidence_sha256.json",hashes(folder))
        print(json.dumps(summary,indent=2),flush=True)
        print("STAGE 10 DIAGNOSTIC OK" if args.diagnostic else "STAGE 10 REHEARSAL OK",flush=True)
    except BaseException as exc:
        dump(folder/"summary.json",{"status":"failed","error":f"{type(exc).__name__}: {exc}"})
        raise

if __name__=="__main__":
    main()
