"""Paired ALPHA experiment over the same learned secure DHT state.

Snapshot restoration is confined to this local experiment, never a production
routing or failover path. Only the local experimental lookup call can set ALPHA.
"""
import argparse
import asyncio
import csv
import hashlib
import json
from pathlib import Path
import platform
import ssl
import statistics
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from scripts.stage2_demo import dump
from scripts.stage6_demo import ScalePilot, converge, load_profile, nondegenerate, pairs, scenario
from scripts.verify_stage6_evidence import verify_scheme


def load_configs():
    configs = {name: json.loads((ROOT/"configs"/"stage7"/f"{name}.json").read_text(encoding="utf-8"))
               for name in ("sequential","parallel")}
    a,b = configs.values()
    if ({k:v for k,v in a.items() if k!="lookup_alpha"} != {k:v for k,v in b.items() if k!="lookup_alpha"}
            or (a["lookup_alpha"],b["lookup_alpha"]) != (1,3)
            or not isinstance(a["control_pairs"],int) or a["control_pairs"]<30
            or a["base_profile"] not in ("star","ring")
            or a["snapshot_policy"]!="restore independently learned routing tables before each lookup"
            or a["pair_order"]!="alternate which ALPHA runs first"):
        raise ValueError("paired profiles must differ only in lookup_alpha")
    return configs


def snapshot_digest(tables):
    raw=json.dumps(tables,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def routing_state(nodes):
    return [{"node_id":n.identity.node_id,"buckets":n.routing.export()} for n in nodes]


async def quiet(nodes, timeout=30):
    """Wait for real RPC connections and routing updates to finish."""
    deadline=time.monotonic()+timeout
    while any(n._handlers or n.active for n in nodes):
        if time.monotonic()>=deadline:
            raise TimeoutError("network did not become quiescent for paired measurement")
        await asyncio.sleep(.02)


def summarize(rows):
    by_alpha={alpha:[r for r in rows if r["lookup_alpha"]==alpha] for alpha in (1,3)}
    data={}
    for alpha,items in by_alpha.items():
        valid=[r for r in items if r["success"]]
        data[str(alpha)]={"attempts":len(items),"successes":len(valid),
                          "success_rate":len(valid)/len(items),
                          "median_ms_all_attempts":statistics.median(r["duration_ms"] for r in items),
                          "median_rpc_all_attempts":statistics.median(r["rpc_count"] for r in items),
                          "median_iterations_all_attempts":statistics.median(r["iteration_count"] for r in items)}
    a={r["pair_id"]:r for r in by_alpha[1]}
    b={r["pair_id"]:r for r in by_alpha[3]}
    common=[i for i in a if i in b and a[i]["success"] and b[i]["success"]]
    delta=[b[i]["duration_ms"]-a[i]["duration_ms"] for i in common]
    rpc_delta=[b[i]["rpc_count"]-a[i]["rpc_count"] for i in common]
    median_delta=statistics.median(delta) if delta else None
    return {"by_alpha":data,"joint_success_pairs":len(common),
            "median_paired_latency_delta_ms_alpha3_minus_alpha1":median_delta,
            "median_paired_rpc_delta_alpha3_minus_alpha1":statistics.median(rpc_delta) if rpc_delta else None,
            "parallel_faster_pairs":sum(d<0 for d in delta),
            "hypothesis_supported":(median_delta is not None and median_delta<0
                                    and data["3"]["success_rate"]>=data["1"]["success_rate"])}


async def comparison(folder,state,configs):
    folder.mkdir()
    profile=load_profile(ROOT/"configs"/"stage6"/(configs["sequential"]["base_profile"]+".json"))
    pilot=ScalePilot(state,profile)
    try:
        started=time.perf_counter()
        await pilot.start()
        dump(folder/"configuration.json", {**profile,"bootstrap_edges":pilot.edges,"node_configs":pilot.node_configs,
                                               "research_configurations":configs})
        await converge(pilot,folder,started)
        tables=pilot.tables()
        degree=nondegenerate(tables,profile["nodes"])
        dump(folder/"routing_before.json",tables)
        if not degree["passed"]:
            raise RuntimeError("experimental DHT is degenerate")
        # No periodic refresh between paired trials. All network requests,
        # replies, TLS and routing updates during the trial itself are real.
        tasks=[n._maintenance for n in pilot.nodes if n._maintenance is not None]
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks,return_exceptions=True)
        for node in pilot.nodes:
            node._maintenance=None
        await quiet(pilot.nodes)
        snapshots={n.identity.node_id:[list(bucket) for bucket in n.routing.buckets] for n in pilot.nodes}
        snapshot=routing_state(pilot.nodes)
        fingerprint=snapshot_digest(snapshot)
        dump(folder/"paired_snapshot.json",{"sha256":fingerprint,"tables":snapshot})
        required=configs["sequential"]["control_pairs"]
        workload=[(a,b) for a,b in pairs(pilot.nodes) if not a.routing.contains(b.identity.node_id)][:required]
        if len(workload)!=required:
            raise RuntimeError("not enough distinct unknown targets")
        dump(folder/"workload.json", [{"pair_id":i+1,"initiator":a.identity.node_id,"target":b.identity.node_id,
               "order":[1,3] if i%2==0 else [3,1]} for i,(a,b) in enumerate(workload)])
        rows=[]
        for i,(source,target) in enumerate(workload):
            order=[1,3] if i%2==0 else [3,1]
            for alpha in order:
                await quiet(pilot.nodes)
                # Restore only each node's own previously learned contacts.
                # No addresses are invented or copied from other nodes.
                for n in pilot.nodes:
                    n.routing.buckets=[list(bucket) for bucket in snapshots[n.identity.node_id]]
                digest=snapshot_digest(routing_state(pilot.nodes))
                if digest!=fingerprint:
                    raise RuntimeError("paired routing snapshot changed")
                before=[c.node_id for c in source.routing.all_contacts()]
                trace=(await source.lookup_node(target.identity.node_id,experimental_alpha=alpha)).as_dict()
                trace.update({"pair_id":i+1,"order_in_pair":order.index(alpha)+1,"snapshot_sha256":digest,
                              "contacts_before":before,"intermediate_replied":any(
                                  r.get("peer")!=target.identity.node_id and "error" not in r
                                  for k in trace["iterations"] for r in k["responses"])})
                if trace["initial_known"] or target.identity.node_id in before:
                    raise RuntimeError("paired target was known")
                if trace["lookup_alpha"]!=alpha or not trace["experimental"] or any(
                        len(k["queried"])>alpha for k in trace["iterations"]):
                    raise RuntimeError("configured alpha not respected")
                rows.append(trace)
                dump(folder/"lookup.json",rows)
        summary=summarize(rows)
        dump(folder/"summary.json",summary)
        fields=["pair_id","order_in_pair","lookup_alpha","lookup_id","initiator","target","initial_known",
                "success","intermediate_replied","rpc_count","iteration_count","duration_ms","termination","snapshot_sha256"]
        with (folder/"lookup.csv").open("w",newline="",encoding="utf-8") as file:
            writer=csv.DictWriter(file,fieldnames=fields,extrasaction="ignore")
            writer.writeheader()
            writer.writerows(rows)
        return summary
    finally:
        await pilot.stop()
        pilot.export(folder)


async def main(args):
    run_id=time.strftime("%Y%m%d_%H%M%S")+"_"+uuid.uuid4().hex[:6]
    output=Path(args.output) if args.output else ROOT/"results"/f"stage7_run_{run_id}"
    output.mkdir(parents=True,exist_ok=False)
    configs=load_configs()
    dump(output/"manifest.json",{"stage":7,"run_id":run_id,"platform":platform.platform(),
         "python":platform.python_version(),"openssl":ssl.OPENSSL_VERSION,"configs":configs,
         "changed_factor":"per-call experimental lookup ALPHA","normal_alpha":3,
         "time_base":"perf_counter","regression":"separate fresh Star and Ring networks; baseline ALPHA=3"})
    state=ROOT/"state"/"stage7"/run_id
    experiment=await comparison(output/"comparison",state/"comparison",configs)
    print(json.dumps({"comparison":experiment},ensure_ascii=False),flush=True)
    # Mandatory regression: fresh full systems, not reset snapshots or
    # experimental ALPHA; real seed/holder/candidate/relay failures again.
    regression=output/"regression"
    regression.mkdir()
    rows=[]
    for name in ("star","ring"):
        result=await scenario(regression,state/"regression",load_profile(ROOT/"configs"/"stage6"/f"{name}.json"))
        verified=verify_scheme(regression/name)
        rows.append(result)
        print(json.dumps({"regression":verified},ensure_ascii=False),flush=True)
    dump(output/"summary.json",{"comparison":experiment,"regression":rows})
    print("STAGE 7 PILOT OK:",output)


if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("--output",help="new public evidence directory")
    asyncio.run(main(p.parse_args()))
