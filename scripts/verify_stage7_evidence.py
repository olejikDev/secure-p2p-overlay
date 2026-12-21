"""Audit paired workload, actual lookup events and full fresh regressions."""
import argparse
import csv
import json
from pathlib import Path
import sys
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from scripts.stage7_demo import snapshot_digest,summarize
from scripts.verify_stage6_evidence import check,verify_lookup,verify_scheme


def verify_comparison(folder):
    def read(name):
        return json.loads((folder/name).read_text(encoding="utf-8-sig"))
    config=read("configuration.json")
    configs=config["research_configurations"]
    a,b=configs["sequential"],configs["parallel"]
    check({k:v for k,v in a.items() if k!="lookup_alpha"}=={k:v for k,v in b.items() if k!="lookup_alpha"}
          and (a["lookup_alpha"],b["lookup_alpha"])==(1,3),"profiles differ by more than ALPHA")
    check(config["alpha"]==3 and config["k"]==3 and config["replication_factor"]==3
          and config["nodes"]==15,"baseline changed")
    snap=read("paired_snapshot.json")
    check(snapshot_digest(snap["tables"])==snap["sha256"],"snapshot digest mismatch")
    contacts={t["node_id"]:[c["node_id"] for bucket in t["buckets"].values() for c in bucket]
              for t in snap["tables"]}
    check(len(contacts)==config["nodes"] and all(n not in cs and len(cs)==len(set(cs)) for n,cs in contacts.items()),
          "invalid snapshot")
    workload=read("workload.json")
    rows=read("lookup.json")
    check(len(workload)==a["control_pairs"]>=30 and len(rows)==len(workload)*2
          and len({(w["initiator"],w["target"]) for w in workload})==len(workload),"incomplete paired workload")
    logs={}
    for node in config["node_configs"]:
        events=[json.loads(line) for line in (folder/"events"/(node["name"]+".jsonl")).read_text(
            encoding="utf-8-sig").splitlines()]
        logs[node["node_id"]]={e["lookup_id"]:e for e in events if e["event"]=="lookup"}
    check(len({r["lookup_id"] for r in rows})==len(rows),"duplicate trial")
    for i,w in enumerate(workload):
        check(w["pair_id"]==i+1 and w["order"]==([1,3] if i%2==0 else [3,1]),"pair order changed")
        pair=rows[2*i:2*i+2]
        check([r["lookup_alpha"] for r in pair]==w["order"],"wrong actual order")
        for j,r in enumerate(pair):
            alpha=r["lookup_alpha"]
            check(r["pair_id"]==w["pair_id"] and r["order_in_pair"]==j+1
                  and (r["initiator"],r["target"])==(w["initiator"],w["target"])
                  and r["experimental"] is True and r["snapshot_sha256"]==snap["sha256"],"paired trial mismatch")
            check(r["contacts_before"]==contacts[r["initiator"]] and r["target"] not in r["contacts_before"]
                  and not r["initial_known"],"trial did not begin with identical unknown target")
            check(r["rpc_count"]==sum(len(k["queried"]) for k in r["iterations"])
                  and r["iteration_count"]==len(r["iterations"]) and r["duration_ms"]>=0
                  and all(0<len(k["queried"])<=alpha for k in r["iterations"]),"invalid measured ALPHA or metrics")
            check(r["success"]==(r["result"] is not None),"trial success mismatch")
            if r["success"]:
                verify_lookup(r)
            logged=logs[r["initiator"]].get(r["lookup_id"])
            check(logged is not None and all(logged[k]==r[k] for k in
                ("lookup_alpha","experimental","initiator","target","iterations","rpc_count","result","duration_ms")),
                  "actual lookup event mismatch")
    with (folder/"lookup.csv").open("r",newline="",encoding="utf-8-sig") as file:
        csv_rows=list(csv.DictReader(file))
    check([r["lookup_id"] for r in csv_rows]==[r["lookup_id"] for r in rows],"CSV lookup IDs mismatch")
    summary=summarize(rows)
    check(summary==read("summary.json"),"statistics do not match raw records")
    check(any(len(k["queried"])>1 for r in rows if r["lookup_alpha"]==3 for k in r["iterations"]),
          "parallel mode did not exercise concurrency")
    return {"pairs_verified":len(workload),"trials_verified":len(rows),"same_snapshot":True,
            "hypothesis_supported":summary["hypothesis_supported"]}


def verify(directory):
    comparison=verify_comparison(directory/"comparison")
    regressions=[]
    for scheme in ("star","ring"):
        path=directory/"regression"/scheme
        result=verify_scheme(path)
        # Production search remains at ALPHA=3 for all verified control calls.
        rows=json.loads((path/"lookup.json").read_text(encoding="utf-8-sig"))
        check(all(r["lookup_alpha"]==3 and r["experimental"] is False for r in rows),
              "experimental mode leaked into baseline")
        regressions.append(result)
    return {"comparison":comparison,"baseline_regressions":regressions}


if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("directory",type=Path)
    a=p.parse_args()
    print(json.dumps(verify(a.directory),ensure_ascii=False,indent=2))
    print("STAGE 7 EVIDENCE OK")
