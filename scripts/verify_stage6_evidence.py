"""Re-read raw public stage 6 evidence rather than trust summary booleans."""
import argparse
import csv
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from overlay.routing import Contact
from overlay.records import NodeRecord
from scripts.stage6_demo import bootstrap_indices, nondegenerate, convergence_pass


def check(condition, message):
    if not condition:
        raise ValueError(message)


def verify_lookup(row, require_unknown=True):
    check(row["result"] is not None and row["result"]["node_id"] == row["target"], "target not confirmed")
    check(row["rpc_count"] == sum(len(i["queried"]) for i in row["iterations"]), "RPC count mismatch")
    check(row["iteration_count"] == len(row["iterations"]) and row["duration_ms"] >= 0, "invalid lookup metrics")
    check(any(r.get("peer") == row["target"] and "error" not in r
              for i in row["iterations"] for r in i["responses"]), "no successful target RPC")
    if require_unknown:
        check(not row["initial_known"] and row["target"] not in row["contacts_before"], "target was already known")
        check(row["iteration_count"] >= 2 and any(r.get("peer") != row["target"] and "error" not in r
              for i in row["iterations"] for r in i["responses"]), "no successful intermediate RPC")


def verify_scheme(folder):
    def read(name):
        return json.loads((folder/name).read_text(encoding="utf-8-sig"))
    config = read("configuration.json")
    nodes = config["node_configs"]
    N = config["nodes"]
    check(N == len(nodes) and 12 <= N <= 15, "invalid simplified scale")
    ids = [n["node_id"] for n in nodes]
    check(len(set(ids)) == N and len({n["port"] for n in nodes}) == N
          and len({n["state_name"] for n in nodes}) == N, "peers are not independent")
    expected = []
    for i, index in enumerate(bootstrap_indices(config["scheme"],N)):
        pins = nodes[i]["bootstrap"]
        if index is None:
            check(not pins,"star seed has unexpected bootstrap")
        else:
            peer = nodes[index]
            check(pins == [{k:peer[k] for k in ("host","port","node_id")}], "unexpected bootstrap pin")
            expected.append({"from":ids[i],"to":ids[index]})
    check(expected == config["bootstrap_edges"], "bootstrap edges mismatch")
    tables = read("routing_before.json")
    check({t["contact"]["node_id"] for t in tables} == set(ids),"routing snapshot population mismatch")
    for table in tables:
        Contact.from_dict(table["contact"])
        for entries in table["buckets"].values():
            for contact in entries:
                check(Contact.from_dict(contact).node_id in ids,"unexpected routing contact")
    degree = nondegenerate(tables,N)
    check(degree["passed"] and degree == read("nondegenerate.json"), "nondegeneracy criterion failed")
    rounds = read("convergence.json")
    workload = read("convergence_workload.json")
    for row in rounds:
        check([{"source":r["initiator"],"target":r["target"]} for r in row["lookups"]] == workload,
              "convergence workload changed")
        check(sum(r["result"] is not None for r in row["lookups"])/len(workload) == row["success_rate"],
              "convergence success rate mismatch")
    check(len(rounds)>=2 and convergence_pass(rounds[-2],rounds[-1],config)[0],"convergence failed")
    lookup = read("lookup.json")
    check(len(lookup)>=30 and len({(r["initiator"],r["target"]) for r in lookup})==len(lookup),
          "fewer than 30 distinct control pairs")
    for row in lookup:
        verify_lookup(row)
    with (folder/"lookup.csv").open("r",newline="",encoding="utf-8-sig") as file:
        csv_rows = list(csv.DictReader(file))
    check([r["lookup_id"] for r in csv_rows]==[r["lookup_id"] for r in lookup],"CSV traces mismatch")
    store = read("store.json")
    record = store["record"]
    NodeRecord.from_dict(record,store["store"]["key"],check_time=False)
    holders = store["holders"]
    check(len(set(holders))==3 and store["store"]["ack_count"]==3,"three replicas not confirmed")
    seed,holder,candidate,relay = (read(name+"_failure.json") for name in ("seed","holder","candidate","relay"))
    check(seed["stopped_node"]==ids[0] and holder["stopped_node"] in holders,"fault target mismatch")
    check(len({r["stopped_node"] for r in (seed,holder,candidate,relay)})==4,"faults are not distinct")
    verify_lookup(seed["find_node"],False)
    for row in (seed,holder):
        check(record["issued_at"] <= row["failure_timestamp"] < record["expires_at"], "record expired during fault")
        find = row["find_value"]
        check(find["record"]==record and any(r.get("found") and r["peer"]!=row["stopped_node"]
              for i in find["iterations"] for r in i["responses"]),"live replica read failed")
    verify_lookup(candidate["lookup"])
    check(candidate["injection"]["candidate"]["node_id"]==candidate["stopped_node"] and any(
          e["peer"]==candidate["stopped_node"] for e in candidate["lookup"]["errors"]),
          "scheduled candidate failure missing")
    first,active,after=(relay[k] for k in ("first","active","after"))
    check(all(r["delivered"] and len(set(r["route"]))==4 for r in (first,active,after)),"tunnel delivery failed")
    check(first["tunnel_id"]==active["tunnel_id"]!=after["tunnel_id"]
          and relay["stopped_node"] in first["route"][1:-1]
          and relay["stopped_node"] not in after["route"],"tunnel was not rebuilt")
    check(any(e["state"]=="DEGRADED" and e["tunnel_id"]==first["tunnel_id"] for e in relay["states"]),
          "missing DEGRADED event")
    # Verify the actual relay event logs and receiver acceptance, not just ACKs.
    logs={}
    for n in nodes:
        logs[n["node_id"]]=[json.loads(line) for line in (folder/"events"/(n["name"]+".jsonl")).read_text(
            encoding="utf-8-sig").splitlines()]
    for row in (first,after):
        for relay_id in row["route"][1:-1]:
            directions={e["direction"] for e in logs[relay_id] if e["event"]=="tunnel_forward"
                         and e["tunnel_id"]==row["tunnel_id"] and e["bytes"]>0}
            check(directions=={"client_to_server","server_to_client"},"relay forwarding missing")
        check(any(e["event"]=="message_received" and e["message_id"]==row["message_id"]
                  for e in logs[row["route"][-1]]),"receiver event missing")
    for row in (seed,holder,candidate,relay):
        check(any(e["event"]=="stopped" for e in logs[row["stopped_node"]]),"failed server was not stopped")
    after_tables = read("routing_after.json")
    check(len(after_tables)==N-4 and not ({r["stopped_node"] for r in (seed,holder,candidate,relay)}
          & {t["contact"]["node_id"] for t in after_tables}),"failed nodes still online")
    return {"scheme":config["scheme"],"nodes":N,"nonfull_fraction":degree["fraction_nonfull"],
            "control_lookups_verified":len(lookup),"faults_verified":4,"convergence":True}


if __name__ == "__main__":
    p=argparse.ArgumentParser()
    p.add_argument("directory",type=Path)
    p.add_argument("--scheme",nargs="+",choices=["star","ring"],default=["star","ring"])
    a=p.parse_args()
    for name in a.scheme:
        print(json.dumps(verify_scheme(a.directory/name),ensure_ascii=False))
    print("STAGE 6 EVIDENCE OK")
