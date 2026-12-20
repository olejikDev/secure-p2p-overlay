"""Offline provisioner for a manual TLS 1.3 laboratory.

Generated files are local state, not Git artifacts. Stop nodes before reissuing.
"""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from overlay.pki import Authority


def setup(count=5, base_port=8300):
    root = ROOT / "state" / "stage4_manual"
    root.mkdir(parents=True, exist_ok=True)
    ca = Authority.load_or_create(root / "authority")
    details = []
    for i in range(1, count + 1):
        name = f"node{i}"
        state = root / "nodes" / name
        identity = ca.issue(state, "127.0.0.1")
        details.append({"host": "127.0.0.1", "port": base_port + i,
                        "node_id": identity.node_id, "name": name})
    for i, peer in enumerate(details):
        config = {
            "transport": {"name": peer["name"], "host": peer["host"], "port": peer["port"],
                          "peer_port": 0, "timeout": 5, "version": 1, "MAX_FRAME_PAYLOAD": 65536,
                          "max_connections": 64, "max_frames": 1000},
            "state_dir": f"nodes/{peer['name']}",
            "bootstrap": [] if i == 0 else [{k: details[0][k] for k in ("host", "port", "node_id")}],
            "k": 3, "alpha": 3, "refresh_interval": 30, "max_lookup_rpc": 96, "max_candidates": 256,
            "replication_factor": 3, "record_ttl": 180, "republish_interval": 60,
            "cleanup_interval": 15, "max_record_keys": 2048, "max_replay_ids": 100000,
        }
        file = root / f"{peer['name']}.json"
        file.write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")
        if i == 0:
            config["bootstrap"] = [{k: details[1][k] for k in ("host", "port", "node_id")}]
            (root / "node1_lookup.json").write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")
        print(peer["name"], peer["node_id"], file)
    print("TLS provisioning OK. CA private key is in state/stage4_manual/authority; do not copy it to peers or Git.")


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--nodes", type=int, default=5, choices=range(3, 16))
    p.add_argument("--base-port", type=int, default=8300)
    a = p.parse_args()
    if not 1024 <= a.base_port <= 65535 - a.nodes:
        p.error("invalid port range")
    setup(a.nodes, a.base_port)
