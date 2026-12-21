"""Re-read all actual inner TLS USER0 record captures and compare raw directions."""
import argparse
import json
from pathlib import Path
import struct


def verify(directory):
    meta = json.loads((directory / "verification.json").read_text(encoding="utf-8"))
    data = (directory / "inner_tls.pcap").read_bytes()
    if len(data) < 24 or struct.unpack_from("<IHHIIII", data) != (0xA1B2C3D4, 2, 4, 0, 0, 65535, 147):
        raise ValueError("unexpected pcap format")
    offset, directions, count, application = 24, {}, 0, 0
    for entry in meta["records_metadata"]:
        if offset+16 > len(data):
            raise ValueError("truncated packet header")
        _, _, captured, original = struct.unpack_from("<IIII", data, offset)
        offset += 16
        record = data[offset:offset+captured]
        offset += captured
        if (len(record) < 5 or captured != original or captured != len(record)
                or len(record) != entry["length"] or record[0] != entry["tls_content_type"]
                or record[0] not in (20, 21, 22, 23)
                or 5+int.from_bytes(record[3:5], "big") != len(record)):
            raise ValueError("invalid TLS record")
        direction = entry["direction"]
        if direction not in ("client_to_server", "server_to_client"):
            raise ValueError("invalid direction")
        directions.setdefault(direction, bytearray()).extend(record)
        count += 1
        application += record[0] == 23
    if (offset != len(data) or count != meta["records"] or count == 0
            or application != meta["application_records"] or not application
            or len(directions) != 2 or sum(map(len, directions.values())) != meta["bytes"]):
        raise ValueError("incomplete capture")
    for direction, raw in directions.items():
        if raw != (directory / (direction+".bin")).read_bytes():
            raise ValueError("raw stream mismatch")
        if any(m in raw for m in (b"stage5-private-text-", b"stage5-after-relay-stop-", b'"text":')):
            raise ValueError("known plaintext marker present")
    return {"relay": meta["relay"], "tunnel_id": meta["tunnel_id"], "records": count,
            "application_records": application, "raw_stream_match": True, "known_plaintext_markers_absent": True}


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("directory", type=Path)
    args = p.parse_args()
    captures = sorted(args.directory.glob("captures/*/*/inner_tls.pcap"))
    if len(captures) != 4:
        raise SystemExit("Expected four relay captures (two routes, two relays).")
    results = [verify(path.parent) for path in captures]
    if len({(r["relay"], r["tunnel_id"]) for r in results}) != 4 or len({r["tunnel_id"] for r in results}) != 2:
        raise SystemExit("Invalid capture route identities.")
    print(json.dumps(results, indent=2))
    print("STAGE 5 CAPTURES OK")
