"""Independently verify the exported USER0 capture against its raw TCP streams."""
import argparse
import json
from pathlib import Path
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from overlay.records import record_key


def verify(result_dir):
    folder = Path(result_dir) / "security"
    capture = folder / "capture"
    data = (capture / "tls_wire.pcap").read_bytes()
    if len(data) < 24:
        raise ValueError("truncated pcap header")
    magic, major, minor, _, _, snap, linktype = struct.unpack_from("<IHHIIII", data)
    if (magic, major, minor, linktype) != (0xA1B2C3D4, 2, 4, 147):
        raise ValueError("expected stage4 USER0 pcap, not native packet capture")
    pos, records = 24, []
    while pos < len(data):
        if pos + 16 > len(data):
            raise ValueError("truncated pcap record header")
        _, _, captured, original = struct.unpack_from("<IIII", data, pos)
        pos += 16
        if not 5 <= captured <= snap or captured != original or pos + captured > len(data):
            raise ValueError("invalid pcap record size")
        record = data[pos:pos + captured]
        if record[0] not in (20, 21, 22, 23) or int.from_bytes(record[3:5], "big") != len(record) - 5:
            raise ValueError("invalid TLS record")
        records.append(record)
        pos += captured
    meta = json.loads((capture / "capture_metadata.json").read_text(encoding="utf-8"))["records"]
    if len(meta) != len(records) or not records:
        raise ValueError("capture metadata mismatch")
    directions = {"client_to_server": bytearray(), "server_to_client": bytearray()}
    for i, (entry, record) in enumerate(zip(meta, records)):
        if entry["record_index"] != i or entry["length"] != len(record) or entry["modified"]:
            raise ValueError("capture metadata mismatch or fault-injected record")
        directions[entry["direction"]].extend(record)
    for direction, stream in directions.items():
        if bytes(stream) != (capture / (direction + ".bin")).read_bytes():
            raise ValueError("pcap vs binary stream mismatch")
    signed = json.loads((folder / "captured_record.json").read_text(encoding="utf-8"))
    markers = [record_key(signed["node_id"]).encode(), signed["signature"].encode(),
               b'"sequence_number":', b'"sender":']
    all_bytes = b"".join(records)
    for marker in markers:
        if marker in all_bytes or any(marker in stream for stream in directions.values()):
            raise ValueError("known DHT plaintext marker found")
    manifest = json.loads((capture / "plaintext_check.json").read_text(encoding="utf-8"))
    if manifest["tls_records"] != len(records) or manifest["bytes_observed"] != len(all_bytes):
        raise ValueError("summary mismatch")
    return {"capture_kind": "actual TLS records from TCP proxy (USER0)", "records": len(records),
            "bytes": len(all_bytes), "raw_stream_match": True, "known_dht_markers_absent": True}


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("result_dir")
    print(json.dumps(verify(p.parse_args().result_dir), indent=2))
