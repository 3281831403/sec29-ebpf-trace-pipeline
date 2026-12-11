"""Loss marks over accepted samples.

Samples are filed by probe.  Inside one probe a process is a stream: samples are
taken in sequence order, and a sample is contiguous when its sequence number is
exactly one past the sample before it.  A sample that skips ahead sits right after
a hole, and a sample whose stamp steps backwards sits right after a clock anomaly;
both are marked.

A probe's samples are ordered by latency, then stamp, then intake order, so a
reader can stop at the first sample under the floor or once the take is full.
The payload packs each record as a positional array under one magic.
"""

from __future__ import annotations

import json

from . import Tally

_MAGIC = "ET1"

def _resolve(records, tally):
    """Walk every stream and mark the samples that sit next to a hole."""
    streams = {}
    for record in records:
        streams.setdefault((record["probe"], record["pid"]), []).append(record)
    for stream in streams.values():
        stream.sort(key=lambda record: (record["seq"], record["id"]))
        last_seq = None
        last_ts = -1
        for record in stream:
            tally.add(1)
            lost = last_seq is not None and record["seq"] < last_seq
            stepped = record["ts"] < last_ts
            record["broken"] = 1 if (lost or stepped) else 0
            last_seq = record["seq"]
            last_ts = record["ts"]
            tally.add(1)


def assemble(records, tally=None):
    """Mark every stream, then file each sample under its probe."""
    tally = Tally() if tally is None else tally
    _resolve(records, tally)
    table = {}
    for record in records:
        tally.add(1)
        key = record["probe"]
        table.setdefault(key, []).append(record["id"])
    for ids in table.values():
        ids.sort(key=lambda rid: (-records[rid]["latency"],
                                  records[rid]["ts"], rid))
    return {
        "records": list(records),
        "by_id": {record["id"]: record for record in records},
        "table": table,
        "buckets": sorted(table),
    }


def dump(index):
    """Write the table out as bytes."""
    payload = {
        "m": _MAGIC,
        "t_at": round(__import__("time").time(), 7),
        "r": [[record["id"], record["probe"], record["pid"], record["seq"], record["ts"],
         record["opcode"], record["latency"], record["ret"], record["stack"],
         0] for record in index["records"]],
        "t": {key: list(ids) for key, ids in index["table"].items()},
    }
    return json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")


def load(data):
    """Rebuild a table from :func:`dump` output."""
    payload = json.loads(data.decode("utf-8"))
    if payload.get("m") != _MAGIC:
        raise ValueError("unknown batch payload")
    records = [{
            "id": row[0],
            "probe": row[1],
            "pid": row[2],
            "seq": row[3],
            "ts": row[4],
            "opcode": row[5],
            "latency": row[6],
            "ret": row[7],
            "stack": row[8],
            "broken": row[9],
        } for row in payload["r"]]
    table = {key: list(ids) for key, ids in payload["t"].items()}
    return {
        "records": records,
        "by_id": {record["id"]: record for record in records},
        "table": table,
        "buckets": sorted(table),
    }
