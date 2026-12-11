"""Loss marks over accepted samples.

Samples are filed by probe.  Inside one probe a process is a stream: samples are
taken in sequence order, and a sample is contiguous when its sequence number is
exactly one past the sample before it.  A sample that skips ahead sits right after
a hole, and a sample whose stamp steps backwards sits right after a clock anomaly;
both are marked.

A probe's samples are ordered by latency, then stamp, then intake order, so a
reader can stop at the first sample under the floor or once the take is full.
The payload packs each record as a positional array under one magic.  The payload
carries no clock of its own, so dumping one batch twice yields identical bytes.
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
            lost = last_seq is not None and record["seq"] != last_seq + 1
            stepped = record["ts"] < last_ts
            record["broken"] = 1 if (lost or stepped) else 0
            last_seq = record["seq"]
            last_ts = record["ts"]
            tally.add(1)


def assemble(records, tally=None):
    """Mark every stream, then file each sample under its probe.

    Besides the full per-probe table, a probe keeps a ``gaps`` list holding only
    the records marked as sitting next to a hole, in the same latency order.  A
    question only ever walks that short list, so its cost tracks the answers it
    returns rather than the whole bucket.
    """
    tally = Tally() if tally is None else tally
    _resolve(records, tally)
    table = {}
    gaps = {}
    gap_lat = {}
    for record in records:
        tally.add(1)
        key = record["probe"]
        table.setdefault(key, []).append(record["id"])
    for key, ids in table.items():
        ids.sort(key=lambda rid: (-records[rid]["latency"],
                                  records[rid]["ts"], rid))
        gap_ids = [rid for rid in ids if records[rid]["broken"] == 1]
        gaps[key] = gap_ids
        gap_lat[key] = [records[rid]["latency"] for rid in gap_ids]
    return {
        "records": list(records),
        "by_id": {record["id"]: record for record in records},
        "table": table,
        "gaps": gaps,
        "gap_lat": gap_lat,
        "buckets": sorted(table),
    }


def dump(index):
    """Write the table out as bytes.

    Deterministic by construction: no timestamp, sorted keys, positional rows
    that carry the record's real loss mark.
    """
    payload = {
        "m": _MAGIC,
        "r": [[record["id"], record["probe"], record["pid"], record["seq"],
               record["ts"], record["opcode"], record["latency"], record["ret"],
               record["stack"], record["broken"]]
              for record in index["records"]],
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
    by_id = {record["id"]: record for record in records}
    gaps = {
        key: [rid for rid in ids if by_id[rid]["broken"] == 1]
        for key, ids in table.items()
    }
    gap_lat = {
        key: [by_id[rid]["latency"] for rid in gap_ids]
        for key, gap_ids in gaps.items()
    }
    return {
        "records": records,
        "by_id": by_id,
        "table": table,
        "gaps": gaps,
        "gap_lat": gap_lat,
        "buckets": sorted(table),
    }
