"""Public checks for the trace loss review.

The samples below are generated deterministically, so a failure is reproducible.
Nothing here measures a budget; these checks pin the contract the counted targets
rest on: what a batch reports about itself, what a loss row looks like, how the
latency floor narrows a probe, and that a broken line never reaches the table.
"""

from __future__ import annotations

import json
import random
import re

from ringgap import pipeline

CORPUS = 420
BAD = 18
QUERIES = 34
CAPACITY = 8

LARGE_CORPUS = 4200
LARGE_BAD = 180
LARGE_QUERIES = 340

ACC_MIN = 0.95
QOPS_MAX = 1181
QOPS_ONE_MAX = 277
WARM_RATIO_MAX = 0.05
BYTES_MAX = 23211
BUILD_MAX = 2552
LARGE_QOPS_MAX = 7661
LARGE_MEM_MAX = 2614279
ACCEPTED = CORPUS - BAD
LARGE_ACCEPTED = LARGE_CORPUS - LARGE_BAD

CAPACITIES = (0, 2, 4, 6)

PROBES = ("sys_enter", "sys_exit", "sched_sw", "page_fault", "tcp_retx",
          "mm_fault")
BUCKETS = PROBES
OPCODES = ("open", "read", "write", "exec", "mmap", "exit")
FLOORS = (0, 200, 500, 800)
TAKE_MAX = 40
SEQ_MAX = 9999
TS_MAX = 9999999
LAT_MAX = 9999
RET_MAX = 255

_STACK = re.compile(r"^s\d{1,2}$")

EXPECTED_FIELDS = {
    "accepted",
    "rejected",
    "reject_reasons",
    "records",
    "probes",
    "requests",
    "hits",
    "slot_hits",
    "slot_misses",
    "top_ops",
    "version",
}
HIT_FIELDS = {"id", "probe", "pid", "seq", "ts", "opcode", "latency"}
CODES = ("bad_shape", "bad_probe", "bad_pid", "bad_seq", "bad_ts", "bad_op",
         "bad_latency", "bad_ret", "bad_stack")


def make_lines(seed, n):
    """Deterministic samples: every stream counts upward, a few skip or step back."""
    rng = random.Random(seed)
    state = {}
    out = []
    for _ in range(n):
        probe = rng.choice(PROBES)
        pid = 400 + rng.randrange(0, 10)
        slot = state.get((probe, pid))
        if slot is None:
            seq = rng.randrange(0, 5)
            ts = rng.randrange(0, 1000)
            seen = 0
        else:
            prev_seq, prev_ts, seen = slot
            seq = prev_seq + 1
            ts = prev_ts + rng.randrange(1, 60)
            if seen % 6 == 5:
                seq += 1 + rng.randrange(0, 2)
            elif seen % 13 == 9:
                ts = max(0, ts - rng.randrange(1, 40))
        opcode = rng.choice(OPCODES)
        latency = rng.randrange(0, 10000)
        ret = rng.randrange(0, 256)
        stack = "s%d" % rng.randrange(80)
        op_text = opcode.upper() if rng.random() < 0.08 else opcode
        out.append("|".join([probe, str(pid), str(seq), str(ts), op_text,
                             str(latency), str(ret), stack]))
        state[(probe, pid)] = (seq, ts, seen + 1)
    return out


def bad_lines():
    """Eighteen broken lines: two by each of the nine refusal codes."""
    return [
        "sys_enter|120|7|9000|open|120|s3",
        "sys_enter|120|7|9000|open|120|0|s3|x",
        "sys_open|120|7|9000|open|120|0|s3",
        "SYS_ENTER|120|7|9000|open|120|0|s3",
        "sys_enter|abcd|7|9000|open|120|0|s3",
        "sys_enter|1200|7|9000|open|120|0|s3",
        "sys_enter|120|10000|9000|open|120|0|s3",
        "sys_enter|120|-1|9000|open|120|0|s3",
        "sys_enter|120|7|10000000|open|120|0|s3",
        "sys_enter|120|7|now|open|120|0|s3",
        "sys_enter|120|7|9000|close|120|0|s3",
        "sys_enter|120|7|9000||120|0|s3",
        "sys_enter|120|7|9000|open|10000|0|s3",
        "sys_enter|120|7|9000|open|9x|0|s3",
        "sys_enter|120|7|9000|open|120|256|s3",
        "sys_enter|120|7|9000|open|120|-1|s3",
        "sys_enter|120|7|9000|open|120|0|stack3",
        "sys_enter|120|7|9000|open|120|0|",
    ]


def malformed_18():
    """Eighteen broken lines with the same spread as :func:`bad_lines`."""
    return list(bad_lines())


def batch_with_rejects(seed, total, bad):
    """A batch of ``total`` lines that carries ``bad`` broken ones."""
    good = make_lines(seed, total - bad)
    noisy = (bad_lines() * ((bad + 17) // 18))[:bad]
    half = len(good) // 2
    return good[:half] + noisy + good[half:]


def fold_lines(seed, n):
    """The batch with every operation shouted."""
    out = []
    for line in make_lines(seed, n):
        parts = line.split("|")
        parts[4] = parts[4].upper()
        out.append("|".join(parts))
    return out


def parse_reference(lines):
    """Independent reading of a batch, used as ground truth."""
    records = []
    for line in lines:
        parts = line.strip().split("|")
        if len(parts) != 8:
            continue
        probe, pid_text, seq_text, ts_text, opcode, latency_text, ret_text, stack = parts
        if probe not in PROBES:
            continue
        if not pid_text.isdigit() or len(pid_text) > 3:
            continue
        if not seq_text.isdigit() or int(seq_text) > SEQ_MAX:
            continue
        if not ts_text.isdigit() or int(ts_text) > TS_MAX:
            continue
        opcode = opcode.lower()
        if opcode not in OPCODES:
            continue
        if not latency_text.isdigit() or int(latency_text) > LAT_MAX:
            continue
        if not ret_text.isdigit() or int(ret_text) > RET_MAX:
            continue
        if not _STACK.match(stack):
            continue
        records.append({
            "id": len(records),
            "probe": probe,
            "pid": int(pid_text),
            "seq": int(seq_text),
            "ts": int(ts_text),
            "opcode": opcode,
            "latency": int(latency_text),
            "ret": int(ret_text),
            "stack": stack,
            "broken": 0,
        })
    _resolve(records)
    return records


def _resolve(records):
    streams = {}
    for record in records:
        streams.setdefault((record["probe"], record["pid"]), []).append(record)
    for stream in streams.values():
        stream.sort(key=lambda record: (record["seq"], record["id"]))
        last_seq = None
        last_ts = -1
        for record in stream:
            lost = last_seq is not None and record["seq"] != last_seq + 1
            stepped = record["ts"] < last_ts
            record["broken"] = 1 if (lost or stepped) else 0
            last_seq = record["seq"]
            last_ts = record["ts"]


def _hit(record):
    return {
        "id": record["id"],
        "probe": record["probe"],
        "pid": record["pid"],
        "seq": record["seq"],
        "ts": record["ts"],
        "opcode": record["opcode"],
        "latency": record["latency"],
    }


def reference_hits(records, spec):
    got = [
        _hit(record) for record in records
        if record["probe"] == spec["probe"]
        and record["broken"] == 1
        and record["latency"] >= spec["min_latency"]
    ]
    got.sort(key=lambda hit: (-hit["latency"], hit["ts"], hit["id"]))
    return got[: spec["take"]]


def spec_at(probe, floor, take):
    return {"probe": probe, "min_latency": floor, "take": take}


def make_specs(seed, n, take=5):
    rng = random.Random(seed)
    return [spec_at(rng.choice(PROBES), rng.choice(FLOORS), take) for _ in range(n)]


def f1(got, want):
    got_ids = {hit["id"] for hit in got}
    want_ids = {hit["id"] for hit in want}
    if not want_ids:
        return 1.0 if not got_ids else 0.0
    if not got_ids:
        return 0.0
    common = len(got_ids & want_ids)
    if not common:
        return 0.0
    precision = common / len(got_ids)
    recall = common / len(want_ids)
    return 2 * precision * recall / (precision + recall)


def ids(hits):
    return [hit["id"] for hit in hits]


BAD_SPECS = [
    "not a question",
    None,
    17,
    {},
    {"probe": PROBES[0], "min_latency": 0},
    {"probe": PROBES[0], "min_latency": 0, "take": 5, "extra": 1},
    {"probe": "", "min_latency": 0, "take": 5},
    {"probe": "sys_open", "min_latency": 0, "take": 5},
    {"probe": PROBES[0], "min_latency": 0, "take": 0},
    {"probe": PROBES[0], "min_latency": 0, "take": 41},
    {"probe": PROBES[0], "min_latency": -1, "take": 5},
    {"probe": PROBES[0], "min_latency": 10000, "take": 5},
    {"probe": PROBES[0], "min_latency": True, "take": 5},
    {"probe": PROBES[0], "min_latency": 0, "take": True},
    {"probe": 3, "min_latency": 0, "take": 5},
]


def test_batch_reports_clean_and_broken_lines():
    lines = make_lines(11, 46) + bad_lines()
    state = pipeline.open_batch(lines)
    report = pipeline.summary(state)
    assert report["accepted"] == 46
    assert report["rejected"] == 18
    assert report["records"] == 46
    assert sum(report["reject_reasons"].values()) == 18


def test_hit_shape_and_ranking():
    lines = make_lines(12, 420)
    reference = parse_reference(lines)
    state = pipeline.open_batch(lines)
    spec = spec_at(BUCKETS[0], 0, 5)
    answer = pipeline.ask(state, spec)
    assert answer["ok"] is True
    hits = answer["hits"]
    assert isinstance(hits, list)
    want = reference_hits(reference, spec)
    assert want
    assert [hit["id"] for hit in hits] == [hit["id"] for hit in want]
    for hit in hits:
        assert set(hit) == HIT_FIELDS
        assert isinstance(hit["id"], int) and not isinstance(hit["id"], bool)
        assert isinstance(hit["latency"], int)
        assert hit["probe"] == BUCKETS[0]
    order = [(-hit["latency"], hit["ts"], hit["id"]) for hit in hits]
    assert order == sorted(order)


def test_floor_narrows_the_bucket():
    lines = make_lines(13, 160)
    reference = parse_reference(lines)
    state = pipeline.open_batch(lines)
    spec = spec_at(BUCKETS[1], FLOORS[2], 8)
    got = pipeline.ask(state, spec)["hits"]
    assert [hit["id"] for hit in got] == [hit["id"] for hit in reference_hits(reference, spec)]
    assert all(hit["latency"] >= FLOORS[2] for hit in got)


def test_broken_lines_stay_out_of_the_payload():
    good = make_lines(14, 24)
    lines = good[:12] + bad_lines() + good[12:]
    state = pipeline.open_batch(lines)
    report = pipeline.summary(state)
    assert report["accepted"] == 24
    assert report["rejected"] == 18
    assert report["records"] == 24


def test_summary_column_set():
    lines = make_lines(15, 40)
    state = pipeline.open_batch(lines)
    report = pipeline.summary(state)
    assert set(report) == EXPECTED_FIELDS
    assert report["version"] == "1"
    assert report["accepted"] == 40
    assert isinstance(report["top_ops"], list)
    assert len(report["top_ops"]) <= 3
    assert json.loads(pipeline.summary_text(state)) == report
