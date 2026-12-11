"""Print every counted target beside its limit for this repository.

Usage, from the repository root::

    python tools/bench.py

The batch is generated below, so a reading moves only when the implementation
moves.  One line per target: value, comparison, limit, verdict.  The final line
is the same set of readings as JSON.
"""

from __future__ import annotations

import gc
import json
import random
import re
import sys
import tracemalloc
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from ringgap import Tally, index, pipeline  # noqa: E402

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


def readings():
    out = []
    lines = batch_with_rejects(21, CORPUS, BAD)
    reference = parse_reference(lines)

    tally = Tally()
    state = pipeline.open_batch(lines, capacity=CAPACITY, tally=tally)
    out.append(("intake units", tally.units, "<=", BUILD_MAX))
    report = pipeline.summary(state)
    out.append(("accepted records", report["accepted"], "==", ACCEPTED))
    out.append(("payload bytes", len(index.dump(state["index"])), "<=", BYTES_MAX))

    asked = pipeline.open_batch(lines, capacity=CAPACITY)
    scores = []
    for spec in make_specs(31, QUERIES):
        scores.append(f1(pipeline.ask(asked, spec)["hits"], reference_hits(reference, spec)))
    out.append(("mean overlap", round(sum(scores) / len(scores), 4), ">=", ACC_MIN))
    out.append(("question units", asked["tally"].units, "<=", QOPS_MAX))

    tight = pipeline.open_batch(lines, capacity=CAPACITY)
    for spec in make_specs(32, QUERIES, take=1):
        pipeline.ask(tight, spec)
    out.append(("take1 units", tight["tally"].units, "<=", QOPS_ONE_MAX))

    warm = pipeline.open_batch(lines, capacity=CAPACITY)
    warm_specs = [spec_at(BUCKETS[i % 3], FLOORS[i % 4], 5) for i in range(8)]
    before = warm["tally"].units
    first = [pipeline.ask(warm, spec)["hits"] for spec in warm_specs]
    first_cost = warm["tally"].units - before
    before = warm["tally"].units
    second = [pipeline.ask(warm, spec)["hits"] for spec in warm_specs]
    second_cost = warm["tally"].units - before
    out.append(("warm ratio", round(0.0 if not first_cost else second_cost / first_cost, 3),
                "<=", WARM_RATIO_MAX))
    wrong = sum(
        1 for spec, hits in zip(warm_specs, second)
        if ids(hits) != ids(reference_hits(reference, spec))
    )
    out.append(("warm mismatch", wrong + (0 if first == second else 1), "==", 0))

    large_lines = batch_with_rejects(71, LARGE_CORPUS, LARGE_BAD)
    large_reference = parse_reference(large_lines)
    large = pipeline.open_batch(large_lines, capacity=CAPACITY)
    large_scores = []
    for spec in make_specs(201, LARGE_QUERIES):
        large_scores.append(
            f1(pipeline.ask(large, spec)["hits"], reference_hits(large_reference, spec))
        )
    out.append(("tenfold overlap", round(sum(large_scores) / len(large_scores), 4),
                ">=", ACC_MIN))
    out.append(("tenfold units", large["tally"].units, "<=", LARGE_QOPS_MAX))

    memory_lines = batch_with_rejects(72, LARGE_CORPUS, LARGE_BAD)
    gc.collect()
    tracemalloc.start()
    memory_state = pipeline.open_batch(memory_lines, capacity=CAPACITY)
    for spec in make_specs(202, 100):
        pipeline.ask(memory_state, spec)
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    out.append(("tenfold peak", peak, "<=", LARGE_MEM_MAX))

    faulty = pipeline.open_batch(bad_lines())
    out.append(("faulty refused", pipeline.summary(faulty)["rejected"], "==", 18))

    probe = pipeline.open_batch(make_lines(22, 80), capacity=CAPACITY)
    leaked = 0
    for spec in BAD_SPECS[:12]:
        try:
            answer = pipeline.ask(probe, spec)
            if answer.get("ok"):
                leaked += 1
        except Exception:
            leaked += 1
    out.append(("invalid accepted", leaked, "==", 0))

    one = pipeline.open_batch(make_lines(23, CORPUS), capacity=CAPACITY)
    two = pipeline.open_batch(make_lines(23, CORPUS), capacity=CAPACITY)
    out.append(("same payload", 1 if index.dump(one["index"]) == index.dump(two["index"]) else 0,
                "==", 1))
    out.append(("same summary", 1 if pipeline.summary_text(one) == pipeline.summary_text(two) else 0,
                "==", 1))
    out.append(("summary keys", len(pipeline.summary(one)), "==", len(EXPECTED_FIELDS)))
    return out


def main():
    print("%-22s %14s   %-12s %s" % ("target", "value", "threshold", "verdict"))
    failures = 0
    try:
        measured = readings()
    except Exception as exc:  # pragma: no cover - the shipped build can raise
        print("measurement failed: %r" % (exc,))
        return 1
    metrics = {}
    for name, value, op, limit in measured:
        if op == "<=":
            ok = value <= limit
        elif op == ">=":
            ok = value >= limit
        else:
            ok = value == limit
        failures += 0 if ok else 1
        metrics[name] = value
        print("%-22s %14s   %-12s %s" % (name, value, op + " " + str(limit),
                                         "PASS" if ok else "FAIL"))
    print("\n%d/%d targets met" % (len(measured) - failures, len(measured)))
    print("METRICS " + json.dumps(metrics, sort_keys=True))
    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())
