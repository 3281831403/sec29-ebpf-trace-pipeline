"""Adversarial cross-checks for every README acceptance clause.

Run from the repository root with:  python -I verify/check_contract.py

This script imports the public pipeline API only and re-derives every expectation
through independent logic copied from the test reference.  A failure here means a
README clause is not actually held even if the public tests are green.
"""

from __future__ import annotations

import itertools
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tools"))

import bench as b  # noqa: E402
from ringgap import Tally, index, pipeline  # noqa: E402

failures = []


def check(name, cond, detail=""):
    status = "ok  " if cond else "FAIL"
    print("[%s] %s %s" % (status, name, ("-- " + detail) if detail and not cond else ""))
    if not cond:
        failures.append(name)


def f1_ids(got_hits, want_hits):
    return b.f1(got_hits, want_hits)


# ---------------------------------------------------------------- small corpus
lines = b.batch_with_rejects(21, b.CORPUS, b.BAD)
reference = b.parse_reference(lines)
specs = b.make_specs(31, b.QUERIES)

# 对得上: every single query matches the reference exactly, not just on average.
state = pipeline.open_batch(lines, capacity=8)
worst = 1.0
for spec in specs:
    got = pipeline.ask(state, spec)["hits"]
    want = b.reference_hits(reference, spec)
    score = f1_ids(got, want)
    worst = min(worst, score)
    check("对得上 exact ids %s" % spec, b.ids(got) == b.ids(want))
    check("对得上 field-for-field %s" % spec, got == want)
check("对得上 mean >= 0.95", worst >= b.ACC_MIN, "worst f1=%r" % worst)

# 拒收: 18 broken lines all rejected, reason counts sum to 18, two per code.
faulty = pipeline.open_batch(b.bad_lines())
rep = pipeline.summary(faulty)
check("拒收 rejected==18", rep["rejected"] == 18)
check("拒收 accepted==0", rep["accepted"] == 0)
check("拒收 reasons sum 18", sum(rep["reject_reasons"].values()) == 18)
check("拒收 two per code", all(rep["reject_reasons"].get(code) == 2 for code in b.CODES),
      repr(rep["reject_reasons"]))
check("拒收 no records", rep["records"] == 0)
# rejected rows never appear in any answer.
accepted_ids = {r["id"] for r in faulty["records"]}
check("拒收 payload empty", not accepted_ids)

# 拒收 (malformed questions): 15 bad specs all refused, nothing moves.
probe = pipeline.open_batch(b.make_lines(22, 80), capacity=8)
before_text = pipeline.summary_text(probe)
before_bytes = index.dump(probe["index"])
before_stats = dict(probe["stats"])
before_slot = probe["slot"].counters()
leaked = 0
for spec in b.BAD_SPECS:
    answer = pipeline.ask(probe, spec)
    if answer.get("ok"):
        leaked += 1
        print("   leaked spec:", repr(spec))
check("拒收 malformed all refused", leaked == 0)
check("拒收 malformed stats unchanged", dict(probe["stats"]) == before_stats)
check("拒收 malformed slot unchanged", probe["slot"].counters() == before_slot)
check("拒收 malformed summary text unchanged", pipeline.summary_text(probe) == before_text)
check("拒收 malformed payload bytes unchanged", index.dump(probe["index"]) == before_bytes)

# 常驻: capacities 0/2/4/6 give identical entries in every arrival order.
base_specs = b.make_specs(41, 12)
permutations = [list(base_specs)]
rng = random.Random(99)
for _ in range(4):
    perm = list(base_specs)
    rng.shuffle(perm)
    permutations.append(perm)
canonical = {}
for spec in base_specs:
    canonical[(spec["probe"], spec["min_latency"], spec["take"])] = \
        b.ids(b.reference_hits(reference, spec))
for cap in b.CAPACITIES:
    for order_idx, order in enumerate(permutations):
        st = pipeline.open_batch(lines, capacity=cap)
        answers = {}
        for spec in order:
            key = (spec["probe"], spec["min_latency"], spec["take"])
            answers[key] = b.ids(pipeline.ask(st, spec)["hits"])
        same = all(answers[k] == canonical[k] for k in answers)
        check("常驻 cap=%d order=%d" % (cap, order_idx), same)

# 常驻: caller mutates a returned list; the next answer is unaffected.
st = pipeline.open_batch(lines, capacity=6)
spec = specs[0]
first = pipeline.ask(st, spec)["hits"]
first.clear()
first.append({"id": -1, "probe": "fake", "pid": 1, "seq": 1, "ts": 1,
              "opcode": "open", "latency": 1})
second = pipeline.ask(st, spec)["hits"]
check("常驻 mutation isolated",
      b.ids(second) == b.ids(b.reference_hits(reference, spec)))
check("常驻 no fake row", all(hit["id"] != -1 for hit in second))

# 常驻: smaller take is a prefix of the larger take.
for probe_name in b.PROBES:
    for floor in b.FLOORS:
        big = pipeline.open_batch(lines, capacity=0)
        full = pipeline.ask(big, b.spec_at(probe_name, floor, 40))["hits"]
        for k in (1, 2, 5, 10, 20):
            small = pipeline.ask(big, b.spec_at(probe_name, floor, k))["hits"]
            check("常驻 prefix %s f=%d k=%d" % (probe_name, floor, k),
                  small == full[:k])

# 复问: second pass <=5% units of first pass, entries identical.
warm = pipeline.open_batch(lines, capacity=8)
warm_specs = [b.spec_at(b.BUCKETS[i % 3], b.FLOORS[i % 4], 5) for i in range(8)]
first = [pipeline.ask(warm, s)["hits"] for s in warm_specs]
first_cost = warm["tally"].units
second = [pipeline.ask(warm, s)["hits"] for s in warm_specs]
second_cost = warm["tally"].units - first_cost
ratio = 0.0 if first_cost == 0 else second_cost / first_cost
check("复问 warm ratio <= 0.05", ratio <= b.WARM_RATIO_MAX, "ratio=%r" % ratio)
check("复问 identical entries", [b.ids(x) for x in first] == [b.ids(x) for x in second])
check("复问 deep equal", first == second)

# 落盘: byte budget, round-trip answers, idempotent rewrite.
data = index.dump(state["index"])
check("落盘 bytes <= 23211", len(data) <= b.BYTES_MAX, str(len(data)))
restored = pipeline.restore(data, capacity=8)
rt_specs = b.make_specs(51, 10)
for spec in rt_specs:
    before = pipeline.ask(state, spec)["hits"]
    after = pipeline.ask(restored, spec)["hits"]
    check("落盘 round-trip %s" % spec, before == after)
data2 = index.dump(restored["index"])
check("落盘 rewrite identical", data == data2)
check("落盘 no timestamp field", b"t_at" not in data and b"time" not in data)

# 复建: same batch persisted twice is byte and text identical; 11 summary keys.
one = pipeline.open_batch(b.make_lines(23, b.CORPUS), capacity=8)
two = pipeline.open_batch(b.make_lines(23, b.CORPUS), capacity=8)
check("复建 payload identical", index.dump(one["index"]) == index.dump(two["index"]))
check("复建 summary text identical",
      pipeline.summary_text(one) == pipeline.summary_text(two))
check("复建 11 summary keys", set(pipeline.summary(one)) == b.EXPECTED_FIELDS)
check("复建 version 1", pipeline.summary(one)["version"] == "1")

# 交账: build budget and accept/reject counts on the noisy batch.
tally = Tally()
built = pipeline.open_batch(lines, capacity=8, tally=tally)
check("交账 build units <= 2552", tally.units <= b.BUILD_MAX, str(tally.units))
rep = pipeline.summary(built)
check("交账 accepted 402", rep["accepted"] == b.ACCEPTED)
check("交账 rejected 18", rep["rejected"] == b.BAD)
check("交账 records 402", rep["records"] == b.ACCEPTED)
check("交账 reasons sum 18", sum(rep["reject_reasons"].values()) == 18)

# ---------------------------------------------------------------- large corpus
large_lines = b.batch_with_rejects(71, b.LARGE_CORPUS, b.LARGE_BAD)
large_ref = b.parse_reference(large_lines)
large_specs = b.make_specs(201, b.LARGE_QUERIES)
large = pipeline.open_batch(large_lines, capacity=8)
large_worst = 1.0
for spec in large_specs:
    got = pipeline.ask(large, spec)["hits"]
    want = b.reference_hits(large_ref, spec)
    large_worst = min(large_worst, f1_ids(got, want))
    check("放大 exact %s" % spec["probe"], got == want)
check("放大 f1 >= 0.95", large_worst >= b.ACC_MIN)
check("放大 units <= 7661", large["tally"].units <= b.LARGE_QOPS_MAX,
      str(large["tally"].units))
lrep = pipeline.summary(large)
check("放大 accepted 4020", lrep["accepted"] == b.LARGE_ACCEPTED)
check("放大 rejected 180", lrep["rejected"] == b.LARGE_BAD)
check("放大 reason sum 180", sum(lrep["reject_reasons"].values()) == b.LARGE_BAD)

# 放大 memory peak.
import gc  # noqa: E402
import tracemalloc  # noqa: E402
memory_lines = b.batch_with_rejects(72, b.LARGE_CORPUS, b.LARGE_BAD)
gc.collect()
tracemalloc.start()
memory_state = pipeline.open_batch(memory_lines, capacity=8)
for spec in b.make_specs(202, 100):
    pipeline.ask(memory_state, spec)
peak = tracemalloc.get_traced_memory()[1]
tracemalloc.stop()
check("放大 peak <= 2614279", peak <= b.LARGE_MEM_MAX, str(peak))

# Upper-case opcode folding: fully shouted batch behaves identically.
shouted = b.fold_lines(33, 300)
quiet = b.make_lines(33, 300)
st_shout = pipeline.open_batch(shouted)
st_quiet = pipeline.open_batch(quiet)
check("折叠 opcode accept counts",
      pipeline.summary(st_shout)["accepted"] == pipeline.summary(st_quiet)["accepted"] == 300)
for spec in b.make_specs(61, 10):
    check("折叠 opcode answers",
          pipeline.ask(st_shout, spec)["hits"] == pipeline.ask(st_quiet, spec)["hits"])

# Slot counters sanity: hits + misses == distinct answered requests, capacity 0 never stores.
for cap in (0, 2, 4, 6):
    st = pipeline.open_batch(lines, capacity=cap)
    for spec in specs:
        pipeline.ask(st, spec)
    ctr = st["slot"].counters()
    check("slot cap=%d counters" % cap, ctr["hits"] + ctr["misses"] == len(specs))
    if cap == 0:
        check("slot cap=0 empty", ctr["size"] == 0 and ctr["hits"] == 0)

print()
if failures:
    print("%d FAILURES:" % len(failures))
    for name in failures:
        print("  -", name)
    raise SystemExit(1)
print("ALL CONTRACT CHECKS PASSED")
