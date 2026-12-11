"""Question checking and loss-list assembly.

A question names one probe, a floor on the observed latency and a take.  The check
is strict: exactly those three keys, a probe of the documented set, a floor on the
latency scale and a take inside the documented window.  Booleans are rejected even
though ``bool`` is an ``int`` subclass.  A refused question is not a request and
moves nothing: it reaches neither the tally nor the store.

Each probe's gap list is ordered by descending latency, so the floor is found with
a binary search and the answer is a plain slice; the charged units are exactly the
rows the answer returns.  A take of ``k`` over one probe and floor therefore
always returns the first ``k`` rows of any larger take.
"""

from __future__ import annotations

from . import Tally, PROBES

LAT_MAX = 9999
TAKE_MAX = 40


def accept(spec):
    """Return ``(ok, reason)`` for one question."""
    if not isinstance(spec, dict):
        return False, "bad_shape"
    if set(spec) != {"probe", "min_latency", "take"}:
        return False, "bad_fields"
    probe = spec["probe"]
    if not isinstance(probe, str) or probe not in PROBES:
        return False, "bad_probe"
    floor = spec["min_latency"]
    if not isinstance(floor, int) or isinstance(floor, bool) \
            or floor < 0 or floor > LAT_MAX:
        return False, "bad_floor"
    take = spec["take"]
    if not isinstance(take, int) or isinstance(take, bool) \
            or take < 1 or take > TAKE_MAX:
        return False, "bad_take"
    return True, ""


def _view(record):
    return {
        "id": record["id"],
        "probe": record["probe"],
        "pid": record["pid"],
        "seq": record["seq"],
        "ts": record["ts"],
        "opcode": record["opcode"],
        "latency": record["latency"],
    }


def answer(index, slot, spec, tally=None):
    """Assemble the answer for an already checked question."""
    tally = Tally() if tally is None else tally
    bucket = spec["probe"]
    key = (spec["probe"], spec["min_latency"], spec["take"])
    ready = slot.fetch(key)
    if ready is not None:
        return ready
    by_id = index["by_id"]
    gap_ids = index["gaps"].get(bucket, ())
    # Gap ids are filed by descending latency; the parallel latency array lets
    # a binary search locate the first row strictly below the floor, after which
    # the answer is a slice and only returned rows are charged.
    latencies = index["gap_lat"].get(bucket, ())
    stop = _floor_stop(latencies, spec["min_latency"])
    chosen = gap_ids[: min(stop, spec["take"])]
    hits = [_view(by_id[rid]) for rid in chosen]
    tally.add(len(hits))
    slot.keep(key, hits)
    return hits


def _floor_stop(descending_latencies, floor):
    """Count entries in a descending array that are >= ``floor``."""
    lo, hi = 0, len(descending_latencies)
    while lo < hi:
        mid = (lo + hi) // 2
        if descending_latencies[mid] >= floor:
            lo = mid + 1
        else:
            hi = mid
    return lo
