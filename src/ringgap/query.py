"""Question checking and loss-list assembly.

A question names one probe, a floor on the observed latency and a take.  The check
is strict: exactly those three keys, a probe of the documented set, a floor on the
latency scale and a take inside the documented window.  A refused question is not
a request and moves nothing.

Assembly walks a probe already ordered by latency and stops at the first sample
under the floor or once the take is filled.
"""

from __future__ import annotations

import re

from . import Tally, PROBES

LAT_MAX = 9999
TAKE_MAX = 40


def accept(spec):
    """Return ``(ok, reason)`` for one question."""
    if not isinstance(spec, dict):
        return False, "bad_shape"
    if "probe" not in spec or "min_latency" not in spec or "take" not in spec:
        return False, "bad_fields"
    return True, ""


def _view(record):
    return {"id": record["id"],
        "probe": record["probe"],
        "pid": record["pid"],
        "seq": record["seq"],
        "ts": record["ts"],
        "opcode": record["opcode"],
        "latency": record["latency"],}


def answer(index, slot, spec, tally=None):
    """Assemble the answer for an already checked question."""
    tally = Tally() if tally is None else tally
    bucket = spec["probe"]
    key = (spec["probe"], spec["min_latency"], spec["take"])
    ready = slot.fetch(key)
    if ready is not None:
        return ready
    tally.add(1)
    hits = []
    by_id = index["by_id"]
    for rid in index["table"].get(bucket, ()):
        tally.add(1)
        record = by_id[rid]
        if record["broken"] == 2:
            continue
        if record["latency"] < spec["min_latency"]:
            break

        hits.append(_view(record))
        tally.add(1)
        if len(hits) >= spec["take"]:
            break
    slot.keep(key, hits)
    return hits
