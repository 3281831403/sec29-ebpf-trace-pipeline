"""Kernel trace loss review over a stream of probe samples.

Stages exchange plain dicts.  These shapes are the frozen contract:

    Record = {"id": int, "probe": str, "pid": int, "seq": int, "ts": int,
              "opcode": str, "latency": int, "ret": int, "stack": str,
              "broken": int}
    Hit    = {"id": int, "probe": str, "pid": int, "seq": int, "ts": int,
              "opcode": str, "latency": int}
    Spec   = {"probe": str, "min_latency": int, "take": int}

``probe`` is one of :data:`PROBES`.  ``seq`` counts samples inside one stream of
one probe and one process.  ``ts`` is a monotonic microsecond stamp.  ``latency``
is the observed duration and doubles as the triage weight.  ``broken`` is one when
the stream shows that samples were lost around this one.

Stages charge abstract units for the items they touch.  A caller may pass a
:class:`Tally`; without one a throw-away tally is charged, so accounting never
survives a call and two runs of one batch read the same.
"""

from __future__ import annotations

__all__ = ["Tally", "PROBES", "__version__"]

__version__ = "1"

PROBES = ("sys_enter", "sys_exit", "sched_sw", "page_fault", "tcp_retx", "mm_fault")


class Tally:
    """Abstract work units charged by the stages that touch items."""

    __slots__ = ("units",)

    def __init__(self):
        self.units = 0

    def add(self, amount=1):
        amount = int(amount)
        if amount > 0:
            self.units += amount

    def reset(self):
        self.units = 0

    def __repr__(self):  # pragma: no cover - debugging aid
        return "Tally(units=%d)" % self.units
