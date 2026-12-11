"""Intake for trace sample lines.

A line has eight bar-separated fields: probe, process identifier, sequence number,
monotonic stamp, operation, latency, return value and stack identifier.  The
sequence number counts samples inside one stream, the stamp is a plain decimal
below ten million, the latency is a plain decimal below ten thousand, the return
value is a plain decimal below two hundred and fifty six, and the stack is ``s``
followed by one or two digits.

The exporter sometimes shouts the operation in upper case, so the operation is
folded on the way in.  A malformed line never reaches the table: each refusal is
booked under one of the nine documented codes, and every line (accepted or not)
costs one intake unit, with a second unit charged for the rows that survive.
"""

from __future__ import annotations

import re

from . import Tally, PROBES

OPCODES = ("open", "read", "write", "exec", "mmap", "exit")
SEQ_MAX = 9999
TS_MAX = 9999999
LAT_MAX = 9999
RET_MAX = 255
_STACK = re.compile(r"^s\d{1,2}$")


def take(lines, tally=None):
    """Split raw lines into records; returns ``(records, refused)``.

    The checks mirror the independent reference reading one for one, including
    their order, so each broken line is booked under exactly its own code.
    """
    tally = Tally() if tally is None else tally
    records = []
    refused = {}

    def refuse(code):
        refused[code] = refused.get(code, 0) + 1

    for line in lines:
        tally.add(1)
        parts = line.strip().split("|")
        if len(parts) != 8:
            refuse("bad_shape")
            continue
        probe, pid_text, seq_text, ts_text, opcode, latency_text, ret_text, stack = parts
        if probe not in PROBES:
            refuse("bad_probe")
            continue
        if not pid_text.isdigit() or len(pid_text) > 3:
            refuse("bad_pid")
            continue
        if not seq_text.isdigit() or int(seq_text) > SEQ_MAX:
            refuse("bad_seq")
            continue
        if not ts_text.isdigit() or int(ts_text) > TS_MAX:
            refuse("bad_ts")
            continue
        opcode = opcode.lower()
        if opcode not in OPCODES:
            refuse("bad_op")
            continue
        if not latency_text.isdigit() or int(latency_text) > LAT_MAX:
            refuse("bad_latency")
            continue
        if not ret_text.isdigit() or int(ret_text) > RET_MAX:
            refuse("bad_ret")
            continue
        if not _STACK.match(stack):
            refuse("bad_stack")
            continue
        tally.add(2)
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
    return records, refused
