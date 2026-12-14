"""Compare observed GFX100S AVC CR14 retirements with successful YC read responses.

A late RLAST for a strictly older accepted request is a counterexample to
a drain covering that request at the observed interface. An absence of such
a witness proves nothing about the instruction. Only bus and restart times
are used for margins. See docs/AVC控制寄存器与源读返回.md for the JSONL format.
"""

import argparse
from collections import defaultdict, deque
from dataclasses import dataclass
import json
from pathlib import Path

from match_avc_counter_samples import core_id
from match_avc_yc_transactions import match, require


@dataclass
class Read:
    core: int
    group: int
    port: str
    bus_id: int
    address: int
    ar: int
    rlast: int = -1


def witness(b):
    return dict(
        core=b.core,
        group=b.group,
        port=b.port,
        id=b.bus_id,
        addr=hex(b.address),
        ar_tick=b.ar,
        rlast_tick=b.rlast,
    )


def compare(records):
    it = iter(records)
    h = next(it, {})
    require(
        h.get("kind") == "capture"
        and h.get("empty_at_start") is True
        and h.get("attributed_cores") is True
        and h.get("observed_retirement") is True,
        "require empty start, independent core attribution and explicit retirement",
    )
    err = h.get("timestamp_error_ticks")
    require(err is None or type(err) is int and err >= 0, "invalid timestamp error")
    height = h["height"]
    require(type(height) is int and height in (2160, 2912), "invalid source height")
    last = {2160: 67, 2912: 91}[height]
    active = {}
    used = set()
    probes = []
    pending = defaultdict(deque)
    reads = []
    coverage = defaultdict(int)

    def mark(e):
        token = e["token"]
        require(
            isinstance(token, str)
            and token
            and e["input_frame"] == h["source_frame"]
            and type(e["value"]) is int
            and e["value"] == 0,
            "unmatched CR14 identity or value",
        )
        c = core_id(e)
        group = e["group"]
        pc = e["pc"]
        require(
            type(pc) is int
            and 0 <= pc < 0x40000
            and (group is None or type(group) is int and 0 <= group <= last),
            "invalid AVC PC or group",
        )
        if pc == 0x2D236:
            require(group is not None and group <= (height - 1) // 32, "wrong TRANS row group")
        if pc == 0xA5D7:
            require(group == last, "wrong terminal OUTPUT group")
        ident = (c, pc, group)
        if e["phase"] == "enter":
            require(token not in used, "duplicate CR14 token")
            used.add(token)
            active[token] = (ident, e["tick"])
        else:
            require(e["phase"] == "retire" and token in active, "missing CR14 entry")
            old, t = active.pop(token)
            require(ident == old, "CR14 entry/retirement mismatch")
            probes.append(dict(token=token, core=c, pc=hex(pc), group=group, enter=t, retire=e["tick"]))

    def events():
        yield h
        prev = -1
        for e in it:
            k, t = e["kind"], e["tick"]
            require(type(t) is int and t >= prev and e["clock"] == h["clock"], "unordered or different clock")
            prev = t
            if k == "cr14":
                mark(e)
                continue
            # Let the existing matcher validate the burst, RLAST, geometry and response
            # before using the same event in the independent per-core analysis.
            yield e
            if k == "ar":
                read = None
                if e["input_frame"] == h["source_frame"]:
                    g = e["group"]
                    require(type(g) is int and 0 <= g <= (height - 1) // 32, "invalid source group")
                    read = Read(core_id(e), g, e["port"], e["id"], e["addr"], t)
                    reads.append(read)
                    # Count each visible 8-byte tile once. Every request must
                    # later close successfully, even if its tiles were repeats.
                    off = e["addr"] - h["physical_yc"]
                    end = off + e["beats"] * e["beat_bytes"]
                    while off < end:
                        pair, col = divmod(off, h["pair_pitch"])
                        size = min(end - off, h["pair_pitch"] - col)
                        n = min(size, 4 * h["width"] - col) // 8
                        if n > 0 and pair < height // 2:
                            coverage[pair] |= ((1 << n) - 1) << (col // 8)
                        off += size
                pending[e["port"], e["id"]].append(read)
            elif k == "r" and e["last"]:
                read = pending[e["port"], e["id"]].popleft()
                if read is not None:
                    read.rlast = t
            elif k == "end":
                require(not any(True for _ in it), "records after end")
                return

    timing = match(events())
    require(probes and not active, "missing or incomplete CR14 sample")
    require(not any(pending.values()) and all(b.rlast >= b.ar for b in reads), "open bus transaction")
    complete = all(coverage[i] == (1 << (h["width"] // 2)) - 1 for i in range(height // 2))
    # Sweep accepted requests once. Only an AR strictly before entry and
    # RLAST strictly after retirement survive the two endpoint errors.
    latest = {}
    index = 0
    for p in sorted(probes, key=lambda v: v["enter"]):
        p["late_older_read_by_core"] = None
        if err is None:
            continue
        while index < len(reads) and reads[index].ar + 2 * err < p["enter"]:
            b = reads[index]
            if b.core not in latest or b.rlast > latest[b.core].rlast:
                latest[b.core] = b
            index += 1
        late = {str(c): witness(b) for c, b in sorted(latest.items()) if b.rlast > p["retire"] + 2 * err}
        p["late_older_read_by_core"] = late
        p["counterexample_same_core"] = str(p["core"]) in late
        p["counterexample_any_core"] = bool(late)
    lower = {}
    for name in ("row", "frame"):
        lower[name] = None
        if err is not None and (name == "row" or complete):
            delta = timing[name + "_margin"]["ticks"] - 2 * err
            lower[name] = dict(ticks=delta, ms=1000 * delta / h["hz"])
    return dict(
        origin=h["origin"],
        visible_frame_covered=complete,
        per_event_error_ticks=err,
        samples=probes,
        observed_lower_bounds=lower,
        timing_from_transactions=timing,
    )


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("capture", type=Path)
    args = cli.parse_args()
    try:
        with args.capture.open() as f:
            out = compare(json.loads(line) for line in f if line.strip())
    except (OSError, ValueError, KeyError, TypeError) as exc:
        cli.exit(2, f"Cannot compare capture: {exc}\n")
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
