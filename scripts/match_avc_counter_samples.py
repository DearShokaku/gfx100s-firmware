"""Compare sampled AVC bus counters with accepted transfers on the same clock.

Input is a normalized JSONL trace. Compare *independently* tagged streams,
not addresses inferred from byte totals. A compatible model is conditional on
complete coverage, sampling order, attribution and zero reporting lag. It
does not prove hardware semantics. See the AVC counter report for the format.
"""

import argparse
import json
from collections import Counter, defaultdict, deque
from dataclasses import dataclass
from itertools import combinations
from pathlib import Path

from match_avc_yc_transactions import match, require

READ, WRITE = 0xFF02B020, 0xFF02B024
CHANNELS = ("yc", "reference", "other")
PHASES = {READ: ("ar", "r", "rlast"), WRITE: ("aw", "w", "b")}
MASK = (1 << 32) - 1


@dataclass
class Burst:
    core: int
    traffic: str
    size: int
    beats: int
    left: int
    key: tuple


def core_id(e):
    c = e["core"]
    require(type(c) is int and 0 <= c < 4, "invalid recording core")
    return c


def candidates(totals, c, addr):
    for phase in PHASES[addr]:
        for scope, lane in (("local", c), ("all", None)):
            for count in range(1, len(CHANNELS) + 1):
                for names in combinations(CHANNELS, count):
                    value = sum(totals[phase, lane, name] for name in names)
                    yield "/".join((phase, scope, "+".join(names))), value


def compare_samples(records):
    """Sample on individual load boundaries. Forward the bus trace to the YC matcher."""
    it = iter(records)
    h = next(it, {})
    require(
        h.get("kind") == "capture"
        and h.get("complete_counter_domain") is True
        and h.get("empty_at_start") is True
        and h.get("continuous_counters") is True,
        "need full counter domain, initially empty queues and no reset",
    )
    prior = {}
    choices = {}
    counts = Counter()
    totals = Counter()
    reads, writes, acks = defaultdict(deque), defaultdict(deque), defaultdict(deque)
    coverage = defaultdict(int)
    error = h.get("timestamp_error_ticks")
    require(
        error is None or (type(error) is int and error >= 0), "invalid timestamp error"
    )

    def cover(e):
        # Track every visible 8-byte Y0L2 tile, without double-counting
        # retries or including row padding. Account at AR only because all
        # bursts must be matched to successful R beats before using this.
        offset = e["addr"] - h["physical_yc"]
        end = offset + e["beats"] * e["beat_bytes"]
        while offset < end:
            pair, col = divmod(offset, h["pair_pitch"])
            size = min(end - offset, h["pair_pitch"] - col)
            n = min(size, 4 * h["width"] - col) // 8
            if n > 0 and 0 <= pair < h["height"] // 2:
                coverage[pair] |= ((1 << n) - 1) << (col // 8)
            offset += size

    def account(b, phase, n):
        totals[phase, b.core, b.traffic] += n
        totals[phase, None, b.traffic] += n

    def observe(e):
        c = core_id(e)
        addr = e["addr"]
        v = e["value"]
        require(
            addr in PHASES and type(v) is int and 0 <= v <= MASK,
            "invalid raw counter sample",
        )
        key = c, addr
        values = dict(candidates(totals, c, addr))
        if key in prior:
            old, prev = prior[key]
            delta = ((v - old) * 8) & MASK
            choices[addr].intersection_update(
                model
                for model, value in values.items()
                if (value - prev[model]) & MASK == delta
            )
        else:
            choices.setdefault(addr, set(values))
        counts[key] += 1
        prior[key] = v, values

    def events():
        yield h
        last = -1
        last_sample = -1
        for e in it:
            t = e["tick"]
            k = e["kind"]
            require(
                type(t) is int and t >= last and e["clock"] == h["clock"],
                "bad trace clock/order",
            )
            if k == "counter":
                require(t > last, "ambiguous sample boundary")
                last_sample = t
                observe(e)
            else:
                require(t > last_sample, "transfer coincides with sample")
            last = t
            if k in ("ar", "aw"):
                s, n = e["beat_bytes"], e["beats"]
                port, a = e["port"], e["addr"]
                require(
                    type(s) is int
                    and s in (8, 16, 32, 64, 128)
                    and type(n) is int
                    and 0 < n <= 256
                    and type(a) is int
                    and a >= 0
                    and a % s == 0
                    and a // 4096 == (a + s * n - 1) // 4096
                    and e["burst"] == "INCR",
                    "expected full aligned bursts in one page",
                )
                b = Burst(core_id(e), e["traffic"], s, n, n, (port, e["id"]))
                require(b.traffic in CHANNELS, "unclassified traffic")
                if k == "ar":
                    require(
                        (e["input_frame"] is not None) == (b.traffic == "yc"),
                        "ambiguous YC read identity",
                    )
                    reads[b.key].append(b)
                    if e["input_frame"] == h["source_frame"]:
                        cover(e)
                else:
                    writes[port].append(b)
                account(b, k, s * n)
            elif k in ("r", "w"):
                is_read = k == "r"
                port = e["port"]
                q = reads[port, e["id"]] if is_read else writes[port]
                require(q, "data without accepted address")
                b = q[0]
                require(e["last"] is (b.left == 1), "bad burst end")
                if is_read:
                    require(e["resp"] in ("OKAY", "EXOKAY"), "unsuccessful read")
                else:
                    require(
                        e["strobe"] == (1 << b.size) - 1, "partial write unsupported"
                    )
                b.left -= 1
                account(b, k, b.size)
                if not b.left:
                    q.popleft()
                    if is_read:
                        account(b, "rlast", b.size * b.beats)
                    else:
                        acks[b.key].append(b)
            elif k == "b":
                q = acks[e["port"], e["id"]]
                require(
                    q and e["resp"] in ("OKAY", "EXOKAY"),
                    "unmatched or unsuccessful write response",
                )
                b = q.popleft()
                account(b, k, b.size * b.beats)
            else:
                require(k in ("counter", "mmio", "end"), "unknown trace record")
            if k in ("ar", "r", "mmio", "end"):
                yield e
            if k == "end":
                # The YC matcher consumes to EOF. No counter-only data can follow.
                require(not any(True for _ in it), "records after end")
                return

    margin = match(events())
    require(
        not any(q for d in (reads, writes, acks) for q in d.values()),
        "unclosed counter-domain traffic",
    )
    require(
        counts and min(counts.values()) >= 2,
        "need two samples per observed core/register",
    )
    full = (1 << (h["width"] // 2)) - 1
    complete = all(coverage[i] == full for i in range(h["height"] // 2))
    bounds = {}
    for name in ("row", "frame"):
        # Subtract the worst-case error on BOTH the committed restart and
        # the completed read. Never infer a missing response from a counter.
        bounds[name] = None
        if error is not None and (name == "row" or complete):
            ticks = margin[name + "_margin"]["ticks"] - 2 * error
            bounds[name] = {"ticks": ticks, "ms": ticks * 1000 / h["hz"]}
    return dict(
        origin=h["origin"],
        visible_frame_covered=complete,
        per_event_error_ticks=error,
        observed_lower_bounds=bounds,
        sample_counts={f"{c}/{a:#x}": n for (c, a), n in counts.items()},
        compatible={hex(a): sorted(v) for a, v in choices.items()},
        timing_from_transactions=margin,
    )


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("capture", type=Path)
    args = cli.parse_args()
    try:
        with args.capture.open() as f:
            result = compare_samples(json.loads(line) for line in f if line.strip())
    except (TypeError, ValueError, KeyError, OSError) as exc:
        cli.exit(2, f"Cannot compare counter samples: {exc}\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
