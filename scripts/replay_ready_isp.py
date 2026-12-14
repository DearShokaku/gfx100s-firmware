"""Compare the stock-style recorder pitch rebuild against A1 movie events.

Run the two ingress fragments with an injected class-0 geometry record. Use
the regular movie replay's span, pitch and row split, rebasing only the ISP
experiment to local 32-bit addresses. Feed tagged RAW buffers, a controlled
split where specified and simulated completion. No hardware image processing,
coded pixels, device throughput or capture-to-consumer linkage is implied.
"""

import argparse
import gc
import json
from pathlib import Path
import struct

from outer_rows import HEIGHT, OUTER, WIDTH, VIEW_X, tagged, compare_view
from ready_pool import PITCH, layout
from replay_movie_events import read_segments_and_profile
from replay_movie_scaler import send, TARGET, POOL_PITCH
from replay_outer_card import OuterCard, SLOTS, WINDOW, prepare
from replay_outer_offsets import build_source
from replay_ready_movie import trial


def rebuild(segments, profile, geometry, event, plan, rows):
    """Isolate the stage-5 width from its right margin, pitch and height."""

    def descriptor(raw):
        desc, _, _ = build_source(
            segments,
            profile,
            address=SLOTS[0],
            allocation=SLOTS[0],
            capacity=plan["capacity"],
            pitch=event["pitch"],
            span=event["span"],
            geometry=raw,
        )
        start, base, span, pitch, active, h = struct.unpack_from("<2Q4I", desc, 8)
        assert start - base == plan["source_offset"]
        assert (base, span, active, h) == (SLOTS[0], HEIGHT * pitch, 7774, HEIGHT)
        return desc, pitch

    reference, p = descriptor(geometry)
    assert p == PITCH
    packed = bytearray(geometry)
    struct.pack_into("<I", packed, 0x88, 3968)
    wrong, q = descriptor(packed)
    assert q == 7936
    struct.pack_into("<I", packed, 0x94, 3968 - WIDTH - VIEW_X)
    assert descriptor(packed)[0] == wrong
    struct.pack_into("<I", packed, 0x88, 4096)
    assert descriptor(packed)[0] == reference
    raw = tagged(1, rows, pitch=p)
    start = plan["source_offset"]
    misses = compare_view(raw, 1, start, WINDOW, pitch=q)
    assert misses == list(range(1, HEIGHT))
    assert not compare_view(raw, 1, start, WINDOW, pitch=p)
    last = (HEIGHT - 1) * q
    row, xbytes = divmod(last, p)
    assert (row, xbytes) == (2820, 256)
    return dict(
        input_pitch=p,
        packed_descriptor_pitch=q,
        matching_rows=HEIGHT - len(misses),
        first_mismatch=misses[0],
        last_delta=(HEIGHT - 1) * p - last,
        last_visible_start_in_view=[row, xbytes // 2],
        width_only_restores_descriptor=True,
    )


def check(segments, profile, rows, split_enabled):
    proposal = layout(rows, 0)
    rep = trial(
        segments,
        profile,
        0xA1,
        kind=3,
        nibble=6,
        plane=(0, 16, 28, 3968, 0, OUTER - rows, rows, 3882),
        proposal=proposal,
        cycle=True,
        limit_events=True,
    )
    event = rep["events"][0]
    for i in range(2):
        other = rep["events"][i]
        assert other["accepted"] == i and other["isp"] == [0, 0]
        for key in ("span", "pitch", "split"):
            assert other[key] == event[key]
    e, plan, pair = prepare(segments, profile, rows, 3, 0, event=event)
    assert plan["capacity"] == proposal["slot_bytes"]
    control = rebuild(segments, profile, pair[0][1], event, plan, rows)
    split = e["split"] if split_enabled else None
    worker = OuterCard(segments, profile, pair[0], plan, split, pitch=e["pitch"])
    frames = []
    record = dict(
        rows=rows,
        registration=rep["registration"],
        original_bases=[k["address"] for k in rep["events"][:2]],
        source_base=[hex(k) for k in SLOTS],
        layout=plan,
        pitch_control=control,
        split_override=split,
        frames=[],
    )
    for i, (desc, _, _) in enumerate(pair):
        frame, out = worker.run_frame(desc, i)
        assert out["returned"] == i and out["source_view_matches"] == HEIGHT
        if split_enabled:
            assert out["apparent_outer_rows"] == [(44, 1499), (1500, 2955)]
        else:
            assert not out["apparent_outer_rows"]
            assert [s["height"] for s in out["starts"]] == [0, 0]
        frames.append(frame)
        record["frames"].append(out)
    record["A_prime"] = worker.refill
    if split_enabled:
        packets = [
            send(segments, profile, frames, c, TARGET, POOL_PITCH)
            for c in ("AVC", "HEVC")
        ]
        assert packets[0] == packets[1]
        record["both_codecs"] = packets[0]
    return record


def replay(segments, profile):
    cases = {}
    for name, h, override in [
        ("zero_heights", 2912, False),
        ("compact", 2912, True),
        ("inner", 2940, True),
        ("outer", 2956, True),
    ]:
        cases[name] = check(segments, profile, h, override)
        gc.collect()
    return dict(scope=__doc__, cases=cases)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--dat", type=Path, required=True)
    if not __debug__:
        cli.error("Enable assertions")
    print(
        json.dumps(replay(*read_segments_and_profile(cli.parse_args().dat)), indent=2)
    )
