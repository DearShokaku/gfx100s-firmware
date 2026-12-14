"""Replay GFX100S 2.13 movie rate selection, fixed scenarios and recorder packets.

Separate ARM fragments. We supply storage values and runtime flags, then compare
independently requested scenarios and encoder sessions. No device runs here.
"""

import argparse
import gc
from itertools import product
import json
from pathlib import Path

import unicorn

from movie_mode_checks import WILD, select_rate

from replay_encoder_session import SessionRun
from replay_movie_events import read_segments_and_profile
from replay_stock_encoder_options import FORMATS, recorder_options
from replay_worker_returns import CTX, STACK

TABLE = 0x01418764
INPUT, OUTPUT = 0x0186E908, 0x0186F1C4
ACTIVE = 0x01C97F24
STORED = (0, 1, 2, 3, 5, 6)
NAMES = ("23.98", "24", "25", "29.97", "50", "59.94")
FIELDS = (0x45, 0x75, 0x2B, 0x2C, 0x8E, 0x2D)


def high_rate_controls(run, rows):
    # The first three rows constrain only +45 and +2B. Vary the other
    # three bytes independently, including a value outside the menu domain.
    skip = WILD
    assert rows[0] == (1, skip, skip, skip, skip, 3, 3, 3, skip, 3, 3)
    for fmt in (0, 1):
        assert rows[1 + fmt] == (
            skip,
            skip,
            fmt,
            skip,
            skip,
            skip,
            skip,
            skip,
            skip,
            2,
            3,
        )
    outputs = {}
    for flag, fmt, rate in product(range(2), range(2), (4, 5)):
        observed = set()
        for aux1, aux2, aux3 in product((0, 1, 255), repeat=3):
            values = (flag, aux1, fmt, aux2, aux3, rate)
            for offset, v in zip(FIELDS, values):
                run.put(CTX + 0x1000 + offset, "B", v)
            run.call(0x01027898, r0=CTX + 0x1000, r1=0, r2=0)
            row, result = select_rate(rows, values)
            assert run.read("r0") == result == (3 if flag else rate - 2)
            observed.add((row, result))
        assert len(observed) == 1
        outputs[f"{flag}/{fmt}/{rate}"] = dict(zip(("row", "output"), observed.pop()))
    return outputs


def menu(run, rows):
    settings = {0x40B: 2, 0x40F: 1, 0x414: 2, 0x415: 2}
    calls, matches, writes = [], [], []

    def observe(cpu, pc, size, unused):
        if pc == 0x01021470:
            cpu.reg_write(run.reg("r0"), settings.get(run.read("r0"), 0))
            cpu.reg_write(run.reg("pc"), run.read("lr"))
        elif pc in (0x0115C044, 0x0115C0DC):
            writes.append((hex(pc), run.read("r0")))
        elif run.read("r3") == TABLE:
            if pc == 0x0115750C:
                calls.append(run.get(run.read("r0"), "6I"))
            else:
                matches.append((run.read("r8"), run.read("r10")))

    for pc in (0x01021470, 0x0115750C, 0x011575C8, 0x0115C044, 0x0115C0DC):
        run.cpu.hook_add(unicorn.UC_HOOK_CODE, observe, begin=pc, end=pc)

    def check(fmt, index, aux, expected, write):
        fields = (0, 0, fmt, aux, aux, index)
        assert calls == [fields], calls
        row, result = select_rate(rows, fields)
        assert matches == ([] if row is None else [(row, result)])
        assert result == expected and run.get(ACTIVE + 2, "2B") == (
            result + 1,
            result + 1,
        )
        assert writes == (
            [("0x115c044", result + 1), ("0x115c0dc", result + 1)] if write else []
        ), writes
        calls.clear()
        matches.clear()
        writes.clear()
        return dict(fields=fields, row=row, writes_both=write)

    run.put(0x01C97EB8, "B", 0x2C)
    run.put(0x01C97EB8 + 0x588, "B", 1)
    run.put(0x01CC1B70 + 0xCB0, "B", 1)  # preserve selected size in upstream conversion
    run.put(0x01CC0B70 + 0x24D, "B", 1)  # skip notifications
    run.put(0x01CBFB70 + 0x128, "B", 0)
    data = []
    for fmt, (size, aspect) in enumerate(FORMATS):
        for index, stored in enumerate(STORED):
            settings.update({0x406: fmt, 0x407: fmt % 2, 0x408: stored, 0x409: stored})
            expected = index - 2 if size == 8 and index >= 4 else index
            run.cpu.mem_write(INPUT, bytes(172))
            run.put(ACTIVE, "4B", size, aspect, 0, 0)
            run.call(0x011801F4)
            run.call(0x011802C4)
            assert run.get(ACTIVE, "4B") == (size, aspect, index + 1, index + 1)
            writes.clear()
            run.call(0x01192F38, 0x01192F68, r11=STACK + 0x400)
            assert run.get(INPUT + 0x2B, "3B") == (fmt, 1, index)
            assert run.get(OUTPUT + 0x2B, "3B") == (fmt, 1, expected)
            run.call(0x01194254, 0x01194274, r11=STACK + 0x400)
            normal = check(fmt, index, 1, expected, expected != index)
            # The second call site loads the stored setting itself and
            # unconditionally sets both rate fields after 0x01192414.
            run.put(ACTIVE, "4B", 0, 0, 0, 0)
            run.call(0x0119525C, 0x01195328, r11=STACK + 0x400)
            other = check(fmt, index, 0, expected, True)
            data.append(
                dict(
                    size_aspect=(size, aspect),
                    requested=NAMES[index],
                    storage=stored,
                    selected=NAMES[expected],
                    keys=(index + 1, expected + 1),
                    normal=normal,
                    second_site=other,
                )
            )
    return data


def scenarios(run):
    results = []
    for scene in range(1786, 1798):
        modes = []
        for col in (0, 1):
            for offset, value in (
                (0x28, 1),
                (0x34, col),
                (0x50, CTX + 0x1000),
                (0x54, CTX + 0x1010),
                (0x5C, CTX + 0x1020),
            ):
                run.put(STACK + offset, "I", value)
            run.put(CTX + 0x1000, "H", 0)
            run.call(0x024625C8, r0=scene)
            assert run.get(CTX + 0x1000, "H") == (scene,)
            modes.append(run.read("r0"))
        index = (scene - 1786) // 2
        assert modes == [(0x5E, 0x5D, 0x5C, 0x5B, 0x5C, 0x5B)[index]] * 2
        results.append(
            dict(scene=scene, rate=NAMES[index], columns=list(map(hex, modes)))
        )
    return results


def sessions(segments, profile):
    out = []
    for (size, aspect), dimensions in FORMATS.items():
        for key, name in enumerate(NAMES, 1):
            packets = []
            for codec in ("H.264", "H.265"):
                info = recorder_options(
                    segments, profile, codec, 1, 1, size=size, aspect=aspect, rate=key
                )
                packets.append(
                    dict(
                        record=info["format_record"],
                        q16=info["fps_q16"],
                        bps=info["bitrate_bps"],
                        option16=info["command_ring"][1]["data"][1],
                    )
                )
                gc.collect()
            assert packets[0] == packets[1]
            out.append(
                dict(
                    size_aspect=(size, aspect),
                    dimensions=dimensions,
                    key=key,
                    requested=name,
                    both_codecs=packets[0],
                )
            )
    return out


def replay(segments, profile):
    run = SessionRun(segments, profile)
    rows = [run.get(TABLE + 44 * i, "11I") for i in range(15)]
    assert run.get(0x014189F8 + 20, "6I") == tuple(range(6))
    return dict(
        high_rate_controls=high_rate_controls(run, rows),
        settings=menu(run, rows),
        fixed_scenarios=scenarios(SessionRun(segments, profile)),
        direct_recorder_requests=sessions(segments, profile),
    )


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run without -O to enable firmware assertions")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dat", type=Path, required=True)
    print(
        json.dumps(
            replay(*read_segments_and_profile(parser.parse_args().dat)), indent=2
        )
    )
