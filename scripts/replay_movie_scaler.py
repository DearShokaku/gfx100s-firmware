"""GFX100S 2.13 scaler limits, source positions and 4:3 target controls.

The A1 source is a synthetic compact RAW pair with forced recorder events
and geometry. ISP/device success is modeled. ARM computes the range check,
register values, YC descriptors, session registration and frame messages.
The emulator does not resize pixels or time DMA.
"""

import argparse
import gc
import json
from pathlib import Path
import struct

import unicorn

from movie_mode_checks import limits, step_q12
from replay_avc_movie_dimensions import (
    exercise as mov_dimensions,
    WIDTH_TABLE,
    HEIGHT_TABLE,
)

from replay_encoder_packets import PacketRun
from replay_encoder_session import CONFIG, REGISTERED, SESSION, SessionRun
from replay_encoder_surfaces import PRIVATE, SurfaceRun, recorder_input
from replay_movie_events import read_segments_and_profile
from replay_worker_returns import CTX, STACK

STOCK = (20, 32, 3868, 2176)
FULL = (0, 0, 3882, 2912)
UHD = (3840, 2160)
TARGET = (2880, 2160)
POOL_PITCH = 11008
CAPACITY = POOL_PITCH * 2160
TABLES = (WIDTH_TABLE, HEIGHT_TABLE)


def set_target(run, target):
    # Only the local emulator instance. Preserve the stock entries where possible.
    for table, old, value in zip(TABLES, UHD, target):
        p = table + 66 * 4
        assert run.get(p, "I") == (old,)
        if old != value:
            run.put(p, "I", value)


def inputs(segments, profile, stock, *, extra_slot_bytes=0):
    samples = []

    def capture(segs, source, geometry, mode_class):
        samples.append((bytes(source), bytes(geometry), mode_class))
        (address,) = struct.unpack_from("<Q", source, 8)
        span, pitch, row, rows = struct.unpack_from("<4I", source, 24)
        return dict(
            recc_input=dict(
                address=hex(address), span=span, pitch=pitch, row_bytes=row, rows=rows
            )
        )

    recorder_input(
        segments,
        profile,
        "stock_5E" if stock else "A1_full_input_custom_geometry",
        probe=capture,
        extra_slot_bytes=extra_slot_bytes,
    )
    assert len(samples) == 2 and all(s[2] == (4 if stock else 0) for s in samples)
    return samples


class Scaler(SurfaceRun):
    def __init__(self, segments, profile, sample, window, target, pitch):
        _, geometry, kind = sample
        super().__init__(segments, profile, 2, geometry, kind)
        self.checks = []
        base = PRIVATE if kind == 0 else 0x02736AA8
        for off, field, value in zip((0x108, 0x110, 0x100, 0x104), STOCK, window):
            assert self.get(base + off, "I") == (field,)
            if field != value:
                self.put(base + off, "I", value)
        set_target(self, target)
        for i in range(2):
            addr = 0x02725500 + i * 48 + 0x1C
            assert self.get(addr, "I") == (POOL_PITCH,)
            if pitch != POOL_PITCH:
                self.put(addr, "I", pitch)
        for pc in (0x0229E648, 0x0229E670, 0x0229E6A0):
            self.cpu.hook_add(unicorn.UC_HOOK_CODE, self.observe, begin=pc, end=pc)

    def observe(self, cpu, pc, size, data):
        if pc == 0x0229E648:
            assert self.get(self.read("r6") + 0x60, "2I") == (0, 0)
        else:
            self.checks.append(
                (self.read("r2" if pc == 0x0229E670 else "r12"), self.read("r3"))
            )

    def inspect(self, sample, slot, window, target, pitch):
        self.checks.clear()
        result = self.frame(sample[0], slot)
        resize = result["devices"][2]
        src = resize["src"]
        bounds = (src["row_bytes"] // 2, src["rows"])
        assert bounds == (3888, result["source"]["rows"]) and resize[
            "src_window"
        ] == list(window)
        required, fits = limits(window, bounds)
        expected = list(zip(required, bounds))
        assert self.checks == (expected if required[0] <= bounds[0] else expected[:1])
        if fits:
            assert not result["diagnostics"], (window, result["diagnostics"])
        else:
            assert result["diagnostics"] == [
                [site, "RSZ_RANGE_ERROR!!"] for site in ("0x229e6bc", "0x229f124")
            ]
        mmio = {int(k, 16) - 0xFFF7E000: int(v, 16) for k, v in resize["mmio"].items()}
        x, y, w, h = window
        dw, dh = target
        steps = [step_q12(w, dw), step_q12(h, dh)]
        assert resize["scale_step_q12_xy"] == [mmio[28], mmio[32]] == steps
        assert mmio[12] == ((bounds[1] - 1) << 16) | (bounds[0] - 1)
        assert mmio[24] == ((dh - 1) << 16) | ((dw - 1) | 3)
        # 3882 -> 3884 includes two alignment samples at 1:1.
        if dw % 4:
            assert w == dw == 3882 and steps[0] == 4096
        assert mmio[44] == 4 * (x + w - 1 + (-dw) % 4) and mmio[48] == 4 * (y + h - 1)
        desc = result["encoder_surface"]
        assert desc["address"] == resize["dst"]["address"]
        assert (desc["pitch"], desc["row_bytes"], desc["rows"], desc["span"]) == (
            pitch,
            2 * dw,
            dh,
            pitch * dh,
        )
        assert pitch * dh <= CAPACITY
        summary = dict(
            slot=slot,
            raw=result["source"]["address"],
            raw_active=result["source"]["row_bytes"] // 2,
            scaler_bounds=bounds,
            compares=list(self.checks),
            in_range=fits,
            diagnostic=result["diagnostics"],
            step_q12=steps,
            registers={hex(i): hex(mmio[i]) for i in (12, 16, 20, 24, 28, 32, 44, 48)},
            yc=desc["address"],
            yc_span=desc["span"],
        )
        return result, summary


def register(segments, profile, codec, target, pitch):
    # Reuse the same size table in a clean ARM context. Do not overwrite
    # session dimensions. Only compact-pitch cases replace the pitch here.
    run = SessionRun(segments, profile)
    set_target(run, target)
    run.put(CTX + 0x8D9, "BB", 8, 2)
    run.put(CTX + 0x8E2, "BB", 1, 1)
    run.put(CTX + 0xCDC, "B", 1)
    run.put(0x01B1DADC + 0x432, "B", int(codec == "HEVC"))
    run.call(0x02331684, 0x023316A4, r4=CTX)
    run.call(0x0233D554, r0=CTX)
    assert run.get(SESSION + 0xA94, "HH") == target
    run.put(SESSION + 0xAF0, "B", 0x1C)
    run.put(STACK, "I", 3)
    run.call(0x02336DB8, r0=0, r1=SESSION, r2=0, r3=0)
    assert run.get(SESSION + 0x264, "I") == (POOL_PITCH,)
    if pitch != POOL_PITCH:
        run.put(SESSION + 0x264, "I", pitch)
    run.call(0x0233B110, 0x0233B298, r4=CTX, r6=CTX + 0x7000)
    run.call(0x01201E6C, r0=0, r1=CONFIG, r2=0x0233A3A4)
    assert run.read("r0") == 0
    assert run.cpu.mem_read(CONFIG, 400) == run.cpu.mem_read(REGISTERED, 400)
    fields = run.get(REGISTERED, "4I")
    assert fields == (target[1], target[0], pitch // 2, 1)
    assert run.get(REGISTERED + 0x178, "I") == (CAPACITY,)
    return fields, run.get(REGISTERED + 0x78, "22Q")


def send(segments, profile, frames, codec, target, pitch):
    fields, regions = register(segments, profile, codec, target, pitch)
    run = PacketRun(segments, 2, codec)
    assert tuple(r[0] for r in run.regions) == regions
    run.configure(*fields[:3])
    packets = []
    for j, frame in enumerate(frames):
        desc = bytes.fromhex(frame["encoder_descriptor_hex"])
        packet = run.submit(frame["source"]["address"], desc, j, frame["returned"])
        assert (
            packet["registered_physical_address"]
            == frame["encoder_surface"]["address"]
            == hex(regions[j])
        )
        assert packet["row_pair_stride_bytes"] == pitch * 2
        used = int(packet["final_2x2_block_last_byte"], 16) + 1 - regions[j]
        assert (
            used
            == (target[1] - 2) * pitch + 4 * target[0]
            <= pitch * target[1]
            <= CAPACITY
        )
        packets.append(
            dict(
                address=hex(regions[j]),
                dimensions=(packet["width"], packet["height"]),
                pair_stride=packet["row_pair_stride_bytes"],
                last_pair=packet["final_row_pair"],
                end_exclusive_offset=used,
                tail_bytes=CAPACITY - used,
            )
        )
    return dict(registered=fields, packets=packets)


def replay(segments, profile):
    out = {}
    stock = inputs(segments, profile, True)
    custom = inputs(segments, profile, False)
    for name, src, window, target, pitch in (
        ("stock_5E", stock, STOCK, UHD, POOL_PITCH),
        ("A1_stock_crop", custom, STOCK, UHD, POOL_PITCH),
        ("A1_2880x2160", custom, FULL, TARGET, POOL_PITCH),
        ("A1_3840x2880", custom, FULL, (3840, 2880), 7936),
        ("A1_3882x2912", custom, FULL, (3882, 2912), 7936),
    ):
        run = Scaler(segments, profile, src[0], window, target, pitch)
        frames, details = [], []
        for sample, slot in zip(src, (0, 4) if src is stock else (0, 1)):
            result, row = run.inspect(sample, slot, window, target, pitch)
            assert row["in_range"]
            frames.append(result)
            details.append(row)
        packets = {
            codec: send(segments, profile, frames, codec, target, pitch)
            for codec in ("AVC", "HEVC")
        }
        assert packets["AVC"] == packets["HEVC"]
        # A third independent lookup checks AVC container metadata with
        # the identical table values, before writing any parameter sets.
        atoms = mov_dimensions(
            segments, profile, name, early=None if target == UHD else target
        )
        assert atoms["mov_wh"] == atoms["session_final_wh"] == target
        out[name] = dict(
            avc_mov={
                k: atoms[k] for k in ("tkhd_wh_be_16_16", "avc1_wh_be_16", "mov_wh")
            },
            window=window,
            target=target,
            pitch=pitch,
            frames=details,
            both_codecs=packets["AVC"],
        )
        gc.collect()

    controls = []
    for src, win, points in (
        (stock, STOCK, ((0, 0), (1, 1), (2, 2), (40, 64), (41, 64), (40, 65))),
        (custom, FULL, ((0, 0), (1, 0), (6, 0), (12, 0), (13, 0), (0, 1), (10, 28))),
    ):
        target, pitch = (UHD, POOL_PITCH) if src is stock else ((3882, 2912), 7936)
        for x, y in points:
            window = (x, y, *win[2:])
            run = Scaler(segments, profile, src[0], window, target, pitch)
            _, row = run.inspect(src[0], 0, window, target, pitch)
            controls.append(dict(window=window, **row))
            gc.collect()
    return dict(scope=__doc__, pairs=out, range_controls=controls)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run without -O to enable firmware assertions")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dat", required=True, type=Path)
    print(
        json.dumps(
            replay(*read_segments_and_profile(parser.parse_args().dat)), indent=2
        )
    )
