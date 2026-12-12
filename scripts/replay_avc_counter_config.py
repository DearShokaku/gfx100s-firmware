"""Find direct SYSCTRL references and replay the 2.13 AVC/HEVC counter baselines.

Firmware instructions see injected SYSCTRL words, no interrupts and ordinary RAM
for MMIO. No read side effect, reset, bus ownership or physical unit is inferred.
Offsets are program-relative, addresses in software state are absolute.
"""

import argparse
import json
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory

from rasc_frame_validation import LOAD_BASE
from rasc_level_selection import LevelMachine
from replay_avc_yc_group import CORE, SHARED
from replay_rasc_encoder_height import (
    build_decoder,
    program_decoder,
    read_program_region,
)

SYS = 0xFF02B000
LOCAL = CORE + 0x124


@dataclass(frozen=True)
class Sites:
    entry: int
    init_call: int
    init: int
    tail: int
    sample: int
    report_call: int
    save_call: int
    save: int
    diagnostic: int
    mirror: int
    start_guard: int
    seeds: int
    accesses: int


AVC = Sites(
    0x7A49,
    0x7AED,
    0xB363,
    0xB445,
    0xB2B5,
    0x37B9C,
    0x7850,
    0xB32B,
    0xB90A,
    0x3ADF0,
    0x3AB80,
    83,
    106,
)
HEVC = Sites(
    0x9418,
    0x94BA,
    0xCC93,
    0xCD75,
    0xCBE5,
    0x36F80,
    0x89DA,
    0xCC5B,
    0xD23A,
    0x3ACF0,
    0x3AA80,
    87,
    112,
)


class Probe(LevelMachine):
    def __init__(self, raw, decode):
        super().__init__(raw, decode)
        self.regs = {f'r{i}': 0 for i in range(14)}
        self.regs.update(sp=0x640000, lr=0)
        for base, size in (
            (LOAD_BASE + 0x39000, 0x2000),
            (0xFF026000, 0x5000),
            (CORE, 0x2000),
            (SHARED, 0x1000),
        ):
            self.memory.update(dict.fromkeys(range(base, base + size), 0))
        self.events = []

    def get(self, address, width):
        v = super().get(address, width)
        if SYS <= address < SYS + 0x100:
            self.events.append(('read', hex(address), width, v))
        return v

    def put(self, address, width, value):
        if SYS <= address < SYS + 0x100:
            self.events.append(('write', hex(address), width, value))
        super().put(address, width, value)

    def inject(self, first, second):
        # Supply inputs without counting them as stores by the firmware.
        super().put(SYS + 0x20, 4, first)
        super().put(SYS + 0x24, 4, second)

    def state(self, base):
        return [self.get(base + 4 * i, 4) for i in range(4)]


STOP = {'popr', 'jmp', 'rte', 'eret', 'UNUSED', '.short', '.byte'}


def scan(d, m, start, reg):
    queue = [(start, reg)]
    hits = set()
    other = []
    seen = set()
    while queue:
        pc, r = queue.pop()
        if (pc, r) in seen:
            continue
        seen.add((pc, r))
        if len(seen) > 2048:
            raise RuntimeError(hex(start))
        n, insn = d(pc)
        op, *text = insn.split(maxsplit=1)
        args = text[0].replace('[', '').replace(']', '').split(',') if text else []
        nxt = pc + n
        if op in STOP:
            continue
        elif op.startswith(('ld', 'st')):
            if args[1] == r:
                hits.add((pc, op, int(args[2], 0)))
            if op.startswith('ld') and args[0] == r:
                continue
            if op.startswith('st') and args[0] == r:
                other.append((hex(pc), insn))
        elif op == 'bsr':
            if r in ('r0', 'r1', 'r2', 'r3', 'r4', 'lr'):
                continue
        elif op.startswith(('b', 'db')):
            if op != 'br':
                queue.append((nxt, r))
            nxt = m.jump(args[-1], nxt)
        elif op == 'mov' and args[1] == r:
            queue.append((nxt, args[0]))
        elif op in ('seti', 'mtcr', 'push', 'nop', 'wait'):
            pass
        elif op == 'pop':
            if r not in ('sp', 'lr') and int(r[1:]) >= int(args[0].split('-')[0][1:]):
                continue
        elif args and args[0] == r:
            if op not in (
                'movn',
                'mov',
                'lpc',
                'mfcr',
                'mfsr',
                'clri',
                'movw',
                'movh',
                'ld',
                'ldh',
                'ldb',
            ):
                other.append((hex(pc), insn))
            continue
        elif r in args:
            other.append((hex(pc), insn))
        queue.append((nxt, r))
    return hits, other


def scaled_index(d, target, reg):
    """Check the local fall-through that supplies each literal-indexed store.
    This does not bound all upstream index values or rule out other entries.
    """
    for start in range(target - 8, target - 1):
        n, s = d(start)
        if s.split()[0] != 'movw' or s.split()[1].split(',')[0] != reg:
            continue
        pc = start + n
        while pc < target:
            n, s = d(pc)
            op, args = s.split(maxsplit=1)
            if op not in ('beq', 'bteq') and (op not in ('mov', 'add', 'ldb') or args.split(',')[0] == reg):
                break
            pc += n
        if pc == target:
            return True
    return False


def references(m, t):
    """Walk materialized window bases, both branch arms and register copies.
    Calls are opaque with r0-r4 and lr volatile. Index arithmetic is checked separately.
    """
    d = m.decode
    hits = set()
    extra = []
    direct = []
    calls = []
    total = 0
    for i in range(len(m.program) - 5):
        n, s = d(i)
        if s.startswith(('bsr ', 'br ')) and s.split()[1] in (
            hex(t.init),
            hex(t.save),
            hex(t.sample),
        ):
            op, dest = s.split()
            calls.append((i, op, int(dest, 0)))
        if '0xff02b0' in s:
            assert s.startswith('st ') and s.endswith('0xff02b040]')
            assert scaled_index(d, i, s.split('[')[1].split(',')[0])
            direct.append(i)
        if s.startswith('movn ') and ',0xfd4f' in s and len(s.split(',')[1]) == 8:
            assert s.endswith(',0xfd4fff')
            total += 1
            h, other = scan(d, m, i + n, s.split()[1].split(',')[0])
            hits.update(h)
            extra.extend(other)
    assert calls == [
        (t.save_call, 'bsr', t.save),
        (t.init_call, 'bsr', t.init),
        (t.tail, 'br', t.sample),
        (t.report_call, 'bsr', t.sample),
    ]
    assert total == t.seeds and len(hits) == t.accesses and len(direct) == 26
    assert extra == [('0x14e', d(0x14E)[1])]
    assert d(0x14E)[1].split() == ['add', 'r6,r0']
    for index in range(256):
        m.regs.update(r1=SHARED, r3=1)
        m.put(SHARED + 0x1C, 1, index)
        m.run(0x144, 0x153)
        assert m.get(SYS + 0x40 + 4 * index, 4) == 1
    targets = sorted((pc, op, off) for pc, op, off in hits if 0x1D <= off <= 0x27)
    assert targets == [(t.sample + 10, 'ld', 0x20), (t.sample + 12, 'ld', 0x24)]
    stores = Counter(off for _, op, off in hits if op.startswith('st'))
    assert stores == {0x28: 3, 0x2C: 1, 0x30: 1, 0x34: 1, 0x38: 18, 0x3C: 1, 0x64: 2}
    m.put(SYS + 0x6C, 4, 0x12345)
    m.run(t.diagnostic, t.diagnostic + 15)
    assert m.regs['r1'] == 0x12345 and m.program.startswith(b'SOC_SYSCTRL.SVNREV', m.regs['r0'] - LOAD_BASE)
    return {
        'window': hex(SYS),
        'diagnostic_svnrev': hex(t.diagnostic),
        'base_seeds': total,
        'fixed_accesses': len(hits),
        'direct_calls': [[hex(i), op, hex(j)] for i, op, j in calls],
        'target_accesses': [[hex(pc), op, hex(SYS + off)] for pc, op, off in targets],
        'store_pcs_by_offset': {
            hex(k): [hex(pc) for pc, op, off in sorted(hits) if off == k and op.startswith('st')]
            for k in sorted(stores)
        },
        'indexed_0x150': 'base + 0x40 + 4 * byte',
        'literal_0xff02b040_indexed_stores': len(direct),
    }


def neighbors(m, t):
    """Exercise local slices around adjacent stores. Values do not name their hardware effects."""
    # Disturb the readback once and check the retry, then allow equality.
    for core in (0, 3):
        m.put(SYS, 4, core)
        m.events.clear()
        m.run(0xF1, 0xFF)
        tag = (core + 1) << 4
        assert m.events == [('read', hex(SYS), 4, core), ('write', hex(SYS + 0x38), 4, tag)]
        LevelMachine.put(m, SYS + 0x38, 4, 0)
        m.run(0xFF, {0xFC, 0x105})
        assert m.exit_pc == 0xFC
        m.run(0xFC, 0x105)
        assert m.events[2:] == [
            ('read', hex(SYS + 0x38), 4, 0),
            ('write', hex(SYS + 0x38), 4, tag),
            ('read', hex(SYS + 0x38), 4, tag),
        ]

    # Local store sequences. For the second and third +28 writes, start at a
    # literal 1, allow the RAM store and skip the intervening mtcr.
    stores = (
        (0xACA9, 0xAEEF, 0xAF14, 0x114AA, 0x7A27, 0x7607)
        if t == AVC
        else (0xC5D9, 0xC81F, 0xC844, 0x11D9F, 0x92DE, 0x8C18)
    )
    m.events.clear()
    m.regs.update(r11=0x1007F000, r12=0x1007F000)
    m.run(stores[0], stores[0] + 11)
    for start in stores[1:3]:
        m.run(start, start + 6)
        assert m.decode(start + 6)[1].split() == ['mtcr', 'r4,0xe']
        m.run(start + 9, start + 16)
        assert m.decode(start + 16)[1].split()[0] == 'bsr'
    m.run(stores[3], stores[3] + 9)
    m.run(stores[4], stores[4] + 10)
    assert m.decode(m.exit_pc)[1].split() == ['br', hex(m.exit_pc)]
    # The +64 pair straddles a wait. Resume on the assumption it wakes.
    begin = stores[5]
    m.put(0xFF023040, 4, 0)
    m.regs.update(r7=SHARED, r8=SHARED)
    m.run(begin, begin + 27)
    assert m.decode(begin + 27)[1].split()[0] == 'mtcr' and m.decode(begin + 30)[1] == 'wait'
    m.run(begin + 32, begin + 50)
    assert m.events == [
        ('write', hex(SYS + off), 4, v)
        for off, v in ((0x28, 1), (0x28, 1), (0x28, 1), (0x2C, 0), (0x30, 1), (0x64, 1), (0x64, 0))
    ]
    return {
        'local_store_values': [[addr, value] for _, addr, _, value in m.events],
        '0x38_at_0xfc': '(id+1)<<4, repeated on readback mismatch',
        '0x30_followed_by_self_branch': True,
        '0x64_brackets_wait': True,
    }


def reads(first, second):
    return [('read', hex(SYS + 0x20), 4, first), ('read', hex(SYS + 0x24), 4, second)]


def startup(m, t, core, raw, old):
    # Boot through the sampler. The only skipped operations set control registers
    # or mask/restore interrupts (assumed disabled throughout).
    m.regs.update(r2=0, r3=0, r5=core)
    m.put(SYS, 4, core)
    m.inject(*raw)
    for i in range(4):
        m.put(LOCAL + 4 * i, 4, 0xDEADBEEF)
    m.events.clear()
    pc = t.entry
    skip = {0x19E, 0x1E0, t.sample}
    while pc < t.init_call:
        n, s = m.decode(pc)
        if s.split()[0] in ('mtcr', 'clri', 'seti'):
            skip.add(pc)
        pc += n
    pc = 0x185
    for _ in range(20):
        m.run(pc, skip, budget=30000)
        pc = m.exit_pc
        if pc == t.sample:
            break
        n, s = m.decode(pc)
        op, operand = s.split()
        assert op in ('mtcr', 'clri', 'seti')
        if op == 'clri':
            m.regs[operand] = 0
        pc += n
    assert pc == t.sample
    assert m.get(t.start_guard, 4) == 1 and m.get(t.mirror - 0x11C, 1) == 1
    assert m.state(t.mirror) == m.state(LOCAL) == old
    assert m.events == [
        ('write', hex(SYS + 0x34), 4, 0x5F),
        ('read', hex(SYS), 4, core),
        ('write', hex(SYS + 0x3C), 4, 1 << core),
    ]
    m.run(t.sample, t.init_call + 4)
    assert m.events[3:] == reads(*raw)
    assert m.state(t.mirror) == old
    return {
        'input_id': core,
        'window_ops': m.events.copy(),
        'before': old,
        'after': m.state(LOCAL),
    }


def lifecycle(raw, d, t):
    m = Probe(raw, d)
    for i in range(4):
        m.put(t.mirror + 4 * i, 4, 0x12345678)
    cold = startup(m, t, 0, (19, 29), [0] * 4)
    assert cold['after'] == [152, 152, 232, 232]
    m.events.clear()
    m.run(t.save_call, t.save_call + 4)
    assert not m.events and m.state(t.mirror) == cold['after']
    warm = startup(m, t, 0, (24, 32), cold['after'])
    assert warm['after'] == [40, 192, 24, 256]
    # Cross both guards. Clearing the loader flag alone leaves the mirror intact.
    m.put(t.start_guard, 4, 0)
    kept = startup(m, t, 0, (24, 32), cold['after'])
    assert kept['after'] == warm['after']
    m.put(t.mirror - 0x11C, 1, 0)
    cleared = startup(m, t, 0, (24, 32), [0] * 4)
    assert cleared['after'] == [192, 192, 256, 256]
    other = startup(Probe(raw, d), t, 3, (19, 29), [0] * 4)
    assert other['after'] == cold['after']

    def sample(first, second, changed=None):
        m.events.clear()
        m.inject(first, second)
        m.run(t.report_call, t.sample + 12)
        assert m.events == reads(first, second)[:1]
        if changed is not None:
            m.inject(*changed)
        m.run(t.sample + 12, t.report_call + d(t.report_call)[0])
        assert m.events == reads(first, second if changed is None else changed[1])
        return {
            'injected': [first, second],
            'changed_between_loads': changed,
            'state': m.state(LOCAL),
        }

    same = sample(24, 32)
    zero = sample(0, 0)
    full = sample(0x1FFFFFFE, 0xFFFFFFFF)
    wrap = sample(4, 0)
    alias = sample(4 + (1 << 29), 0xE0000000)
    split = sample(7, 11, (9, 13))
    assert same['state'] == [0, 192, 0, 256] and zero['state'] == [
        2**32 - 192,
        0,
        2**32 - 256,
        0,
    ]
    assert full['state'] == [0xFFFFFFF0] * 2 + [0xFFFFFFF8] * 2
    assert wrap['state'] == [48, 32, 8, 0] and alias['state'] == [0, 32, 0, 0]
    assert split['state'] == [24, 56, 104, 104]
    return {
        'boot_guard': hex(t.start_guard),
        'mirror_guard': hex(t.mirror - 0x11C),
        'mirror': hex(t.mirror),
        'local': hex(LOCAL),
        'cold': cold,
        'after_save_and_reentry': warm,
        'alternate_id': other,
        'loader_guard_only_cleared': kept['after'],
        'mirror_guard_only_cleared': cleared['after'],
        'samples': {
            'unchanged': same,
            'forced_zero': zero,
            'near_wrap': full,
            'wrap': wrap,
            'alias': alias,
            'between_loads_7_11_to_9_13': split,
        },
    }


def trial(codec, raw, d):
    t = AVC if codec == 'avc' else HEVC
    return {
        'xref': references(Probe(raw, d), t),
        'neighbors': neighbors(Probe(raw, d), t),
        'replay': lifecycle(raw, d, t),
    }


def main():
    if not __debug__:
        raise RuntimeError('Run without -O to enable firmware checks')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--dat', type=Path, required=True)
    parser.add_argument(
        '--rasc-src',
        type=Path,
        default=Path(__file__).resolve().parents[1] / 'third_party/rasc-devkit',
    )
    args = parser.parse_args()
    region = read_program_region(args.dat)
    result = {
        'method': 'Each possible 6-byte decode start, exact window bases, register copies and direct branch arms. Volatile r0-r4/lr at calls.',
        'limits': 'No complete alias or reachability proof, external masters or real MMIO. Unknown latch, reset, selection and hardware read effects.',
        'fields': ['delta_20', 'saved_20', 'delta_24', 'saved_24'],
    }
    with TemporaryDirectory() as tmp:
        lib = build_decoder(args.rasc_src, tmp)
        for codec, offset in (('avc', 0x68000), ('hevc', 0)):
            size = int.from_bytes(region[offset + 0x60 : offset + 0x64], 'little')
            raw = region[offset : offset + size]
            d = program_decoder(lib, raw)
            result[codec] = trial(codec, raw, d)
            d.cache_clear()
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
