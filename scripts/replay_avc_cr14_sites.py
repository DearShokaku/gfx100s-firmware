"""Locate GFX100S 2.13 RASC CR 0xe uses and exercise two local contexts.

All offsets are relative to the codec program. A candidate decode by itself is
never used as a control-flow root. The model executes scalar instructions with
immediate wait resumption, no CR write effects and synthetic CR48 reads.
"""

import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path
from tempfile import TemporaryDirectory

from rasc_frame_validation import LOAD_BASE
from rasc_level_selection import LevelMachine
from replay_rasc_encoder_height import build_decoder, program_decoder, read_program_region


def parse(asm):
    op, *rest = asm.split(maxsplit=1)
    return op, rest[0].replace('[', '').replace(']', '').split(',') if rest else []


def check_encoding(lib):
    # Check both directions, including register 14 (lr), independently of hits.
    for k in range(15):
        reg = f'r{k}' if k != 14 else 'lr'
        for op, byte in [('mtcr', 0xF0 | k), ('mfcr', k << 4 | 15)]:
            d = program_decoder(lib, bytes([0x9B, byte, 0x0E]))
            n, asm = d(0)
            assert n == 3 and parse(asm) == (op, [reg, '0xe'])


def candidates(m):
    hits = set()
    for pc in range(len(m.program)):
        n, asm = m.decode(pc)
        if asm.startswith(('mtcr ', 'mfcr ')) and asm.endswith(',0xe'):
            op, (reg, _) = parse(asm)
            assert op == 'mtcr' and n == 3, (hex(pc), asm)
            index = 14 if reg == 'lr' else int(reg[1:])
            assert m.program[pc : pc + n] == bytes([0x9B, 0xF0 | index, 14])
            hits.add(pc)
    return hits


def paths(m, roots):
    """Intraprocedural predecessors, with direct callees as separate entries."""
    seen = set()
    pred = defaultdict(set)
    entries = set(roots)
    todo = list(entries)
    while todo:
        pc = todo.pop()
        if pc in seen:
            continue
        seen.add(pc)
        n, asm = m.decode(pc)
        op, a = parse(asm)
        assert op not in ('.short', '.byte', 'UNUSED') and 2 <= n <= 8, (hex(pc), asm)
        if op in ('jmp', 'rte', 'popr'):
            continue
        nxt = pc + n
        successors = [] if op == 'br' else [nxt]
        if op == 'bsr':
            dest = int(a[0], 0)
            entries.add(dest)
            todo.append(dest)
        elif op.startswith(('b', 'db')):
            successors.append(m.jump(a[-1], nxt))
        for dest in successors:
            pred[dest].add(pc)
            todo.append(dest)
    assert all(not any(j in seen for j in range(i + 1, i + m.decode(i)[0])) for i in seen)
    return seen, pred, entries


def graph(m, codec):
    """Separate reset, registered task/vector pointers and weaker candidates."""
    reset = paths(m, [0])[0]
    roots = {0}
    for targets in ({0x21B}, {0x244, 0x26D}):
        current = paths(m, roots)[0]
        located = set()
        for i in current:
            n, asm = m.decode(i)
            if not asm.startswith('lpc '):
                continue
            reg, dest = parse(asm)[1]
            if int(dest, 0) in targets:
                op, a = parse(m.decode(i + n)[1])
                assert op == 'st' and a[0] == reg and int(a[2], 0) in (0x28, 0x2C, 0x30)
                located.add(int(dest, 0))
        assert located == targets
        roots.update(located)

    current, pred, _ = paths(m, roots)
    vectors = set()
    for i in current:
        if parse(m.decode(i)[1]) != ('mtcr', ['r4', '0']):
            continue
        (j,) = pred[i]
        op, (reg, table) = parse(m.decode(j)[1])
        assert op == 'lpc' and reg == 'r4'
        for k in range(4):
            vectors.add(m.get(LOAD_BASE + int(table, 0) + 4 * k, 4) - LOAD_BASE)
    assert len(vectors) == 5
    roots.update(vectors)
    registered = paths(m, roots)[0]

    # The first of four adjacent 0x29-byte task stubs has no observed LPC.
    # Also allow LPC pointers to push prologues and reviewed non-push callbacks.
    roots.add(0x1F2)
    callbacks = {0x13F05: 0x4B3E, 0x13F13: 0x4B02} if codec == 'avc' else {0x12A1E: 0x1296C}
    while True:
        code, pred, entries = paths(m, roots)
        extra = set()
        for i in code:
            _, asm = m.decode(i)
            if not asm.startswith('lpc '):
                continue
            u = int(parse(asm)[1][1], 0)
            if i in callbacks:
                assert u == callbacks[i]
                extra.add(u)
            elif u not in code and u < len(m.program) - 6 and m.decode(u)[1].startswith('push '):
                extra.add(u)
        if not extra - roots:
            break
        roots.update(extra)
    assert set(callbacks) <= code
    return reset, registered, code, pred, entries, roots


def zero_defs(m, pred, entries, site, reg):
    """Require every reaching definition in the graph to be a literal zero."""
    todo = [(site, reg)]
    visited = set()
    origins = set()
    while todo:
        pc, reg = todo.pop()
        if (pc, reg) in visited:
            continue
        visited.add((pc, reg))
        assert pc not in entries and pred[pc], (hex(site), hex(pc))
        for i in pred[pc]:
            op, a = parse(m.decode(i)[1])
            if op in ('bsr', 'jsr'):
                # Only one write per codec crosses a call. Check the entire
                # leaf for r12 clobbers, including implicit register ranges.
                assert op == 'bsr' and reg == 'r12'
                leaf, _, _ = paths(m, [int(a[0], 0)])
                for j in leaf:
                    insn = m.decode(j)[1]
                    cmd, args = parse(insn)
                    assert cmd not in ('bsr', 'jsr', 'jmp') and reg not in insn
                    if cmd in ('pop', 'popr'):
                        assert args == ['r13-r14']
            elif op == 'pop':
                assert int(reg[1:]) < int(a[0].split('-')[0][1:])
            elif (
                op not in ('st', 'stb', 'sth', 'push', 'mtcr', 'wait')
                and not op.startswith('b')
                and a[0] == reg
            ):
                assert op == 'mov', (hex(site), hex(i))
                if a[1].startswith('r'):
                    todo.append((i, a[1]))
                else:
                    assert a[1] == '0'
                    origins.add(i)
                continue
            todo.append((i, reg))
    assert origins
    return [hex(j) for j in sorted(origins)]


def replay(m, code, start, stop, inputs=()):
    """Run scalar intervals. Record control transfers, waits and store addresses."""
    hooks = {
        pc
        for pc in code
        if start <= pc < stop and parse(m.decode(pc)[1])[0] in ('mtcr', 'mfcr', 'wait', 'st')
    }
    assert {start, stop} <= code
    m.regs.clear()
    status = iter(inputs)
    pc = start
    events = []
    for _ in range(64):
        m.run(pc, hooks | {stop})
        pc = m.exit_pc
        if pc == stop:
            assert next(status, None) is None
            return events
        n, asm = m.decode(pc)
        op, a = parse(asm)
        if op == 'mfcr':
            assert a[1] == '0x48'
            m.regs[a[0]] = next(status)
            events.append((hex(pc), op, a[1], m.value(a[0])))
        elif op == 'mtcr':
            events.append((hex(pc), op, a[1], m.value(a[0])))
        elif op == 'st':
            address = m.value(a[1]) + m.value(a[2])
            m.run(pc, pc + n)
            events.append((hex(pc), op, hex(address), m.get(address, 4)))
        else:
            assert op == 'wait'
            events.append((hex(pc), op, None, None))
        pc += n
    raise RuntimeError('No exit from local probe')


def examples(m, code, codec):
    if codec == 'avc':
        start, end = 0x13DDB, 0x13E1F
        pairs = [(0x18, 0x6C2), (0x20, 0x702), (0x28, 0x742), (0x38, 0x7C2)]
        loops = [(0x4B09, 0x4B22, 0x220), (0x4B45, 0x4B5E, 0x240)]
    else:
        start, end = 0x129BF, 0x12A13
        pairs = [(0x18, 0x882), (0x20, 0x8C2), (0x28, 0x902), (8, 0x842), (0x10, 4)]
        loops = [(0x13F78, 0x13F95, 0x220)]
    stores = replay(m, code, start, end)
    expected = []
    for off, value in pairs:
        base = 0xFF021800 + off
        expected.extend([('st', hex(base), 0), ('st', hex(base + 4), value << 16), ('mtcr', '0xe', 0)])
    assert [e[1:] for e in stores] == expected
    traces = []
    for start, end, mask in loops:
        for inputs in ([1], [2, 0, 1]):
            events = replay(m, code, start, end, inputs)
            expected = []
            for v in inputs:
                expected.append(('mfcr', '0x48', v))
                if not v & 1:
                    expected.extend(
                        [
                            ('mtcr', '0x22', mask),
                            ('mtcr', '0xe', 0),
                            ('wait', None, None),
                            ('mtcr', '0x22', 0),
                        ]
                    )
            assert [e[1:] for e in events] == expected
            traces.append({'injected_cr48': inputs, 'events': events})
    return {'paired_stores': stores, 'wait_loops': traces}


def trial(m, codec):
    raw = candidates(m)
    reset, registered, code, pred, entries, roots = graph(m, codec)
    matched = code & raw
    expected = (63, 122, 176, 38, 0xB57D) if codec == 'avc' else (63, 119, 142, 23, 0xCEAD)
    assert (len(reset & raw), len(registered & raw), len(matched)) == expected[:3]
    assert raw - code == {expected[4]}
    sites = {}
    following = Counter()
    for i in sorted(matched):
        reg = parse(m.decode(i)[1])[1][0]
        origins = zero_defs(m, pred, entries, i, reg)
        after = m.decode(i + 3)[1]
        following[parse(after)[0]] += 1
        tier = 'reset' if i in reset else 'task_or_vector' if i in registered else 'candidate_entry'
        sites[hex(i)] = [tier, reg, origins, after]
    assert following['wait'] == expected[3]
    waits = {i for i in code if m.decode(i)[1] == 'wait'}
    assert waits - {i + 3 for i in matched} == {0x1EE, 0x217, 0x240, 0x269, 0x292}
    assert all(pred[w] == {w - 3} for w in waits if w - 3 in matched)
    return {
        'program_bytes': len(m.program),
        'all_offsets_mtcr': len(raw),
        'all_offsets_mfcr': 0,
        'unclassified_offsets': list(map(hex, sorted(raw - code))),
        'entry_offsets': list(map(hex, sorted(roots))),
        'instructions_in_expanded_graph': len(code),
        'mtcr_by_entry': Counter(site[0] for site in sites.values()),
        'writes_with_zero_definitions': len(matched),
        'following_opcode': following,
        'waits': len(waits),
        'examples': examples(m, code, codec),
        'sites': sites,
    }


def main():
    if not __debug__:
        raise RuntimeError('Run without -O to enable firmware checks')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--dat', type=Path, required=True)
    parser.add_argument(
        '--rasc-src', type=Path, default=Path(__file__).resolve().parents[1] / 'third_party/rasc-devkit'
    )
    args = parser.parse_args()
    region = read_program_region(args.dat)
    result = {
        'encoding': 'For N=0..14, mtcr 9b fN 0e and mfcr 9b Nf 0e (hex).',
        'site_columns': ['earliest_entry_tier', 'source', 'zero_definition_offsets', 'next_instruction'],
        'event_columns': ['offset', 'opcode', 'control_index_or_store_address', 'value'],
        'limits': [
            'All byte offsets scanned, including data. Only graph sites enter zero-definition and wait counts.',
            'Static direct calls and both branch arms. Callees assumed to return. Indirect jumps terminate paths.',
            'Task and CR0 table entries are inferred. Additional LPC targets and +1f2 are candidates, not observed execution.',
            'No IRQ, wait latency, bus ordering, implicit register effects or transfer completion modeled.',
        ],
    }
    with TemporaryDirectory() as tmp:
        lib = build_decoder(args.rasc_src, tmp)
        check_encoding(lib)
        for codec, off in (('avc', 0x68000), ('hevc', 0)):
            size = int.from_bytes(region[off + 0x60 : off + 0x64], 'little')
            raw = region[off : off + size]
            assert len(raw) == size
            d = program_decoder(lib, raw)
            result[codec] = trial(LevelMachine(raw, d), codec)
            d.cache_clear()
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
