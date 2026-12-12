"""Close one GFX100S AVC slice descriptor under controlled backend and DMA results.

The ARM-generated picture job supplies the geometry, flags and input cookie.
Output space, an intermediate record, backend success, port samples and SDMA
readbacks are controls. No slice payload is written or decoded.
"""

from rasc_frame_validation import LOAD_BASE
from replay_avc_slice_writer import (
    WRITER,
    QUEUE,
    header,
    initialize_rows,
    machine,
    finish_gate,
    producer_table_context,
    row_gate,
    publish_row,
)
from replay_avc_src_reissue import clone
from replay_encoder_completion import JOB

SLOT = 0xFF000AF0
STATUS = 0xFF021030
COMMAND = 0xFF021460
COUNT = 0xFF021A24
PREFIX = 0xFF021400


def allocate(m):
    # Resume the successful branch after SPS/PPS have been handled. Give
    # the original allocator a single empty 8192-byte host output buffer.
    for base, length in ((WRITER + 4, 40), (SLOT, 52)):
        for i in range(length):
            m.put(base + i, 1, 0)
    m.put(SLOT, 4, JOB[0])
    m.put(SLOT + 0x14, 4, 8192)
    m.put(SLOT + 0x20, 4, 0x1000)
    m.put(0xFF000AEC, 1, 1)
    m.put(0xFF000AED, 1, 0)
    m.put(0xFF000AEB, 1, 0)
    m.put(QUEUE + 0x24, 4, 0)
    m.regs.update(r0=WRITER, r13=WRITER)
    m.put(STATUS, 4, 0)
    m.put(STATUS + 4, 4, 0)
    m.run(0x13D76, 0x13A05)
    assert m.decode(0x13A05)[1].startswith('mtcr')
    m.run(0x13A08, 0x13D83)
    assert m.get(WRITER + 0x18, 4) == 8192 and m.get(WRITER + 0x28, 4) == SLOT
    assert m.get(WRITER + 0x74, 4) == m.get(SLOT + 0x10, 4) == 0x430
    assert m.get(SLOT + 8, 8) == JOB[0] and m.get(SLOT + 0x30, 1) == 0
    assert [m.get(WRITER + 4 + i, 1) for i in (0, 1, 6)] == [6, 9, 16]
    command = [m.get(COMMAND + 4 * i, 4) for i in range(4)]
    assert command == [9, 0x3001FFC, 0x1004, 0x1001FFC]
    return list(map(hex, command))


def close_output(program, decode, record):
    m = machine(program, decode, record)
    cmd = allocate(m)
    header(m)
    _, stop = initialize_rows(m, *record['mb_wh'])
    worker = producer_table_context(m, record['slot'])
    idx = stop - 1
    row_gate(m, idx, 0, False)
    posted = publish_row(m, worker, idx, stop, 1)
    row_gate(m, idx, int(posted['published_record'], 16), False)
    # As in replay_avc_slice_writer, resume after the unmodeled row
    # backend. Take CR B8.bit14 set after first checking its wait branch.
    end = finish_gate(m, idx, stop)
    assert m.regs['lr'] == LOAD_BASE + 0x145A7 and m.regs['r1'] == 1
    assert m.get(SLOT + 0x30, 1) == 0
    m.run(0x13CD1, 0x13CE3)
    assert m.regs['r10'] == SLOT
    for pc, reg in ((0x13CE3, 'r12'), (0x1390B, 'r4')):
        assert m.decode(pc)[1].split() == ['mfcr', reg + ',0x48']
        blocked = clone(m)
        blocked.regs[reg] = 0
        blocked.run(pc + 3, pc)
        assert blocked.get(SLOT + 0x30, 1) == 0
        m.regs[reg] = 1  # port ready, aligned to a word
        if pc == 0x13CE3:
            m.run(0x13CE6, 0x13CF1)
            assert m.decode(0x13CF1)[1].startswith('mtcr')
            m.run(0x13CF4, 0x1390B)

    # Inject one in both fields [7:5]. Give the two samples unequal
    # residuals, then equal nonzero residuals. No bus traffic is modeled.
    m.put(STATUS, 4, 0x20)
    m.put(STATUS + 4, 4, 0x20)
    m.put(COMMAND + 4, 4, 0x3000000 | 6588)
    m.put(COMMAND + 12, 4, 0x1000000 | 6592)
    m.put(COUNT, 4, 4)
    for count in (3, 5):
        x = clone(m)
        x.put(COUNT, 4, count)
        x.run(0x1390E, 0x13AF5)
        assert (x.regs['r0'], x.regs['r2']) == (6588 + count, 6592)
        assert x.get(SLOT + 0x30, 1) == 0
    x = clone(m)
    x.put(STATUS + 4, 4, 0x28)
    x.run(0x1390E, 0x13B44)
    x.run(0x13B44, 0x13B4A)
    x.run(0x13B4A, 0x13B44)
    assert x.get(SLOT + 0x30, 1) == 0
    m.run(0x1390E, 0x13B4D)
    assert m.regs['r0'] == m.regs['r2'] == 6592
    m.run(0x13B4D, 0x13BC5)
    assert m.decode(0x13BC5)[1].startswith('mtcr')
    assert m.get(WRITER + 0x18, 4) == 1600

    # The length prefix is staged through a different output queue.
    m.put(LOAD_BASE + 0x3D100, 4, 0)
    m.put(0xFF021004, 4, 0)
    m.run(0x13BC8, 0x11433)
    assert m.decode(0x11433)[1].startswith('mtcr')
    m.run(0x11436, 0x113A4)
    prefix = [m.get(PREFIX + 4 * i, 4) for i in range(4)]
    assert prefix == [0xFF01023C, 0x1000004, 0x1000, 0x1000004]
    assert m.get(prefix[0], 4) == 1596
    for value, wait in ((0x20, 0x113AB), (8, 0x113BA)):
        x = clone(m)
        x.put(0xFF021004, 4, value)
        x.run(0x113A4, wait)
        if wait == 0x113BA:
            x.run(wait, 0x113BC)
            x.run(0x113BC, wait)
        assert x.get(SLOT + 0x30, 1) == 0
    m.run(0x113A4, 0x13D37)
    assert m.get(SLOT + 0x30, 1) == 0 and m.regs['r9'] == 1
    m.run(0x13D37, 0x145A7)
    assert m.get(SLOT + 0x30, 1) == 1 and m.get(SLOT + 0x1C, 4) == 1600
    assert m.get(QUEUE + 0x24, 4) == 1600
    return bytes(m.get(SLOT + i, 1) for i in range(52)), dict(
        row=end,
        output_dma=cmd,
        flag=hex(m.get(SLOT + 0x10, 4)),
        controlled_residual_pair=[6588 + 4, 6592],
        retry_first_residual=[6591, 6593],
        prefix_dma=list(map(hex, prefix)),
        length_prefix_word=1596,
        output_bytes=1600,
        ready_store='0x13d37',
    )
