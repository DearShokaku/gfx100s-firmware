/* 中文模块说明：GFX100S 2.13 SD诊断写卡器，检测线程只写RAM事件，独立任务用原厂文件接口落盘。 */
#include "native_sd_diagnostic.h"

#ifndef GFX_SD_LOG_RING_EVENTS
#define GFX_SD_LOG_RING_EVENTS 256
#endif
enum { GFX_LOG_TASK = 201, GFX_LOG_CAPACITY = GFX_SD_LOG_RING_EVENTS };
typedef struct {
    unsigned int sequence, event, time_lo, time_hi, a, b, c, d;
} GfxSdLogEvent;

static GfxSdLogEvent gfx_sdlog_ring[GFX_LOG_CAPACITY];
static unsigned char gfx_sdlog_stack[8192] __attribute__((aligned(16)));
static char gfx_sdlog_text[18432] __attribute__((aligned(64)));
static char gfx_sdlog_path[] = "C:\\AF000001.LOG";
static volatile unsigned int gfx_sdlog_next, gfx_sdlog_wake_pending, gfx_sdlog_active;
static volatile unsigned int gfx_sdlog_force;
static unsigned int gfx_sdlog_started, gfx_sdlog_written_sequence, gfx_sdlog_file_created;
static unsigned int gfx_sdlog_frequency, gfx_sdlog_poll_count;
static unsigned int gfx_sdlog_file_index, gfx_sdlog_session, gfx_sdlog_volume, gfx_sdlog_volume_bytes;
static unsigned long long gfx_sdlog_last_poll;
static unsigned long long gfx_sdlog_last_flush;

enum { GFX_LOG_VOLUME_BYTES = 64u * 1024u * 1024u, GFX_LOG_BATCH_EVENTS = 240 };

/* 方法说明：沿原厂锁100读取块描述链，计算总空闲和可64字节对齐的最大申请量。 */
void gfx_sd_log_heap(unsigned int requested) {
    volatile unsigned int *head = (volatile unsigned int *)0x01D26B5C;
    unsigned int total = 0, largest = 0, blocks = 0;
    ((int (*)(unsigned int, int))0x012B6834)(100, -1);
    volatile unsigned int *node = (volatile unsigned int *)(unsigned long)head[1];
    while (node != head) {
        if ((node[7] & 255u) == 1) {
            unsigned int end = node[5] + node[6], aligned = (node[5] + 63u) & ~63u;
            unsigned int usable = end > aligned ? end - aligned : 0;
            total += node[6];
            if (usable > largest) largest = usable;
            ++blocks;
        }
        node = (volatile unsigned int *)(unsigned long)node[1];
    }
    ((int (*)(unsigned int))0x012B6884)(100);
    GFX_SD_LOG(GFX_LOG_HEAP_STATE, requested, total, largest, blocks);
}
volatile int gfx_sdlog_task_result, gfx_sdlog_last_write_result, gfx_sdlog_last_close_result;
volatile int gfx_sdlog_last_seek_result;
volatile unsigned int gfx_sdlog_open_result, gfx_sdlog_lost_events, gfx_sdlog_written_bytes;
volatile unsigned int gfx_sdlog_window_start;

/* 方法说明：AFD5使用原厂系统tick；AFD4使用通用计数器，流式格式使用独立BOOT签名。 */
static unsigned long long gfx_sdlog_clock(void) {
#ifdef GFX_SD_LOG_RTOS_CLOCK
    unsigned int ticks;
    ((void (*)(unsigned int *, unsigned int *))0x012B7148)(&ticks, 0);
    return ticks;
#else
    unsigned int lo, hi;
    __asm__ volatile("mrrc p15, 0, %0, %1, c14" : "=r"(lo), "=r"(hi));
    return ((unsigned long long)hi << 32) | lo;
#endif
}

/* 方法说明：读取MPIDR的Aff0字段，仅作日志，不改变核约束或调度。 */
unsigned int gfx_sd_log_cpu(void) {
    unsigned int value;
    __asm__ volatile("mrc p15, 0, %0, c0, c0, 5" : "=r"(value));
    return value & 255u;
}

/* 方法说明：将32位原始字段转为固定八位十六进制，日志线程无需浮点、printf或动态内存。 */
static char *gfx_sdlog_hex(char *out, unsigned int value) {
    static const char digits[] = "0123456789ABCDEF";
    for (int shift = 28; shift >= 0; shift -= 4) *out++ = digits[(value >> shift) & 15];
    return out;
}

/* 方法说明：生成兼容8.3的递增文件名，探测已存在日志后选择下一个空名字。 */
static unsigned int gfx_sdlog_create(void) {
    static const char digits[] = "0123456789ABCDEF";
    for (;;) {
        if (++gfx_sdlog_file_index > 0xFFFFFFu) return 0;
        for (unsigned int i = 0; i < 6; ++i)
            gfx_sdlog_path[5 + i] = digits[(gfx_sdlog_file_index >> (20u - i * 4u)) & 15u];
        unsigned int old = ((unsigned int (*)(const char *, unsigned int))0x012B38B8)(gfx_sdlog_path, 0);
        if (!old) break;
        ((int (*)(unsigned int, unsigned int, unsigned int))0x012B39B4)(old, 0, 0);
    }
    return ((unsigned int (*)(const char *, unsigned int))0x012B38B8)(gfx_sdlog_path, 1);
}

/* 方法说明：每卷写512字节会话头，保存会话编号、卷号、时钟格式和频率。 */
static int gfx_sdlog_header(unsigned int handle) {
    char header[512];
    char *out = header;
    const char *prefix = "#AFLOG,";
    while (*prefix) *out++ = *prefix++;
#ifdef GFX_SD_LOG_RTOS_CLOCK
    unsigned int format = 0x41464435u;
#else
    unsigned int format = 0x41464434u;
#endif
    unsigned int fields[4] = {gfx_sdlog_session, gfx_sdlog_volume, format, gfx_sdlog_frequency};
    for (unsigned int i = 0; i < 4; ++i) {
        out = gfx_sdlog_hex(out, fields[i]);
        *out++ = i == 3 ? '\n' : ',';
    }
    while (out < header + sizeof(header) - 1) *out++ = ' ';
    *out = '\n';
    int result = ((int (*)(unsigned int, unsigned int, const void *))0x012B3B08)(handle, sizeof(header), header);
    gfx_sdlog_last_write_result = result;
    if (result > 0) gfx_sdlog_written_bytes += result;
    if (result == sizeof(header)) gfx_sdlog_volume_bytes = sizeof(header);
    return result == sizeof(header);
}

/* 方法说明：首批创建、后续追加；每批关闭落盘，64MiB前切新卷并保留同一会话编号。 */
static int gfx_sdlog_flush(const char *data, unsigned int bytes) {
    if (gfx_sdlog_file_created && gfx_sdlog_volume_bytes + bytes > GFX_LOG_VOLUME_BYTES) {
        gfx_sdlog_file_created = 0;
        ++gfx_sdlog_volume;
    }
    unsigned int handle = gfx_sdlog_file_created ?
        ((unsigned int (*)(const char *, unsigned int))0x012B38B8)(gfx_sdlog_path, 2) : gfx_sdlog_create();
    if (!handle && !gfx_sdlog_session) {
        /* 中文说明：沿用首次创建失败时尝试另一逻辑SD的行为，成功后固定该盘。 */
        gfx_sdlog_path[0] = (char)((unsigned int (*)(unsigned int))0x012B2DA8)(1);
        gfx_sdlog_file_index = 0;
        handle = gfx_sdlog_create();
    }
    gfx_sdlog_open_result = handle;
    if (!handle) { gfx_sdlog_active = 0; return 0; }
    if (!gfx_sdlog_session) gfx_sdlog_session = gfx_sdlog_file_index;
    int ready = gfx_sdlog_file_created || gfx_sdlog_header(handle);
    if (ready && gfx_sdlog_file_created) {
        /* 中文说明：原厂更新打开后显式定位到已成功落盘的末尾，再提交下一批事件。 */
        gfx_sdlog_last_seek_result = ((int (*)(unsigned int, unsigned long long, unsigned int))0x012B3BF0)(
            handle, gfx_sdlog_volume_bytes, 0);
        ready = gfx_sdlog_last_seek_result == 0;
    }
    if (ready) {
        gfx_sdlog_last_write_result = ((int (*)(unsigned int, unsigned int, const void *))0x012B3B08)(handle, bytes, data);
        if (gfx_sdlog_last_write_result > 0) {
            gfx_sdlog_written_bytes += gfx_sdlog_last_write_result;
            gfx_sdlog_volume_bytes += gfx_sdlog_last_write_result;
        }
    }
    gfx_sdlog_last_close_result = ((int (*)(unsigned int, unsigned int, unsigned int))0x012B39B4)(handle, 0, 0);
    gfx_sdlog_file_created = ready && gfx_sdlog_last_write_result == (int)bytes && gfx_sdlog_last_close_result == 0;
    if (!gfx_sdlog_file_created) gfx_sdlog_active = 0;
    return gfx_sdlog_file_created;
}

/* 方法说明：只格式化已提交且读取期间未被覆盖的一个事件，检测线程不等待文件I/O。 */
static char *gfx_sdlog_format(char *out, GfxSdLogEvent *event, unsigned int sequence) {
    if (__atomic_load_n(&event->sequence, __ATOMIC_ACQUIRE) != sequence + 1) return out;
    char *first = out;
    unsigned int values[8] = {sequence, event->event, event->time_lo, event->time_hi,
                               event->a, event->b, event->c, event->d};
    if (__atomic_load_n(&event->sequence, __ATOMIC_ACQUIRE) != sequence + 1) return first;
    for (unsigned int field = 0; field < 8; ++field) {
        out = gfx_sdlog_hex(out, values[field]);
        *out++ = field == 7 ? '\n' : ',';
    }
    return out;
}

/* 方法说明：按消费游标输出新增事件；环溢出记录丢失范围，未提交事件留到下次唤醒。 */
static int gfx_sdlog_drain(unsigned int force) {
    if (!gfx_sdlog_active) return 0;
    unsigned int available = __atomic_load_n(&gfx_sdlog_next, __ATOMIC_ACQUIRE);
    if (available == gfx_sdlog_written_sequence) return 0;
    unsigned long long now = gfx_sdlog_clock();
    if (!force && gfx_sdlog_file_created && available - gfx_sdlog_written_sequence < 16 &&
        (!gfx_sdlog_frequency || now - gfx_sdlog_last_flush < gfx_sdlog_frequency / 4u)) return 0;
    char *out = gfx_sdlog_text;
    unsigned int cursor = gfx_sdlog_written_sequence;
    if (available - cursor > GFX_LOG_CAPACITY) {
        unsigned int lost = available - cursor - GFX_LOG_CAPACITY;
        const char *prefix = "#DROP,";
        while (*prefix) *out++ = *prefix++;
        out = gfx_sdlog_hex(out, cursor); *out++ = ',';
        out = gfx_sdlog_hex(out, lost); *out++ = '\n';
        gfx_sdlog_lost_events += lost;
        cursor += lost;
    }
    unsigned int first = cursor;
    while (cursor < available && cursor - first < GFX_LOG_BATCH_EVENTS) {
        char *next = gfx_sdlog_format(out, &gfx_sdlog_ring[cursor % GFX_LOG_CAPACITY], cursor);
        if (next == out) break;
        out = next;
        ++cursor;
    }
    unsigned int bytes = (unsigned int)(out - gfx_sdlog_text);
    if (!bytes) return 0;
    unsigned int padded = (bytes + 511u) & ~511u;
    for (unsigned int i = bytes; i < padded; ++i) gfx_sdlog_text[i] = ' ';
    if (padded != bytes) gfx_sdlog_text[padded - 1] = '\n';
    if (!gfx_sdlog_flush(gfx_sdlog_text, padded)) return 0;
    gfx_sdlog_written_sequence = cursor;
    gfx_sdlog_window_start = cursor;
    gfx_sdlog_last_flush = now;
    return cursor != first;
}

/* 方法说明：低优先级写卡任务持续消费新增批次，检测线程只发布RAM事件及合并唤醒。 */
static void gfx_sdlog_writer(unsigned int unused) {
    (void)unused;
    for (;;) {
        ((int (*)(void))0x00051A2C)();
        __atomic_store_n(&gfx_sdlog_wake_pending, 0, __ATOMIC_RELEASE);
        unsigned int force = __atomic_exchange_n(&gfx_sdlog_force, 0, __ATOMIC_ACQ_REL);
        while (gfx_sdlog_drain(force)) {}
    }
}

/* 方法说明：原厂检测初始化时创建日志任务，默认核约束由原厂SDK保留，避免日志依赖YuNet核2能否运行。 */
void gfx_sd_log_init(void) {
    if (gfx_sdlog_started) return;
    gfx_sdlog_started = 1;
#ifdef GFX_SD_LOG_RTOS_CLOCK
    /* 中文说明：原厂012B712C返回每tick为10，012B710C将tick差乘10；此版本按100Hz记录，不改硬件定时器。 */
    gfx_sdlog_frequency = 100u;
#else
    __asm__ volatile("mrc p15, 0, %0, c14, c0, 0" : "=r"(gfx_sdlog_frequency));
#endif
    gfx_sdlog_path[0] = (char)((unsigned int (*)(unsigned int))0x012B2DA8)(0);
    unsigned int task[6] = {2, 0, (unsigned int)(unsigned long)gfx_sdlog_writer, 13,
                            sizeof(gfx_sdlog_stack), (unsigned int)(unsigned long)gfx_sdlog_stack};
    gfx_sdlog_task_result = ((int (*)(unsigned int, const void *))0x0004C270)(GFX_LOG_TASK, task);
    if (gfx_sdlog_task_result != 0) return;
    ((int (*)(unsigned int, const char *))0x00059578)(GFX_LOG_TASK, "sd-aflog");
    gfx_sdlog_active = 1;
#ifdef GFX_SD_LOG_RTOS_CLOCK
    GFX_SD_LOG(GFX_LOG_BOOT, 0x41464435u, gfx_sdlog_frequency, 201, gfx_sdlog_path[0]);
#else
    GFX_SD_LOG(GFX_LOG_BOOT, 0x41464434u, gfx_sdlog_frequency, 201, gfx_sdlog_path[0]);
#endif
}

/* 方法说明：原子预留独立事件槽并在字段写完后发布；只在尚未投递唤醒时通知原厂日志任务。 */
void gfx_sd_log_emit(unsigned int event_id, unsigned int a, unsigned int b, unsigned int c, unsigned int d) {
    if (!gfx_sdlog_active) return;
    unsigned int sequence = __atomic_fetch_add(&gfx_sdlog_next, 1, __ATOMIC_RELAXED);
    GfxSdLogEvent *event = &gfx_sdlog_ring[sequence % GFX_LOG_CAPACITY];
    __atomic_store_n(&event->sequence, 0, __ATOMIC_RELEASE);
    unsigned long long now = gfx_sdlog_clock();
    event->event = event_id;
    event->time_lo = (unsigned int)now;
    event->time_hi = (unsigned int)(now >> 32);
    event->a = a; event->b = b; event->c = c; event->d = d;
    __atomic_store_n(&event->sequence, sequence + 1, __ATOMIC_RELEASE);
    if (__atomic_exchange_n(&gfx_sdlog_wake_pending, 1, __ATOMIC_ACQ_REL) == 0)
        ((int (*)(unsigned int))0x000561F4)(GFX_LOG_TASK);
}

/* 方法说明：阶段结束时请求后台写出尾批，调用者继续原厂流程，由日志任务完成I/O。 */
void gfx_sd_log_request_flush(void) {
    if (!gfx_sdlog_active) return;
    __atomic_store_n(&gfx_sdlog_force, 1, __ATOMIC_RELEASE);
    if (__atomic_exchange_n(&gfx_sdlog_wake_pending, 1, __ATOMIC_ACQ_REL) == 0)
        ((int (*)(unsigned int))0x000561F4)(GFX_LOG_TASK);
}

/* 方法说明：记录等待中的阶段和完成计数；频率不可用时每64次请求留下原始计数，不猜测计时单位。 */
void gfx_sd_log_poll(unsigned int phase, unsigned int completed, unsigned int settings, unsigned int result) {
    unsigned long long now = gfx_sdlog_clock();
    unsigned int calls = gfx_sdlog_poll_count++;
    if (calls == 0 || (gfx_sdlog_frequency && now - gfx_sdlog_last_poll >= gfx_sdlog_frequency) ||
        (!gfx_sdlog_frequency && (calls & 63u) == 0)) {
        gfx_sdlog_last_poll = now;
        GFX_SD_LOG(GFX_LOG_HEARTBEAT, phase, completed, settings, result);
    }
}
