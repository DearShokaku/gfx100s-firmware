/* 中文模块说明：GFX100S原厂脸眼链路只读观测，记录请求、硬件槽、候选、眼点及AF采用。 */
#include "native_sd_diagnostic.h"

typedef unsigned int u32;
typedef unsigned short u16;
typedef unsigned char u8;

enum {
    N_SUBMIT = 40, N_INPUT, N_CONFIG, N_RAW0, N_RAW1, N_HEADER,
    N_FACE_RAW, N_FACE_OUT, N_EYE_BEGIN, N_EYE_DESC, N_EYE_SEED,
    N_EYE_RAW, N_EYE_END, N_E_RECORD, N_SDK_CACHE, N_REGION_BEGIN,
    N_REGION_END, N_AF_SELECT, N_CANCEL, N_TIMING, N_SUBMIT_RETURN, N_FACE_PUBLISH
};

typedef struct {
    u32 stack, id, capture, input, descriptor, output, flag, mode;
} NativeDiagCall;

static NativeDiagCall gfx_native_diag_calls[32];
static u32 gfx_native_diag_call_slot, gfx_native_diag_ready;
static u32 gfx_native_diag_submit_seen, gfx_native_diag_face_id, gfx_native_diag_face_capture;
static u32 gfx_native_diag_completed_face, gfx_native_diag_completed_capture;
static u32 gfx_native_diag_eye_seen, gfx_native_diag_latest_eye, gfx_native_diag_region_seen;
static u32 gfx_native_diag_latest_eye_capture;
static u32 gfx_native_diag_face_tick, gfx_native_diag_eye_tick, gfx_native_diag_region_tick;
static u32 gfx_native_diag_face_settings = 0xFFFFFFFFu, gfx_native_diag_af_selection = 0xFFFFFFFFu;
volatile u32 gfx_native_diag_hits[24];

/* 方法说明：读取原厂当前INPUT设置和实际UI状态，作为日志字段而不改变设置。 */
static u32 gfx_native_diag_settings(void) {
    return *(volatile const u8 *)0x01C982B7 | ((u32)*(volatile const u8 *)0x01C982B9 << 16);
}

/* 方法说明：沿原厂SDK取得100Hz tick，用于选择详细采样请求。 */
static u32 gfx_native_diag_tick(void) {
    u32 ticks;
    ((void (*)(u32 *, u32 *))0x012B7148)(&ticks, 0);
    return ticks;
}

/* 方法说明：分别记录通用计数器原值、频率和CPU，供真机配对高分辨率耗时。 */
static void gfx_native_diag_time(u32 id, u32 stage) {
    u32 lo, hi, frequency;
    __asm__ volatile("mrrc p15, 0, %0, %1, c14" : "=r"(lo), "=r"(hi));
    __asm__ volatile("mrc p15, 0, %0, c14, c0, 0" : "=r"(frequency));
    GFX_SD_LOG(N_TIMING, id, stage | (gfx_sd_log_cpu() << 16), lo, hi);
    GFX_SD_LOG(N_TIMING, id, stage | 0x80000000u, frequency, gfx_native_diag_tick());
}

/* 方法说明：以调用栈地址保存并查找该次调用，返回点恢复同一输入与输出指针。 */
static NativeDiagCall *gfx_native_diag_call(u32 stack, u32 create) {
    if (!create) {
        for (u32 i = 0; i < 32; ++i)
            if (gfx_native_diag_calls[i].stack == stack) return &gfx_native_diag_calls[i];
        return 0;
    }
    NativeDiagCall *call = &gfx_native_diag_calls[gfx_native_diag_call_slot++ & 31u];
    call->stack = stack;
    call->capture = 0;
    call->input = call->descriptor = call->output = call->flag = call->mode = 0;
    return call;
}

/* 方法说明：按两个原始32位字分组记录结构，编号同时带记录索引及字节偏移。 */
static void gfx_native_diag_words(u32 event, u32 id, u32 record, const void *pointer, u32 bytes) {
    const u8 *data = pointer;
    for (u32 offset = 0; offset < bytes; offset += 8) {
        u32 a = 0, b = 0;
        for (u32 i = 0; i < 4 && offset + i < bytes; ++i) a |= (u32)data[offset + i] << (i * 8);
        for (u32 i = 0; i < 4 && offset + 4 + i < bytes; ++i) b |= (u32)data[offset + 4 + i] << (i * 8);
        GFX_SD_LOG(event, id, (record << 16) | offset, a, b);
    }
}

/* 方法说明：详细请求每秒抽取一组，开关切换时立即抽取；各采样点保留原厂业务字段。 */
void gfx_native_af_observe(u32 hook, const u32 *r) {
    __atomic_fetch_add(&gfx_native_diag_hits[hook], 1u, __ATOMIC_RELAXED);
    u32 stack = (u32)(unsigned long)(r + 14), settings = gfx_native_diag_settings();
    NativeDiagCall *call;
    if (hook == 23) {
        gfx_sd_log_init();
        gfx_native_diag_ready = 1;
        return;
    }
    if (!gfx_native_diag_ready) return;
    switch (hook) {
    case 1: /* 原厂提交入口，原栈键区分被拒绝与被接受的提交。 */
        call = gfx_native_diag_call(stack, 1);
        call->id = ++gfx_native_diag_submit_seen;
        call->input = r[0]; call->descriptor = r[1];
        break;
    case 2: /* 已通过原厂参数检查，尚未配置硬件。 */
        call = gfx_native_diag_call(r[11] + 4, 0);
        if (!call) break;
        gfx_native_diag_face_id = call->id;
        {
            u32 now = gfx_native_diag_tick();
            gfx_native_diag_face_capture = !gfx_native_diag_face_tick ||
                now - gfx_native_diag_face_tick >= 100 || settings != gfx_native_diag_face_settings;
            call->capture = gfx_native_diag_face_capture;
            if (!call->capture) break;
            gfx_native_diag_face_tick = now;
            gfx_native_diag_face_settings = settings;
            const u32 *descriptor = (const u32 *)(unsigned long)r[5];
            GFX_SD_LOG(N_SUBMIT, call->id, descriptor[0], descriptor[2], settings);
            gfx_native_diag_words(N_INPUT, call->id, 0, descriptor, 28);
            gfx_native_diag_words(N_INPUT, call->id, 1, (void *)(unsigned long)r[6], 4);
            gfx_native_diag_time(call->id, 1);
        }
        break;
    case 3: /* 025A9E54：硬件工作配置入口。 */
        if (gfx_native_diag_face_capture) {
            const u8 *request = (const u8 *)(unsigned long)r[0];
            GFX_SD_LOG(N_CONFIG, gfx_native_diag_face_id, *(const u16 *)(request + 2),
                *(const u32 *)(request + 8), *(const u32 *)(request + 0x88));
            gfx_native_diag_words(N_CONFIG, gfx_native_diag_face_id, 1, request + 0x10, 120);
        }
        break;
    case 4: /* 六路就绪后、实际START前。 */
        if (gfx_native_diag_face_capture) gfx_native_diag_time(gfx_native_diag_face_id, 2);
        break;
    case 5: /* 原驱动已读出的三字硬件槽。 */
        if (gfx_native_diag_face_capture) {
            const u32 *slot = (const u32 *)(unsigned long)r[5];
            GFX_SD_LOG(N_RAW0, gfx_native_diag_face_id, r[6], slot[0], slot[1]);
            GFX_SD_LOG(N_RAW1, gfx_native_diag_face_id, r[6], slot[2], 0);
        }
        break;
    case 6: /* 完成处理的结果头已存入原函数栈。 */
        if (gfx_native_diag_face_capture) {
            gfx_native_diag_words(N_HEADER, gfx_native_diag_face_id, 0, (void *)(unsigned long)(r[11] - 0x1C), 16);
            gfx_native_diag_time(gfx_native_diag_face_id, 3);
        }
        break;
    case 7: /* 上层整理接口中间候选，按原始结构保存。 */
        if (gfx_native_diag_completed_capture) {
            const u8 *records = (const u8 *)0x03AD7ABC;
            u32 count = records[0];
            GFX_SD_LOG(N_FACE_RAW, gfx_native_diag_completed_face, 0xFFFFFFFFu, count, r[0]);
            for (u32 i = 0; i < count && i < 16; ++i)
                gfx_native_diag_words(N_FACE_RAW, gfx_native_diag_completed_face, i, records + 4 + i * 0x48, 0x48);
        }
        break;
    case 8: /* 已截到10条的上层候选，保留坐标变换后的全部记录。 */
        if (gfx_native_diag_completed_capture) {
            const u8 *records = (const u8 *)(unsigned long)r[7];
            u32 count = records[0];
            GFX_SD_LOG(N_FACE_OUT, gfx_native_diag_completed_face, 0xFFFFFFFFu, count, 0);
            for (u32 i = 0; i < count && i < 10; ++i)
                gfx_native_diag_words(N_FACE_OUT, gfx_native_diag_completed_face, i, records + 4 + i * 0x34, 0x34);
        }
        break;
    case 9: /* 裁剪内眼搜索完整入口，另设眼调用ID并保存原厂描述。 */
        call = gfx_native_diag_call(stack, 1);
        call->id = ++gfx_native_diag_eye_seen;
        call->input = r[0]; call->descriptor = *(const u32 *)(unsigned long)stack;
        call->output = *(const u32 *)(unsigned long)(stack + 4);
        {
            u32 now = gfx_native_diag_tick();
            call->capture = !gfx_native_diag_eye_tick || now - gfx_native_diag_eye_tick >= 100;
            if (!call->capture) break;
            gfx_native_diag_eye_tick = now;
            GFX_SD_LOG(N_EYE_BEGIN, call->id, gfx_native_diag_completed_face, r[0], r[1] | (r[2] << 16));
            gfx_native_diag_words(N_EYE_DESC, call->id, 0, (void *)(unsigned long)call->descriptor, 0xB0);
            gfx_native_diag_words(N_EYE_DESC, call->id, 1, (void *)(unsigned long)r[3], 8);
            gfx_native_diag_time(call->id, 4);
        }
        break;
    case 10: /* 正面像素核前的几何眼初值。 */
        call = gfx_native_diag_call(r[11] + 4, 0);
        if (call && call->capture)
            gfx_native_diag_words(N_EYE_SEED, call->id, 0, (void *)(unsigned long)*(const u32 *)(unsigned long)stack, 8);
        break;
    case 11: /* 逆缩放之前的局部点与实际裁剪参数。 */
        call = gfx_native_diag_call(r[11] + 4, 0);
        if (call && call->capture) {
            gfx_native_diag_words(N_EYE_RAW, call->id, 0, (void *)(unsigned long)r[5], 8);
            GFX_SD_LOG(N_EYE_RAW, call->id, 0xFFFFFFFFu, r[4], r[6] | (r[7] << 16));
            gfx_native_diag_time(call->id, 5);
        }
        break;
    case 12: /* 逆变换完成后，记录同一调用的全图点。 */
        call = gfx_native_diag_call(r[11] + 4, 0);
        if (call) {
            gfx_native_diag_latest_eye = call->id;
            gfx_native_diag_latest_eye_capture = call->capture;
            if (call->capture) {
                gfx_native_diag_words(N_EYE_END, call->id, 0, (void *)(unsigned long)call->output, 8);
                gfx_native_diag_time(call->id, 6);
                gfx_sd_log_request_flush();
            }
            call->stack = 0;
        }
        break;
    case 13: /* 最新E记录已经写入坐标与状态，时间字段原值另记。 */
        if (gfx_native_diag_latest_eye_capture) {
            gfx_native_diag_words(N_E_RECORD, gfx_native_diag_latest_eye, 0, (void *)0x03ADEDF4, 12);
            gfx_native_diag_words(N_E_RECORD, gfx_native_diag_latest_eye, 1, (void *)0x03ADEEB0, 12);
            GFX_SD_LOG(N_E_RECORD, gfx_native_diag_latest_eye, 0xFFFFFFFFu, *(const u32 *)(unsigned long)(r[11] - 0x114), 0);
        }
        break;
    case 14: /* SDK实际读取点的入口，按当前选眼及缓存记录来源。 */
        if (gfx_native_diag_latest_eye_capture) {
            GFX_SD_LOG(N_SDK_CACHE, gfx_native_diag_latest_eye, r[0], r[1], settings);
            gfx_native_diag_words(N_SDK_CACHE, gfx_native_diag_latest_eye, 1, (void *)0x03ADF0AC, 64);
        }
        break;
    case 15: /* 上层眼区域请求及第五个输出状态参数。 */
        call = gfx_native_diag_call(stack, 1);
        call->id = ++gfx_native_diag_region_seen;
        call->input = r[0]; call->output = r[3]; call->flag = *(const u32 *)(unsigned long)stack;
        call->mode = r[1];
        {
            u32 now = gfx_native_diag_tick();
            call->capture = !gfx_native_diag_region_tick || now - gfx_native_diag_region_tick >= 100;
            if (!call->capture) break;
            gfx_native_diag_region_tick = now;
            GFX_SD_LOG(N_REGION_BEGIN, call->id, gfx_native_diag_latest_eye, r[1], settings);
            if (call->input) gfx_native_diag_words(N_REGION_BEGIN, call->id, 1, (void *)(unsigned long)call->input, 8);
        }
        break;
    case 16: /* 区域接口统一返回，读取实际输出状态与区域。 */
        call = gfx_native_diag_call(r[11] + 4, 0);
        if (call) {
            if (call->capture) {
                u32 valid = r[0] == 0 && call->flag ? *(const u8 *)(unsigned long)call->flag : 0;
                GFX_SD_LOG(N_REGION_END, call->id, valid, r[0], call->mode);
                if (valid && call->output)
                    gfx_native_diag_words(N_REGION_END, call->id, 1, (void *)(unsigned long)call->output, 8);
                gfx_sd_log_request_flush();
            }
            call->stack = 0;
        }
        break;
    case 17: /* 原厂主AF结果头写入选眼结论的同点，只记录。 */
        if (r[4] == 0x03338408 && (gfx_native_diag_face_capture || r[2] != gfx_native_diag_af_selection)) {
            gfx_native_diag_af_selection = r[2];
            GFX_SD_LOG(N_AF_SELECT, gfx_native_diag_face_id, r[2], r[3], settings);
            gfx_native_diag_words(N_AF_SELECT, gfx_native_diag_latest_eye, 1, (void *)(unsigned long)(r[11] - 0xF8), 0x28);
        }
        break;
    case 18:
        GFX_SD_LOG(N_CANCEL, gfx_native_diag_face_id, r[13], *(const u32 *)0x01CC6424, settings);
        gfx_sd_log_request_flush();
        break;
    case 19:
        call = gfx_native_diag_call(r[11] + 4, 0);
        if (call) {
            if (call->capture) GFX_SD_LOG(N_SUBMIT_RETURN, call->id, r[7], *(const u8 *)0x0290B4CC, 0);
            call->stack = 0;
        }
        break;
    case 20: /* 原厂结果bank切换点：候选读取使用已完成代次。 */
        gfx_native_diag_completed_face = gfx_native_diag_face_id;
        gfx_native_diag_completed_capture = gfx_native_diag_face_capture;
        if (gfx_native_diag_completed_capture) {
            GFX_SD_LOG(N_FACE_PUBLISH, gfx_native_diag_completed_face,
                *(const u8 *)0x03AB8C18, *(const u8 *)0x028ED84F, 0);
            gfx_sd_log_request_flush();
        }
        break;
    default:
        break;
    }
}
