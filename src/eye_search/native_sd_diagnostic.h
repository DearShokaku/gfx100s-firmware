/* 中文模块说明：GFX100S SD/RAM诊断事件接口，后台持续追加并按64MiB分卷。 */
#ifndef GFX_NATIVE_SD_DIAGNOSTIC_H
#define GFX_NATIVE_SD_DIAGNOSTIC_H

enum {
    GFX_LOG_BOOT = 1, GFX_LOG_BIND, GFX_LOG_REQUEST, GFX_LOG_TASK_CREATE,
    GFX_LOG_AFFINITY, GFX_LOG_WAKE, GFX_LOG_NN_ENTRY, GFX_LOG_NN_BEGIN,
    GFX_LOG_PREP_BEGIN, GFX_LOG_PREP_END, GFX_LOG_OP_BEGIN, GFX_LOG_OP_END,
    GFX_LOG_NN_END, GFX_LOG_PUBLISH, GFX_LOG_ALLOC, GFX_LOG_ALLOC_FAIL,
    GFX_LOG_CANCEL, GFX_LOG_HEARTBEAT, GFX_LOG_INPUT_STATS, GFX_LOG_NATIVE_CONSUME,
    GFX_LOG_CANCEL_SOURCE, GFX_LOG_CANCEL_COMPLETE, GFX_LOG_CANCEL_CONTEXT,
    GFX_LOG_RESOURCE_RELEASE, GFX_LOG_CANCEL_STATE, GFX_LOG_HEAP_STATE
};

#ifdef GFX_SD_DIAGNOSTIC
/* 方法说明：登记独立低优先级写卡任务；只创建本次诊断日志，不改变检测开关。 */
void gfx_sd_log_init(void);
/* 方法说明：向固定RAM事件环写入时间和四个原始字段，文件I/O由写卡任务处理。 */
void gfx_sd_log_emit(unsigned int event, unsigned int a, unsigned int b, unsigned int c, unsigned int d);
/* 方法说明：在阶段结束时通知后台落盘当前尾批。 */
void gfx_sd_log_request_flush(void);
/* 方法说明：以低频心跳记录调度和检测阶段，避免每个原厂短请求都写日志。 */
void gfx_sd_log_poll(unsigned int phase, unsigned int completed, unsigned int settings, unsigned int result);
/* 方法说明：只读当前核编号，区分任务已分配与任务真正进入核2执行。 */
unsigned int gfx_sd_log_cpu(void);
/* 方法说明：在原厂图形堆锁内汇总空闲总量和64字节对齐后的最大连续块。 */
void gfx_sd_log_heap(unsigned int requested);
#define GFX_SD_LOG(event,a,b,c,d) gfx_sd_log_emit(event,(unsigned int)(a),(unsigned int)(b),(unsigned int)(c),(unsigned int)(d))
#else
#define gfx_sd_log_init() ((void)0)
#define gfx_sd_log_poll(a,b,c,d) ((void)0)
#define gfx_sd_log_request_flush() ((void)0)
#define GFX_SD_LOG(event,a,b,c,d) ((void)0)
#endif

#endif
