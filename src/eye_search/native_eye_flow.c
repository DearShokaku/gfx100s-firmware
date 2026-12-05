/* 中文模块说明：原厂局部眼搜索的等结果重采样与小整数区域排序模块。 */
typedef unsigned char u8;
typedef unsigned short u16;
typedef signed short i16;
typedef unsigned int u32;
typedef signed int i32;

/* 中文结构说明：原厂28字节连通区域记录，保留原标志和统计布局。 */
typedef struct {
    u16 flags, left, top, right, bottom, span_count, count, reserved;
    i32 sum_x, sum_y, sum_gray;
} EyeRegion;

/* 中文结构说明：浅树节点，叶节点保存Q10眼部质量分，内部节点比较整数特征。 */
typedef struct { i16 feature, threshold, left, right, score, unused; } EyeRankNode;

/* 中文结构说明：固定上限的紧凑森林，电脑训练后写入同一个模块的数据段。 */
typedef struct {
    i32 enabled, trees, accept, margin;
    i16 roots[12];
    EyeRankNode nodes[180];
} EyeRankModel;

/* 中文说明：构建时写入固定模型，运行时仅读取；独立评测可在每图前装载场次留出模型。 */
volatile EyeRankModel gfx_eye_rank_model = {0};

/* 方法说明：保持原厂负数向零取整的Q12坐标变换。 */
static i32 truncate_q12(i32 value) {
    return (value + (value < 0 ? 4095 : 0)) >> 12;
}

/* 方法说明：每张局部图只查一次正余弦，逐行复用纵向项，保持原厂采样及取消语义。 */
int gfx_eye_resample(u8 *output, u32 width_arg, u32 height_arg, const u16 *center,
                     u32 step_arg, u32 roll_arg, const u8 *input,
                     u32 input_width_arg, u32 input_height_arg) {
    u16 width = width_arg, height = height_arg, step = step_arg;
    u16 input_width = input_width_arg, input_height = input_height_arg;
    i32 cx = center[0], cy = center[1];
    if (cx + ((step * (width_arg >> 1)) >> 10) + 1 >= input_width) return 0;
    if (cy + ((step * (height_arg >> 1)) >> 10) + 1 >= input_height) return 0;
    if ((i16)height <= 0) return 1;
    volatile u8 *cancel = (volatile u8 *)0x03ADB9C0;
    if (*cancel == 1) return 0;
    i32 roll = (i16)roll_arg;
    i32 sine = ((i32 (*)(i32))0x025A1278)(roll);
    i32 cosine = ((i32 (*)(i32))0x025A12EC)(roll);
    i32 origin_x = 512 - step * (width_arg >> 1);
    i32 y_acc = 512 - step * (height_arg >> 1);
    for (i32 y = 0; y < (i16)height; ++y, y_acc += step) {
        i32 sy = (i16)(cy + (i16)(y_acc >> 10));
        i32 dy = sy - cy;
        i32 sine_y = sine * dy, cosine_y = cosine * dy;
        i32 x_acc = origin_x;
        for (i32 x = 0; x < (i16)width; ++x, x_acc += step) {
            i32 sx = (i16)(cx + (x_acc >> 10));
            i32 rx, ry;
            if (roll == 0) { rx = sx; ry = sy; }
            else {
                i32 dx = sx - cx;
                rx = (i16)(cx + truncate_q12(cosine * dx - sine_y));
                ry = (i16)(cy + truncate_q12(sine * dx + cosine_y));
            }
            *output++ = rx < 0 || ry < 0 || rx >= (i16)input_width || ry >= (i16)input_height
                ? 255 : input[ry * input_width * 2 + (rx >> 1) * 4 + (rx & 1)];
        }
        if (y + 1 < (i16)height && *cancel == 1) return 0;
    }
    return 1;
}

/* 方法说明：从原区域统计生成归一化整数特征，计算量随区域数变化。 */
void gfx_eye_region_features(const EyeRegion *r, u32 width, u32 height, i32 *f) {
    i32 w = r->right - r->left + 1, h = r->bottom - r->top + 1;
    i32 area = w * h, n = r->count;
    i32 x = r->sum_x / n, y = r->sum_y / n;
    f[0] = x * 256 / width;
    f[1] = y * 256 / height;
    f[2] = (f[0] < 128 ? 128 - f[0] : f[0] - 128);
    f[3] = (f[1] < 128 ? 128 - f[1] : f[1] - 128);
    f[4] = w * 256 / width;
    f[5] = h * 256 / height;
    f[6] = n * 256 / area;
    f[7] = area * 256 / (width * height);
    f[8] = r->sum_gray / n;
    f[9] = w * 32 / h;
    f[10] = n * 256 / (width * height);
    f[11] = r->span_count * 256 / (width * height);
    f[12] = r->flags >> 3;
    f[13] = r->left * 256 / width;
    f[14] = r->top * 256 / height;
    f[15] = r->right * 256 / width;
    f[16] = r->bottom * 256 / height;
}

/* 方法说明：执行最多12棵深度3浅树，返回累加的Q10质量分。 */
static i32 rank_region(const i32 *features) {
    i32 result = 0;
    for (i32 tree = 0; tree < gfx_eye_rank_model.trees; ++tree) {
        i32 at = gfx_eye_rank_model.roots[tree];
        while (gfx_eye_rank_model.nodes[at].feature >= 0) {
            i32 feature = gfx_eye_rank_model.nodes[at].feature;
            at = features[feature] <= gfx_eye_rank_model.nodes[at].threshold
                ? gfx_eye_rank_model.nodes[at].left : gfx_eye_rank_model.nodes[at].right;
        }
        result += gfx_eye_rank_model.nodes[at].score;
    }
    return result;
}

/* 方法说明：先走原厂形状标记与选择，再用局部区域质量决定是否采用学习排序结果。 */
void gfx_eye_select(u16 *output, EyeRegion *regions, i32 count, const u16 *parameters,
                    u32 eye, u32 mode, const void *thresholds) {
    ((void (*)(void *, void *, i32, const void *, u32, u32, const void *))0x025A5EF0)(
        output, regions, count, parameters, eye, mode, thresholds);
    /* 中文说明：首版排序训练覆盖正面双眼；两条侧面分支继续沿用原厂采用逻辑。 */
    if (!gfx_eye_rank_model.enabled || (eye != 9 && eye != 10)) return;
    i32 best = -1, score = -1, second = -1;
    for (i32 i = 0; i < count; ++i) {
        EyeRegion *r = regions + i;
        if (!r->count) continue;
        i32 features[17];
        gfx_eye_region_features(r, parameters[1], parameters[2], features);
        i32 value = rank_region(features);
        if (value > score) { second = score; score = value; best = i; }
        else if (value > second) second = value;
    }
    if (best >= 0 && score >= gfx_eye_rank_model.accept &&
        score - second >= gfx_eye_rank_model.margin) {
        output[0] = regions[best].sum_x / regions[best].count;
        output[1] = regions[best].sum_y / regions[best].count;
    }
}
