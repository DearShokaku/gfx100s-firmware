# FC 的 Q 图标尺寸修复

版本：0.1.2-preview，2026-12-05。

## 问题与修复

FC 的 Q 资源描述为 80×48，但生成器复用了只允许缩小的通用函数，36×26 的可见轮廓仅居中放入画布。之前的检查覆盖资源查询、图标显示和字母镂空，遗漏了与原厂同位置的实际大小比较。

本轮调整 FC 的 Q 图稿坐标，在 80×48 控件内保留与原厂接近的边缘留白。研究生成器 `gfx100s_fc_art.py` 与独立构建中的 `FilmArtwork.fit_fc_quick` 输出相同的 1,372 字节图稿。

## 实际界面对照

同一无窗口模拟器从 Boot ROM 读取完整版 SD 包，经原厂菜单选择胶片，再用 CLI 导出 1024×768 的原厂 Q 帧缓冲。以下仅保留 Q 格子：

| 旧 FC | 原厂参考 RA | 修正 FC |
| --- | --- | --- |
| ![旧FC](images/fc-q-before.png) | ![RA](images/fc-q-ra.png) | ![新FC](images/fc-q-after.png) |
| 58×42 像素 | 117×71 像素 | **116×71 像素** |

同位置原厂 Provia 也是 117×71 像素。尺寸按格子内亮色图标的实际可见边界测量。Q 介绍页的官方 FC 彩色图稿沿用 160×160 资源，本次亦经原厂菜单打开检查。

## 验证范围

| 检查 | 结果 |
| --- | --- |
| 修改范围 | 仅 FC 的 Q 图稿坐标；去掉这些坐标差异后整份映像一致 |
| 路径／画笔 | 原有填充、镂空、描边和颜色数据沿用 |
| 单项回归 | 五项通过，新增可见尺寸与修改范围两项 |
| 源片段 | 60 份 ARM 源片段重汇编通过 |
| SD 装载 | 两个内部开发配置的实际 ARM 完整 RAM 还原通过 |
| 最终界面 | 完整版实际 MODE22／UI4、Q 状态 1110，FC 与原厂大小对齐 |
| 对外固件 | 一个完整版，包含 RA、FC、眼搜索优化、日志和快速加载 |

结构化尺寸记录见 [FC图标尺寸验证.json](FC图标尺寸验证.json)。

```mermaid
flowchart LR
    old["旧图稿：36×26轮廓"] --> cap["缩放上限1倍"]
    cap --> tiny["Q实显58×42：偏小"]
    fixed["修正Q图稿坐标和留白"] --> render["原厂绘制器输出"]
    render --> compare["FC116×71；原厂117×71"]
    classDef problem fill:#fee2e2,stroke:#dc2626,color:#7f1d1d
    classDef change fill:#fef3c7,stroke:#d97706,color:#78350f
    classDef result fill:#dcfce7,stroke:#16a34a,color:#14532d
    class old,cap,tiny problem
    class fixed,render change
    class compare result
```
