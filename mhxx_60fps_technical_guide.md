# MHXX 3DS (v1.4.0) 60 帧全栈修复技术文档与跨模拟器通用方案

> [!NOTE]
> 本文档系统总结从 [MHGURecomp 参考源码](reference/mhgurecomp/LICENSE) 移植至 [Citra 2104 补丁](patches/citra_2104_mhxx_60fps_full.patch) 的 **Monster Hunter XX（日版 3DS v1.4.0）** 60 帧全套修复方案，覆盖**每 6 秒间歇性掉帧**、**怪物/猎人攻击判定偏移**、**贯通弹（贯 1）与弓贯通箭少伤害**三大核心问题及 **3GX 插件兼容修复**，并给出适用于 **Azahar / Lime3DS / PabloMK7 Citra / Citra MMJ / New 3DS 实机** 的跨模拟器通用落地方案。
>
> **本仓库已归档的研究与产物索引**：
> - 产物包总览与补丁：[README.md](README.md)（含两版即用 `.3gx` 插件 `3gx/`、统一 Git 补丁 `patches/`、可移植源码 `src/`、金手指 `cheats/`、校验清单 `MANIFEST.json` 与已编译 Release x64 产物 `bin/`）
> - 3GX 确定性构建与 ARM11 验证脚本：[scripts/build_mhxx_60fps_3gx.py](scripts/build_mhxx_60fps_3gx.py) / [scripts/verify_mhxx_60fps_3gx.py](scripts/verify_mhxx_60fps_3gx.py)（结果见 [reports/mhxx_60fps_3gx_validation.json](reports/mhxx_60fps_3gx_validation.json)）
> - 3DS ARM32 反汇编证据：[research/mhxx_60fps_atk_shell_disasm.txt](research/mhxx_60fps_atk_shell_disasm.txt)
> - 3DS/Switch 符号与偏移清单：[research/mhxx_60fps_fixes_symbols.json](research/mhxx_60fps_fixes_symbols.json)
> - 单元测试实测报告：[reports/mhxx_60fps_fixes_test_report.txt](reports/mhxx_60fps_fixes_test_report.txt)

---

## 1. 目标二进制基准与 3DS / Switch 偏移对照

### 1.1 目标镜像与校验基准

| 项目 | 数值 |
| --- | --- |
| 目标游戏 | Monster Hunter XX（日版 3DS v1.4.0 更新镜像） |
| 主程序 Title ID | `0004000000197100`（更新补丁 `0004000E00197100`） |
| `code.bin` SHA-256 | `6f66928e0deecdcd20c3b0e67c614e6313dfe92c8dc0b9ba2d7a906d1efe4fe8` |
| 虚拟地址映射 | `VA = file_offset + 0x00100000` |
| 引擎内置时钟频率 | `268,111,856 Hz`（`0x0FFB0FF0`，取自 `0x00624544` 写入 `[sys + 0x1B0]`） |

### 1.2 3DS MHXX v1.4.0 与 Switch MHGU（MHGURecomp）关键符号对照

两作共享 MT Framework 核心代码，但因 3DS ARM32 与 Switch ARM64 指针宽度与结构体对齐差异，**不可直接照搬 Switch 偏移**。以下偏移均由 3DS v1.4.0 `code.bin` 直接反汇编核实：

| 符号 / 字段 | Switch MHGU（MHGURecomp） | 3DS MHXX v1.4.0（已核实） | 类型与语义说明 |
| --- | --- | --- | --- |
| `G_SYS` | `0x02326764` | `0x00D4BD4C` | 全局系统框架实例指针 |
| `SYS_FPS_BASE` | — | `+0x2C` | `f32`，基准帧率常量 `60.0f` |
| `SYS_MAX_FPS` | — | `+0x30` | `f32`，上限帧率（默认 `30.0f`，解锁后 `60.0f`） |
| `SYS_STEP` | `+0x68` | **`+0x5C`** | `f32`，逻辑步长 `mDeltaTime`（30 FPS = `2.0f`，60 FPS = `1.0f`） |
| `MhHitAtk::update` | `0x0036919C` | `0x0099BFDC` | 虚表 `0x00CF955C + 0x18`，入口 `E92D41F0 / E1A04000` |
| `AT_ALIVE / OWNER / VIA` | `+0x05 / +0x0C / +0x10` | `+0x05 / +0x0C / +0x10` | `u8 / u32 / u8`（`via == 0` 表示猎人武器本体） |
| `AT_FLAGS` | `+0x31` | `+0x31` | `u8`，bit 1 表示倒计时乘以所有者动作速度 |
| `AT_DELAY / AT_OPEN / AT_KIND` | `+0x5C / +0x60 / +0x6D` | `+0x5C / +0x60 / +0x6D` | `f32 / f32 / u8`（`kind: 1 = 猎人, 2 = 怪物`） |
| `OWN_SPEED` | `+0x50C` | **`+0x2A4`** | `f32`，所有者动作速度倍率（见 `0x0099C064`） |
| `uShellPlw04_000::update` | `0x0066C880` | `0x00500270` | 弩枪弹药更新，虚表 `0x00CDF2E0 + 0x24`，入口 `E92D43F0 / E1A04000` |
| `uShellPlw10_000::update` | `0x0067957C` | `0x0050A92C` | 弓箭更新，虚表 `0x00CDFF88 + 0x24`，入口 `E92D41F0 / E1A04000` |
| `SH_STEP / SH_POS` | `+0x1C / +0x40` | `+0x1C / +0x40` | `f32` / `f32[3]`，单帧步长与三维坐标 |
| `SH_AGE / SH_AGE_WAS` | `+0x1378 / +0x137C` | **`+0xFFC / +0x1000`** | `f32 / f32`，弹道飞行帧龄与上一帧龄 |
| `SH_HITS` | `+0x15D8`（`u16`） | **`+0x1258`（`u8`）** | 弩枪弹命中次数（3DS 为 `ldrb/strb` 单字节） |
| `AR_VEL / AR_SLOW / AR_REARM` | `+0x1010 / +0x15EC / +0x1404` | **`+0xCB8 / +0x1264 / +0x108C`** | 弓箭速度 `f32[3]` / 减速计时器 `f32` / 再命中冷却 `f32` |

### 1.3 总体修复架构图

```mermaid
flowchart TD
    subgraph HostLayer["主机节拍层 (Fix #1: 消除 6 秒掉帧)"]
        LCD["3DS 模拟 LCD 时钟\nFRAME_TICKS = 4468531\n59.99999910 Hz"]
        LIMITER["Windows 高精度限帧器\nHigh-Res WaitableTimer\n+ 200us Spin Tail"]
        LCD --> LIMITER
    end

    subgraph GuestLayer["客户机代码层 (MHXX JP v1.4.0)"]
        CHEAT["60FPS 金手指\n目标上限 60.0f\n不修改 .text padding"]
        ATK_FN["MhHitAtk::update\n0x0099BFDC"]
        W04_FN["uShellPlw04_000::update\n0x00500270"]
        W10_FN["uShellPlw10_000::update\n0x0050A92C"]
    end

    subgraph HookLayer["Citra 虚拟指令拦截层 (Fix #2 & #3)"]
        FETCH["Dynarmic MemoryReadCode\nDynCom InstructionFetch"]
        TRAMP["虚拟跳板区 0x000F0000..0x000F002F\n零占用客户机 RAM / 零侵入存档"]
        SVC["私有 SVC 分发 0x00F0..0x00F5\nMhxxFpsFixes::HandleSvc"]
        ATK_LOGIC["atkstep 逻辑\n怪物延长末判 / 武器对齐首判"]
        SHELL_LOGIC["shellstep 逻辑\n2帧卡肉冻结 / 帧龄网格 / 弓箭减速"]

        FETCH --> TRAMP
        TRAMP --> SVC
        SVC --> ATK_LOGIC
        SVC --> SHELL_LOGIC
    end

    subgraph PluginLayer["内核扩展兼容层 (Fix #4)"]
        SVC_A0["SVC 0xA0 MapProcessMemoryEx\n支持 Luma3DS 6参数 ABI (r0=0xFFFFFFF2)"]
    end

    CHEAT -.-> LCD
    ATK_FN --> FETCH
    W04_FN --> FETCH
    W10_FN --> FETCH
    SVC_A0 -.-> GuestLayer
```

---

## 2. 问题一：60 帧每 6 秒间歇性掉帧的根因与修复

### 2.1 根因一：LCD 刷新率与引擎限帧器的差拍（Beat Frequency）

原版 Citra 2104 模拟的 3DS 屏幕单帧周期为 `FRAME_TICKS = 4481136`（基于硬件 LCD 行列扫描实测值），对应的模拟 VBlank 频率为：

$$f_{\text{LCD,stock}} = \frac{268{,}111{,}856}{4{,}481{,}136} \approx 59.83122494\,\text{Hz}$$

然而，MHXX 引擎内部的帧率限制器（位于 `0x0088E584..0x0088E590`）在计算每帧目标 tick 数时，以整数时钟 `268,111,856` 除以目标帧率 `60.0f`（由用户 `[60FPS]` 金手指写入 `0x42700000`）：

$$T_{\text{game}} = \frac{268{,}111{,}856}{60.0} \approx 4{,}468{,}530.93\,\text{ticks} \quad (f_{\text{game}} = 60.000000\,\text{Hz})$$

游戏主循环每帧比模拟 LCD 快 `12,605 ticks`（约 `0.28%`），两者之间形成稳定的**差拍周期**：

$$T_{\text{beat}} = \frac{1}{f_{\text{game}} - f_{\text{LCD,stock}}} = \frac{1}{60.0 - 59.83122494} \approx 5.925\,\text{s} \approx 355\,\text{帧}$$

### 2.2 图例：每 5.93 秒差拍撞帧的相位漂移过程

```text
游戏生产节拍 (60.000 Hz, 16.667 ms/帧):
|  F0  |  F1  |  F2  | ... | F353 | F354 | F355 | F356 |
                                              ^ 游戏已完成 355 帧 (5.917 s)

原版 Citra LCD VBlank (59.831 Hz, 16.714 ms/帧):
|  V0   |  V1   |  V2   | ... |  V353  |  V354  |  V355  |
                                             ^ 相位累积落后满整整 1 帧！
                                             |--> GSP 双缓冲被占满，游戏被迫多等 1 个 VBlank
                                             |--> 表现为每 ~6 秒出现一次明显掉帧 / 画面顿挫

修复后 Citra LCD VBlank (FRAME_TICKS = 4468531 -> 59.99999910 Hz):
|  V0  |  V1  |  V2  | ... | V353 | V354 | V355 | V356 |
                                              ^ 差拍周期 > 13 天 (约 6700 万帧)，彻底锁相！
```

### 2.3 根因二：Windows 限帧睡眠精度抖动

原版 `FrameLimiter::DoFrameLimiting`（`src/core/perf_stats.cpp`（见 [完整补丁](patches/citra_2104_mhxx_60fps_full.patch)））直接调用 `std::this_thread::sleep_for(...)`。在 Windows 10/11 上，标准睡眠受系统定时器分辨率影响，单次过睡可达 `1–15 ms`，即使 LCD 频率对齐仍会引入微顿挫。

我们移植了 [reference/mhgurecomp/windows.c](reference/mhgurecomp/windows.c#L114-L138) 的两段式高精度等待 `SleepUntilPrecise`：

```mermaid
flowchart LR
    A["进入 SleepUntilPrecise(target)"] --> B["计算剩余时间 left_ns = target - now"]
    B --> C{"left_ns <= 0 ?"}
    C -- "是" --> DONE["精确到达目标时刻并返回"]
    C -- "否" --> D{"left_ns < 200 us ?"}
    D -- "否 (粗等待阶段)" --> E["SetWaitableTimer(HIGH_RESOLUTION)\n提前 100 us 唤醒\n(配合 timeBeginPeriod(1) RAII)"]
    E --> B
    D -- "是 (精微自旋阶段)" --> F["YieldProcessor() 短自旋\n消除内核唤醒尾延迟"]
    F --> B
```

### 2.4 代码改动与存档兼容性说明

- `src/video_core/gpu.h`（见 [完整补丁](patches/citra_2104_mhxx_60fps_full.patch)）：`FRAME_TICKS = 4468531ull`（`268111856 / 4468531 = 59.99999910 Hz`）。
- `src/core/core_timing.h`（见 [完整补丁](patches/citra_2104_mhxx_60fps_full.patch)）：`SCREEN_REFRESH_RATE = double(BASE_CLOCK_RATE_ARM11) / double(4468531ull)`。
- `src/core/perf_stats.cpp`（见 [完整补丁](patches/citra_2104_mhxx_60fps_full.patch)）：Windows 平台接入 `SleepUntilPrecise`。
- **为何不回退 Citra 2104 的 `#5257`/`#7309`/`#7027`**：`CoreTiming` 序列化结构保持 100% 不变，玩家已有的 Citra 2104 即时存档可直接读取，零破坏性。

---

## 3. 问题二：60 帧怪物伤害判定丢失与猎人反击错位（`atkstep`）

### 3.1 游戏攻击对象的更新机制

通用攻击对象 `MhHitAtk` 在每帧通过 `MhHitAtk::update`（`0x0099BFDC`）推进两个以 **60 FPS 帧数**为单位的浮点倒计时：
- `delay`（`+0x5C`）：起判前摇延迟；
- `open`（`+0x60`）：判定有效持续窗口；
- 有效单步扣减量：$\Delta = \text{step} \times \text{speed}$，其中当 `flags (+0x31) & 0x02` 置位时 `speed = *(f32*)(owner + 0x2A4)`，否则 `1.0f`。

引擎的边界规则如下：
1. **首判规则**：当某次 `update` 把 `delay` 扣减到 $\le 0$ 时，剩余负值转扣入 `open`，并且**当帧立即执行第一次命中检测**；无延迟（`delay = 0`）的攻击在创建后的第一次 `update` 就触发首判。
2. **末判规则**：仅当**下一次** `update` 开头发现 `open <= 0` 时，才将 `alive (+0x05)` 置 0 关闭判定。这意味着把 `open` 扣到 $\le 0$ 的**那一帧依然执行了最后一次命中检测**。

由此导出 30 FPS（$\text{step} = 2.0$）的网格基准：令单格步幅 $g = 2.0 \times \text{speed}$，原始延迟 $d_0 = \max(0, \text{delay})$，原始结束时刻 $E = d_0 + \text{open}$：
- 30 FPS 的首判时刻落在 $g \cdot \max\left(1, \lceil d_0 / g - \varepsilon \rceil\right)$；
- 30 FPS 的末判时刻落在 $g \cdot \lceil E / g - \varepsilon \rceil$。

在 60 FPS（$\text{step} = 1.0$）下，两端边缘各自最多向内偏移 1 个 60 FPS 帧：**首判提前了，末判提早结束了**。

### 3.2 图例：两个典型异常案例对比

#### 案例 A：怪物攻击窗口提前结束（如烬灭刃砸尾：`delay = 82, open = 20, speed = 1.207`）

此时 $g = 2.0 \times 1.207 = 2.414$，$E = 102.0$，30 FPS 第 43 步末判位于 $43 \times 2.414 = 103.802$：

```text
动作时间轴 (60fps 帧):  ... 100.0   101.0   102.0   102.6   103.0   103.8   104.0
                                                |<- 原始 open 结束 (102.0)

30 FPS (每步 +2.414):   ----[U42: 101.39]---------------------[U43: 103.80]---> 命中贴尾!
                                                               (把 open 扣到 -1.80，仍判)

60 FPS 未修复 (+1.207): ----[U84: 101.39]---[U85: 102.60]---X (U86 开头 open<=0 关闭)
                                             ^ 尾巴还没完全压到地面，近身贴尾判定丢失!

60 FPS 修复后 (open += 1.802):
                        ----[U84: 101.39]---[U85: 102.60]---[U86: 103.80]---> 命中贴尾!
```

#### 案例 B：猎人武器本体攻击首判提前（如太刀镜花构反击：`delay = 0, open = 15, speed = 1.0, via = 0`）

```text
动作时间轴 (60fps 帧):    0.0           1.0           2.0           3.0 ... 15.0
                          |受击反击发起

30 FPS (step = 2.0):      ----------------------------[首判 @ t=2.0]---> 怪物头刚好到达刀前 (打出硬直)

60 FPS 未修复 (step=1.0): --------------[首判 @ t=1.0]---> 提前 1 帧！怪物少移动 ~54 单位，打中身体/尾巴

60 FPS 修复后 (delay=1.5, open=13.5):
                          --[t=1.0: delay=0.5 不判]---[t=2.0: delay=-0.5 首判]---> 与 30 FPS 完全一致!
```

### 3.3 核心修复公式与边界保护

在 `MhxxFpsFixes::ApplyAtkPre`（[src/mhxx_fps_fixes.cpp](src/mhxx_fps_fixes.cpp#L236-L302)）中：
1. **过滤范围**：仅处理怪物攻击（`kind == 2`）和猎人武器本体攻击（`kind == 1 && via == 0`）；炮击、猎虫、瓶子、弹药（`via != 0`）直接放行，由 `shellstep` 专门处理。
2. **新窗口识别**：维护 `seen_atk[256]` 环表记录上次 `update` 后的 `(delay, open)`。仅当攻击对象首次出现、或 `delay` 增加、或 `delay <= 0` 且 `open` 增加时判定为新窗口起点（`start = true`），防止后续帧重复延长。
3. **高帧率守卫**：仅在 `0 < step < 1.99f` 时介入，原生 30 FPS（含微小浮点抖动）完全零修改。
4. **首末对齐公式**：
   - 首判提前半步设置防浮点误差：
     $$\text{first} = g \cdot \max\!\left(1.0,\; \lceil d_0 / g - \varepsilon \rceil\right) - 0.5 \cdot \text{step} \cdot \text{speed}$$
     若 $\text{first} > d_0 + \varepsilon$ 且 $\text{first} < E$，则更新 $\text{delay} = \text{first}$，$\text{open} = E - \text{first}$。
   - 怪物末判延长（猎人招式原始窗口多为 2 帧整数倍，无需延长）：
     $$\text{last} = g \cdot \lceil E / g - \varepsilon \rceil, \qquad \text{若 } \text{last} > E + \varepsilon \text{ 则 } \text{open} \mathrel{+}= \text{last} - E$$

---

## 4. 问题三：60 帧贯通 1 少伤害与弓贯通箭步进修复（`shellstep`）

### 4.1 弩枪贯通弹（`uShellPlw04_000::update`，`0x00500270`）

弩枪贯通弹命中怪物后存在**三重耦合机制**：
1. **命中停顿（卡肉）**：命中当次 `update` 弹道静止且不增加帧龄（`SH_AGE`），但停顿时长硬编码为“**1 次 update**”——30 FPS 下是 **2 帧**，60 FPS 下缩水成 **1 帧**！
2. **命中间隔飞行**：下一跳命中在 6 帧（0.1 s）后解锁。30 FPS 下「2 帧停顿 + 4 帧飞行」，60 FPS 下变成「1 帧停顿 + 5 帧飞行」，**每两跳之间的物理间距拉长了 25%**（如实测轰龙正面贯 1：30 FPS 头部吃满 3 跳，60 FPS 第 3 跳飞出头部打到脖子或直接少 1 跳）。
3. **会心距离与帧龄网格**：贯 1 的 $\times 1.5$ 会心距离由弹道飞行帧龄 `SH_AGE`（`+0xFFC`）判定（如 14–26 帧）。若只冻结位置不冻结帧龄，第 3 跳帧龄会偏老 1–2 帧掉出会心；同时 60 FPS 可能在奇数帧龄（如 13 帧）命中，而 30 FPS 每次更新都结束在偶数帧龄（14 帧），导致刚进入会心距离的第一跳丢失 $\times 1.5$ 倍率。

#### 图例：贯通 Lv1 命中后 6 帧周期的逐帧对比（设弹速 `50 单位/帧`，第 1 跳在 `age = 12`）

```text
时间轴 (60fps 帧):    F12(Hit1)   F13      F14      F15      F16      F17      F18(Hit2)
-----------------------------------------------------------------------------------------
[30 FPS 原版]         |--停顿(2帧)--|        |--飞行(2帧)--|        |--飞行(2帧)--|  Hit2
  位移累计:               +0                  +100                  +200          (间距 200)
  帧龄 SH_AGE:            12                   14                    16           (age=16)

[60 FPS 未修复]       |停1|  +50     +50      +50      +50      +50               Hit2
  位移累计:            +0   +50     +100     +150     +200     +250               (间距 250, +25%!)
  帧龄 SH_AGE:         12    13       14       15       16       17               (age 偏老!)

[60 FPS 修复后]       |停1| |冻结1|   +50      +50      +50      +50               Hit2
  位移累计:            +0    +0      +50     +100     +150     +200               (间距 200 精确一致!)
  帧龄 SH_AGE:         12    12       13       14       15       16               (age=16 精确一致!)
  引擎内可见帧龄:      14*   14*      14*      16*      16*      16*              (*GridBefore 对齐偶数)
```

#### 状态流转图（`ApplyW04Pre` / `ApplyW04Post`）

```mermaid
stateDiagram-v2
    [*] --> Flying: 弹药发射
    Flying --> GridAlign: ApplyW04Pre\nGridBefore 将 SH_AGE 对齐至 30fps 偶数网格
    GridAlign --> GameUpdate: 执行原 uShellPlw04_000::update
    GameUpdate --> GridRestore: ApplyW04Post\nGridAfter 还原真实 SH_AGE / SH_AGE_WAS
    GridRestore --> RecordHold: hits(u8) 递增 且 step < 1.99\n记录 held.left = 2.0 - step\n记录 last.age
    RecordHold --> Flying: 返回 (已完成第1帧停顿)
    GridRestore --> FreezeStep: 位于 held_shells 且 left > 0\nkeep = 1 - min(left, step)/step\n同时按 keep 回退 SH_POS 与 SH_AGE
    FreezeStep --> Flying: left <= 0 时释放槽位
    GridRestore --> Flying: 正常飞行
```

> [!IMPORTANT]
> **3DS 专属保护细节**：反汇编 `0x0050036C..0x0050037C` 发现 3DS 版 `uShellPlw04_000` 使用**有符号整数指令 `cmp`** 将 IEEE-754 浮点 `SH_AGE` 与 `240.0f` 比较。因此在 `GridBefore` 中我们将步数钳制为 $\text{steps}_{30} = \max(1.0,\; \lceil (\text{end}_{30} - 0.05)/2.0 \rceil)$，确保 `age0 + off` 在极小初始步长下也严格为正数。

### 4.2 弓贯通箭（`uShellPlw10_000::update`，`0x0050A92C`）

弓箭命中怪物不会停顿，而是启动一个 4 帧减速计时器 `AR_SLOW`（`+0x1264`，命中当帧存为 `4 - step`）。计时器归零当次 `update` 将速度 `AR_VEL`（`+0xCB8`）乘以 `0.7f` 并设置 1 帧再命中冷却 `AR_REARM`（`+0x108C`）：
- **30 FPS**：第 2–4 帧整体处于减速，两跳间位移为 $2 + 2 \times 0.7 = 3.4$ 帧速度，第 4 帧立刻解除 1 帧冷却并打出下一跳。
- **60 FPS 未修复**：仅第 3–4 帧减速，两跳间位移膨胀为 $3 + 1 \times 0.7 = 3.7$ 帧速度（高帧率下甚至达 $4.45$ 帧）。
- **修复逻辑（`ApplyW10Pre` / `ApplyW10Post`）**：
  1. 检测到 `AR_SLOW` 跳升（命中触发）时，计算 30 FPS 减速起点 `slow_from = 2.0` 与下次命中点 `hit_at = 4.0`。
  2. 从第 2 帧起提前按已观测减速倍率 `arrow_factor`（首次为 `1.0`，首次归零后自动从 `|v1| / |v0|` 学习为 `0.7`）缩放位移。
  3. 引擎自身减速触发时，按速度矢量 `v0` 回退此前多飞的误差 `over = after_slowed - f * after`，同时将 `AR_REARM` 扣减 `2.0 - step`（60 FPS 下 `1.0 - 1.0 = 0.0`），确保第 4 帧准时打出下一跳且总位移精确等于 `3.4 * v0`。

---

## 5. Citra 2104 零侵入虚拟指令 Hook 架构与 3GX 兼容修复

### 5.1 为什么不修改 Guest 内存 / `.text` Padding Cave？

1. **避免与现有金手指冲突**：在 [research/cheat_layout.json](research/cheat_layout.json) 中，MHXX 可执行 `.text` 尾部空闲区 `0x00BF2500..0x00BF3000` 已被显血、狞猛、体型、帧率诊断等金手指完整规划占用。
2. **避免污染即时存档与内存校验**：不改写客户机任何代码页，保存的即时存档 100% 纯净，即使切换回原版 Citra 也能正常读档。

### 5.2 图例：虚拟指令取指 + 私有 SVC 跳板完整调用时序

```mermaid
sequenceDiagram
    participant Caller as 游戏调用者 (ARM32)
    participant JIT as Dynarmic / DynCom 取指
    participant Hook as MhxxFpsFixes::HandleSvc
    participant Stack as 客户机线程栈 (SP)
    participant Body as 原函数主体 (FN + 4)

    Caller->>JIT: BL 0x0099BFDC (FN_ATK_UPDATE, r0=this)
    JIT->>JIT: MemoryReadCode(0x0099BFDC) 返回虚拟指令 SVC #0xF0
    JIT->>Hook: CallSVC(0xF0)
    Hook->>Hook: 执行 ApplyAtkPre(r0) 修改 delay/open
    alt 需要 PostHook (怪物或猎人武器本体)
        Hook->>Stack: SP -= 8 (保持 8 字节对齐)，写入 orig_lr 与 obj
        Hook->>JIT: 设置 LR = 0x000F0008 (TRAMP_ATK_RET)，PC = 0x000F0000 (TRAMP_ATK_EXEC)
    else 无需 PostHook (如 via != 0 炮击/弹药)
        Hook->>JIT: 保持原 SP/LR，直接设置 PC = 0x000F0000
    end
    JIT->>JIT: MemoryReadCode(0x000F0000) -> 原首指令 push {r4-r8, lr}
    JIT->>JIT: MemoryReadCode(0x000F0004) -> 虚拟指令 B 0x0099BFE0 (0xEA22AFF5)
    JIT->>Body: 跳转执行原函数剩余指令 (所有尾调用均保留 LR)
    Body->>JIT: POP {r4-r8, pc} 返回至 LR = 0x000F0008
    JIT->>JIT: MemoryReadCode(0x000F0008) -> 虚拟指令 SVC #0xF1
    JIT->>Hook: CallSVC(0xF1)
    Hook->>Stack: 弹出 {orig_lr, obj}，恢复 SP += 8
    Hook->>Hook: 按 (sp_frame, obj) 逆序匹配并执行 ApplyAtkPost
    Hook->>JIT: 恢复 LR = orig_lr，同步 CPSR.T，设置 PC = orig_lr
    JIT->>Caller: 无缝返回原调用者
```

### 5.3 虚拟地址映射表与安全机制

| 虚拟地址 | 虚拟返回指令 | 用途 |
| --- | --- | --- |
| `0x0099BFDC` / `0x00500270` / `0x0050A92C` | `0xEF0000F0` / `0xEF0000F2` / `0xEF0000F4` | 三个目标函数入口劫持为私有 `SVC` |
| `0x000F0000` / `0x000F0010` / `0x000F0020` | `0xE92D41F0` / `0xE92D43F0` / `0xE92D41F0` | 原函数第 1 条 `push` 指令重放 |
| `0x000F0004` / `0x000F0014` / `0x000F0024` | `0xEA22AFF5` / `0xEA104096` / `0xEA106A41` | ARM 无条件跳转 `B (FN + 4)`（编译期 `static_assert` 校验） |
| `0x000F0008` / `0x000F0018` / `0x000F0028` | `0xEF0000F1` / `0xEF0000F3` / `0xEF0000F5` | 返回拦截私有 `SVC` |

- **严格激活守卫**：仅当 `title_id == 0x0004000000197100` 且 3 个入口共 6 个指令字（192 bit）全部精确匹配 v1.4.0 才激活；其他游戏或不同版本零影响。
- **读档自愈**：在 `src/core/core.cpp`（见 [完整补丁](patches/citra_2104_mhxx_60fps_full.patch)） 读档流程中自动重置状态、重验签名并清空所有 CPU 指令缓存；即使在被 Hook 函数执行中途存读档，`orig_lr` 保存在客户机自身栈帧中，依然可安全返回而不崩溃。
- **双后端支持**：同步接入 Dynarmic JIT（`src/core/arm/dynarmic/arm_dynarmic.cpp`（见 [完整补丁](patches/citra_2104_mhxx_60fps_full.patch)））与 DynCom 解释器（`src/core/arm/dyncom/arm_dyncom_interpreter.cpp`（见 [完整补丁](patches/citra_2104_mhxx_60fps_full.patch)））。

### 5.4 附记：新版 3GX 插件黑屏（0 FPS）兼容补丁

在联调中发现，新版 CTRPF `default.3gx` 在进入游戏前调用了 Luma3DS 13.x 的 **6 参数扩展 `svcMapProcessMemoryEx`（`SVC 0xA0`）**：

```arm
; default.3gx @ 0x07001678
push {r4, r5, r6}
ldr  r4, [sp, #0xc]   ; size
ldr  r5, [sp, #0x10]  ; flags (bit 0 = MAPEXFLAGS_PRIVATE)
mov  r6, r0           ; dst_process_handle (0xFFFF8001) 移入 r6
mvn  r0, #0xd         ; r0 = 0xFFFFFFF2 (扩展 ABI 标记)
svc  #0xa0
```

原版 Citra 2104 仅解析旧 5 参数 ABI，把 `r0 = 0xFFFFFFF2` 误判为无效句柄（`0xD8E007F7`），导致插件死循环挂起。现已在 `src/core/hle/kernel/svc.cpp`（见 [3GX 兼容补丁](patches/citra_2104_3gx_svc_a0_6arg.patch)） 补齐对 `r0 == 0xFFFFFFF2` 扩展 ABI 及 `MemoryState::Private` 映射/解除映射的支持。

---

## 6. 其他 3DS 模拟器的通用解决方案

如果你或社区玩家使用 **Azahar、Lime3DS、PabloMK7 Citra、Mandarine、Citra MMJ（Android）** 甚至 **New 3DS 实机（Luma3DS）**，下面提供 4 套按“侵入程度与完整度”分层的通用解决方案。

### 6.1 方案选型决策图与能力对比

```mermaid
flowchart TD
    START["目标运行平台是什么？"] --> Q1{"能否修改并重新编译\n模拟器源码？"}
    Q1 -- "能 (Azahar / Lime3DS / Citra 衍生版)" --> SOL_C["方案 C: 直接移植 C++ 补丁\n零侵入客户机 + 完整解决 1+2+3"]
    Q1 -- "不能 (使用现成发行版 / 实机)" --> Q2{"是否支持 Luma 3GX 插件？\n(Azahar / Lime3DS / Citra / N3DS实机)"}
    Q2 -- "支持" --> SOL_B["方案 B: 独立 3GX 插件\n通吃主流模拟器与实机，解决 1+2+3"]
    Q2 -- "不支持 (如旧版 Citra MMJ / RetroArch)" --> Q3{"是否只需要先解决\n每 6 秒掉帧？"}
    Q3 -- "是" --> SOL_A["方案 A: LCD 对齐 59.83 FPS 金手指\n零门槛即插即用，立解 6 秒差拍"]
    Q3 -- "否，也要修判定和贯 1" --> SOL_D["方案 D: LayeredFS code.ips 静态补丁\n注入 ARM32 钩子，解决 1+2+3"]
```

| 方案 | 适用平台 | 修复 #1 (6秒掉帧) | 修复 #2 (怪物/反击判定) | 修复 #3 (贯1/弓贯通) | 存档/联机安全性 | 实施难度 |
| --- | --- | --- | --- | --- | --- | --- |
| **方案 A：LCD 对齐金手指** | **全部** 3DS 模拟器 & 实机 | 消除 6 秒差拍（匹配 59.83 Hz） | 否 | 否 | 极高（仅改浮点常量） | 极低（复制金手指即可） |
| **方案 B：独立 3GX 插件** | Azahar / Lime3DS / Citra / N3DS 实机 | 配合 LCD 上限或模拟器 60 Hz | **完整修复** | **完整修复** | 高（不占 `.text` cave） | 中（需 devkitARM 编译 1 次，全员通用） |
| **方案 C：模拟器 C++ 移植** | Azahar / Lime3DS / Mandarine / MMJ 源码 | **最佳**（精确 60.00 Hz + 高精度睡眠） | **完整修复** | **完整修复** | 极高（虚拟指令零改内存） | 中（直接复用本仓 2 个核心文件） |
| **方案 D：`code.ips` 静态补丁** | 所有支持 LayeredFS 的模拟器（含 MMJ/RetroArch） | 配合修改 `0x001CCFDC` | **完整修复** | **完整修复** | 中（改写客户机代码区，需避让金手指 cave） | 较高（需 ARM32 汇编/位置无关编译） |

---

### 6.2 方案 A：零改源码通用金手指（立即消除任意未改模拟器的 6 秒掉帧）

对于**未修改 `FRAME_TICKS` 的原版 Citra / Azahar / Lime3DS / Citra MMJ**，模拟器内部 LCD 刷新率固定为 `59.831225 Hz`。既然无法改模拟器，就**反过来让 MHXX 的帧率上限去精确对齐 3DS LCD**——把 `[60FPS]` 金手指中的 `60.0f`（`0x42700000`）改为 `59.831226f`（IEEE-754 十六进制 **`0x426F532D`**）：

**写法 1：基于你现有 `[60FPS]` 金手指的最小改动版（仅改 1 处浮点值）**
```text
[60FPS - LCD Sync 59.83Hz (Unmodified Emulators)]
0088E584 EDD61A0C
60D3A040 00000000
B0D3A040 00000000
006A34A0 426F532D
D2000000 00000000
```

**写法 2：带保护字校验的完整框架同步版（来自 [cheats/native_60fps_reference.txt](cheats/native_60fps_reference.txt)）**
```text
[MHXX 1.4.0 - Native 60 FPS LCD Pacing]
501CCCC8 ED9F0AC3
501CCCD0 ED840A0C
5088E584 EDD61A0C
001CCFDC 426F532D
60D4BD4C 00000000
B0D4BD4C 00000000
00000030 426F532D
D2000000 00000000
```

> [!TIP]
> **宿主显示端配合建议**：使用 `59.83 Hz` 方案时，若宿主显示器是固定 `60.00 Hz` 且开启了强 VSync，每 `5.93` 秒会在**宿主显卡呈现层**出现 1 次极轻微的重复帧（但不再阻塞 3DS 游戏主循环）；建议配合 **VRR（G-Sync / FreeSync）** 或高刷显示器（120/144/240 Hz），或在支持“主机刷新率自适应”的模拟器（如 Azahar）中关闭模拟端帧延迟选项。

---

### 6.3 方案 B：跨模拟器 & 实机通用 3GX 插件方案（最推荐给其他模拟器用户）

> [!TIP]
> **开箱即用产物已随本仓库直接提供**（纯 ARMv6K + VFPv2，约 `3.6 KB`，零 CTRPF 依赖、零 `SVC 0xA0`，已通过 Unicorn ARM11 端到端验证，见 [reports/mhxx_60fps_3gx_validation.json](reports/mhxx_60fps_3gx_validation.json)）：
> - 纯判定+贯通修复：[3gx/mhxx_60fps_fix.3gx](3gx/mhxx_60fps_fix.3gx)
> - 免金手指 59.83 Hz 一体化版：[3gx/mhxx_60fps_allinone_lcd5983.3gx](3gx/mhxx_60fps_allinone_lcd5983.3gx)
> - 构建与验证脚本：[scripts/build_mhxx_60fps_3gx.py](scripts/build_mhxx_60fps_3gx.py) / [scripts/verify_mhxx_60fps_3gx.py](scripts/verify_mhxx_60fps_3gx.py)

几乎所有现代 3DS 模拟器（**Azahar、Lime3DS、PabloMK7 Citra、Mandarine、Citra 2104**）以及 **Luma3DS 实机**都原生支持 `.3gx` 插件，并且插件拥有自己独立的可读写执行内存段（`0x07000000`），**完全不占用 `.text` padding（`0x00BF2500..0x00BF3000`）**，也不依赖任何特定模拟器源码！

#### 架构设计
1. **放置路径**：`sdmc/luma/plugins/0004000000197100/mhxx_60fps_fix.3gx`（若已使用 `default.3gx`，可将下面模块直接编入 CTRPF 插件项目中共存）。
2. **钩子安装方式**（利用 CTRPF 的 `Hook` 类或直接 Luma `svcControlProcess(CUR_PROCESS_HANDLE, PROCESSOP_SET_MMU_TO_RWX, 0, 0)`）：
   - 启动时先检查 6 个 v1.4.0 签名指令字（`0x0099BFDC`、`0x00500270`、`0x0050A92C`）。
   - 用 `Hook::Initialize(FN_ADDR, (u32)hook_trampoline)` + `USE_LR_TO_RETURN` 挂载三个 C++ 封装函数（在 `0x07000000` 空间内自动保存 `r0-r3, lr`、调用 `Apply*Pre`、执行原函数、再调用 `Apply*Post`）：

```cpp
// 3GX 插件内可直接复用 MhxxFpsFixes 的纯算法逻辑（无需任何模拟器头文件）
// 以直写 3DS 虚拟内存的 DirectMemoryView 实现 MhxxFpsFixes::MemoryView：
class DirectMemoryView final : public Core::MhxxFpsFixes::MemoryView {
public:
    bool IsReadable(u32 addr) const override {
        return addr >= 0x00100000u && addr < 0x40000000u; // 可用 Process::CheckAddress 精确校验
    }
    u8   Read8(u32 addr) override  { return *reinterpret_cast<const volatile u8*>(addr); }
    u32  Read32(u32 addr) override { return *reinterpret_cast<const volatile u32*>(addr); }
    void Write32(u32 addr, u32 v) override { *reinterpret_cast<volatile u32*>(addr) = v; }
};

// 三个裸包装函数（可直接由 CTRPF::Hook 或手写 8 字节 ldr pc 跳板调用）
extern "C" void Hook_MhHitAtk_Update(u32 at) {
    int slot = -1;
    bool tracked = g_fixes.ApplyAtkPre(at, g_mem, slot);
    Orig_MhHitAtk_Update(at); // 跳板执行原 push {r4-r8, lr} + b 0x0099BFE0
    if (tracked) g_fixes.ApplyAtkPost(at, slot, g_mem);
}

extern "C" void Hook_uShellPlw04_Update(u32 shell) {
    auto st = g_fixes.ApplyW04Pre(shell, g_mem);
    Orig_uShellPlw04_Update(shell); // 跳板执行原 push {r4-r8, sb, lr} + b 0x00500274
    g_fixes.ApplyW04Post(st, g_mem);
}

extern "C" void Hook_uShellPlw10_Update(u32 shell) {
    auto st = g_fixes.ApplyW10Pre(shell, g_mem);
    Orig_uShellPlw10_Update(shell); // 跳板执行原 push {r4-r8, lr} + b 0x0050A930
    g_fixes.ApplyW10Post(st, g_mem);
}
```

3. **帧率上限自适应**：插件可在启动菜单提供选项，或默认写 `0x426F532D`（`59.831226f`，适配所有未改 LCD 的模拟器）并允许切换至 `0x42700000`（`60.0f`，适配已改 60 Hz LCD 的模拟器）。
4. **3GX 兼容性注意点**：若目标是兼容 Citra 2104 等旧版模拟器，构建 3GX 时建议采用旧版 5 参数 `svcMapProcessMemoryEx` 或提醒用户合入本文第 5.4 节的 `svc.cpp` 补丁。

---

### 6.4 方案 C：向 Azahar / Lime3DS / Mandarine / Citra MMJ 移植 C++ 源码补丁

由于当前所有活跃的 3DS 模拟器几乎全部衍生自 Citra 代码库，我们编写的 [src/mhxx_fps_fixes.h](src/mhxx_fps_fixes.h) 与 [src/mhxx_fps_fixes.cpp](src/mhxx_fps_fixes.cpp) 几乎可**零改动直接拷入**，只需对照以下 4 个移植接点：

| 移植接点 | Citra 2104 位置 | Azahar / Lime3DS / PabloMK7 Citra | Citra MMJ / Android (ARM64) |
| --- | --- | --- | --- |
| **1. LCD 60 Hz 时钟** | `src/video_core/gpu.h`（见 [完整补丁](patches/citra_2104_mhxx_60fps_full.patch)） & `src/core/core_timing.h`（见 [完整补丁](patches/citra_2104_mhxx_60fps_full.patch)） | 同路径；Azahar 可在菜单将刷新率检测与 `FRAME_TICKS = 4468531` 协同，或做成“精准 60 Hz LCD”开关 | 旧 Citra 基线可能在 `core/hw/gpu.h`，同改 `4481136 -> 4468531` |
| **2. 高精度限帧器** | `src/core/perf_stats.cpp`（见 [完整补丁](patches/citra_2104_mhxx_60fps_full.patch)）（Windows WaitableTimer） | Windows 同直接复用；Linux 可用 `clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME)` + 200 µs 自旋；macOS 用 `mach_wait_until` | Android 使用 `clock_nanosleep` + 150 µs 自旋（避免过度耗电） |
| **3. Dynarmic 拦截点** | `src/core/arm/dynarmic/arm_dynarmic.cpp`（见 [完整补丁](patches/citra_2104_mhxx_60fps_full.patch)） (`MemoryReadCode` + `CallSVC`) | 完全一致（`Dynarmic::A32::UserCallbacks` 接口跨 x86_64 与 ARM64 通用） | 完全一致，**无需改任何 ARM64 汇编** |
| **4. 生命周期与读档** | `src/core/core.cpp`（见 [完整补丁](patches/citra_2104_mhxx_60fps_full.patch)） (`Load` / `Shutdown` / `serialize`) | 完全一致；若分支存在多个进程加载路径，在 `SetCurrentProcess` + `ReadProgramId` 后调用 `OnGameLoaded` 并清 icache | 同左 |

---

### 6.5 方案 D：LayeredFS `code.ips` 静态补丁（适用于不支持 3GX 的模拟器）

对于不支持 3GX 且不便重编译源码的环境（如 **RetroArch Citra Core** 或部分旧版移动端构建），可通过所有 3DS 模拟器均支持的 LayeredFS 机制放置 `exefs/code.ips`：
1. **代码体量**：`atkstep` + `shellstep` 编译为位置无关 ARM32（`-Os -marm -mcpu=mpcore -mfpu=vfp -mfloat-abi=hard -fPIC`）仅需约 **1.8–2.5 KB**，静态状态表（`seen_atk[256]` + `held/last/arrows[16]`）约 **3.6 KB** 置于 `.bss` 或静态数据尾段。
2. **空间分配策略**（关键：避免与 `0x00BF2500..0x00BF3000` 现有金手指冲突）：
   - **做法 1（推荐）**：通过 `exefs/exheader.bin` 将 `.text` 段末尾向上扩展 1 页（`+0x1000`）并将 `.data`/`.bss` 扩展 1 页，补丁代码放入全新虚拟地址页，与现有所有金手指彻底隔离。
   - **做法 2**：若不搭配狞猛/体型金手指，可放入未占用的 `.text` 尾部空闲区（需在补丁说明中注明互斥）。
3. **入口与帧率打包**：IPS 同时将 `0x001CCFDC`（初始上限 `30.0f`）替换为 `0x426F532D`（未改 LCD 模拟器用）或 `0x42700000`（60 Hz LCD 模拟器用），并将 `0x0099BFDC`、`0x00500270`、`0x0050A92C` 的首条指令替换为跳转至静态钩子的 `B` 指令。

---

## 7. 验证结果与实机验收指南

### 7.1 自动化测试覆盖

单元测试位于 [src/test_mhxx_fps_fixes.cpp](src/test_mhxx_fps_fixes.cpp)，已通过全部 **5 个测试套件 / 57 项断言**（全量 `tests.exe` 39/39 通过、603 项断言零回归，见 [reports/mhxx_60fps_fixes_test_report.txt](reports/mhxx_60fps_fixes_test_report.txt)）：

- `MhxxFpsFixes[Lcd60HzTiming]`：验证 `FRAME_TICKS == 4468531` 且 `|SCREEN_REFRESH_RATE - 60.0| < 1e-5`。
- `MhxxFpsFixes[SignatureAndVirtualTrampolines]`：验证错误 Title ID / 错误版本指令被拒绝、v1.4.0 激活后返回精确 `SVC` 与 ARM `B` 编码（`0xEA22AFF5` / `0xEA104096` / `0xEA106A41`）、且 `0x00BF2500` 金手指区间完全不受影响。
- `MhxxFpsFixes[AtkStepMonsterAndHunterWindows]`：验证烬灭刃砸尾末判延长至 `21.802` 且第 2 帧不重复延长、太刀镜花构首判延迟至 `1.5/13.5`（第 2 帧起判）、非武器 `via=2` 旁路、30 FPS（含 `1.995` 抖动）零修改。
- `MhxxFpsFixes[ShellStepBowgunPierce60Fps]`：验证贯 1 命中后第 2 帧位移与帧龄同步冻结、后续 4 帧飞行总间距 `200`（与 30 FPS 完全一致）、奇数帧龄对齐偶数网格、极小步长正值钳制、30 FPS 零修改。
- `MhxxFpsFixes[ShellStepBowPierceArrow60Fps]`：验证首支箭自动学习 `0.7` 倍率并回溯超飞距离至 `340.0` 且 `AR_REARM` 归零、次支箭直接从第 2 帧开始减速。

### 7.2 实机 A/B 验收清单

- **确认激活**：查看 `citra_log.txt`，出现 `MHXX JP v1.4.0 60fps gameplay fixes activated (atkstep=true, shellstep=true)`。
- **内置 A/B 对比环境变量**（无需重新编译即可开关对比效果）：
  - `CITRA_NO_MHXX_ATKSTEP=1`：临时关闭怪物/猎人攻击判定修复；
  - `CITRA_NO_MHXX_SHELLSTEP=1`：临时关闭贯通弹/弓贯通箭修复。
- **四项推荐实测场景**：
  1. **6 秒掉帧**：村庄/集会所匀速旋转镜头连续观察 30 秒以上，确认不再出现每 ~6 秒一次的规律性掉帧。
  2. **怪物判定**：烬灭刃斩龙黑尾砸地贴尾站位，确认 60 FPS 与 30 FPS 判定范围一致。
  3. **猎人反击**：太刀镜花构反击突进/甩尾招式，确认反击命中部位与 30 FPS 一致。
  4. **贯通 Lv1 & 弓贯通箭**：正面贯 1 射击轰龙头等较小弱点部位，确认命中跳数、会心距离特效与伤害数字和 30 FPS 一致。
