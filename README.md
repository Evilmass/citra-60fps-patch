# MHXX 3DS (v1.4.0) 60 FPS 修复套件（Citra 2104 + 跨模拟器 / 实机 3GX 插件）

本独立仓库收录针对 **日版《怪物猎人 XX》3DS v1.4.0（Title ID `0004000000197100`）** 的 60 帧全栈修复方案，一次性解决：
1. **60 帧每 ~6 秒间歇性掉帧**（3DS 模拟 LCD `59.83 Hz` 与 `60.00 Hz` 差拍 + Windows 睡眠抖动）；
2. **60 帧怪物伤害判定丢失 & 猎人武器起判错位**（移植自 `MHGURecomp` 的 `atkstep.c`）；
3. **60 帧贯通弹（贯 1）少伤害 / 间距拉大 & 弓贯通箭步进偏差**（移植自 `MHGURecomp` 的 `shellstep.c`）；
4. **Citra 2104 新版 CTRPF 3GX 插件黑屏 0 FPS 兼容修复**（Luma3DS 6 参数 `svcMapProcessMemoryEx` 扩展 ABI）。

完整原理解析、逐帧时间轴图例与跨模拟器方案选型见 **[mhxx_60fps_technical_guide.md](mhxx_60fps_technical_guide.md)**。

---

## 目录结构

| 路径 | 说明 |
| --- | --- |
| [mhxx_60fps_technical_guide.md](mhxx_60fps_technical_guide.md) | 详细技术文档（含 Mermaid 架构图、时序图、状态机与逐帧图例） |
| [3gx/mhxx_60fps_fix.3gx](3gx/mhxx_60fps_fix.3gx) | **跨模拟器/实机纯玩法修复 3GX 插件**（3,616 B）：仅修复 `atkstep` + `shellstep`，30 FPS 零介入，配合任意 60 FPS 金手指使用 |
| [3gx/mhxx_60fps_allinone_lcd5983.3gx](3gx/mhxx_60fps_allinone_lcd5983.3gx) | **未改模拟器/实机一体化 3GX 插件**（3,748 B）：内置 `59.831226 Hz` LCD 同步解锁 + `atkstep` + `shellstep`，**无需任何金手指** |
| [3gx/build_info.json](3gx/build_info.json) | 3GX 插件段布局、校验和与 SHA-256 元数据 |
| [patches/citra_2104_mhxx_60fps_full.patch](patches/citra_2104_mhxx_60fps_full.patch) | **Citra 2104 完整补丁**（60 Hz LCD + Windows 高精度限帧 + 虚拟 Hook + 3GX 自动退让守卫 + 6 参数 `SVC 0xA0` + 单元测试） |
| [patches/citra_2104_mhxx_60fps_core_only.patch](patches/citra_2104_mhxx_60fps_core_only.patch) | 仅含 60 帧核心修复与单元测试 |
| [patches/citra_2104_3gx_svc_a0_6arg.patch](patches/citra_2104_3gx_svc_a0_6arg.patch) | 独立的新版 Luma3DS 6 参数 `svcMapProcessMemoryEx` 兼容补丁 |
| [src/mhxx_fps_fixes.h](src/mhxx_fps_fixes.h) / [src/mhxx_fps_fixes.cpp](src/mhxx_fps_fixes.cpp) | 零侵入虚拟指令 Hook 核心源码，可直接移植至 Azahar / Lime3DS / Citra 衍生分支 |
| [src/test_mhxx_fps_fixes.cpp](src/test_mhxx_fps_fixes.cpp) | Catch2 单元测试（5 个测试套件 / 57 项断言） |
| [cheats/mhxx_60fps_cheats.txt](cheats/mhxx_60fps_cheats.txt) | 60.00 Hz（搭配 60 Hz 补丁版 Citra）与 59.83 Hz LCD Sync（搭配未修改的其他模拟器）两套金手指 |
| [cheats/native_60fps_reference.txt](cheats/native_60fps_reference.txt) | 带 3 重保护字校验的 59.83 Hz 框架同步参考金手指 |
| [scripts/build_mhxx_60fps_3gx.py](scripts/build_mhxx_60fps_3gx.py) | 两版 `.3gx` 插件的确定性 ARMv6K + VFPv2 构建脚本（含 Capstone 指令集合规审计） |
| [scripts/verify_mhxx_60fps_3gx.py](scripts/verify_mhxx_60fps_3gx.py) | 在 Unicorn ARM11 CPU 上完整执行 Citra 3GX Bootloader 与三项 Hook 的端到端测试脚本 |
| [research/mhxx_60fps_atk_shell_disasm.txt](research/mhxx_60fps_atk_shell_disasm.txt) | 3DS MHXX v1.4.0 `code.bin` 关键路径 ARM32 反汇编证据 |
| [research/mhxx_60fps_fixes_symbols.json](research/mhxx_60fps_fixes_symbols.json) | 3DS vs Switch 结构体偏移、跳板编码与校验签名清单 |
| [research/cheat_layout.json](research/cheat_layout.json) | `.text` 尾部空闲区 `0x00BF2500..0x00BF3000` 现有金手指占用登记表 |
| [reports/mhxx_60fps_3gx_validation.json](reports/mhxx_60fps_3gx_validation.json) | Unicorn ARM11 端到端真机指令验证报告 |
| [reports/mhxx_60fps_fixes_test_report.txt](reports/mhxx_60fps_fixes_test_report.txt) | Citra `tests.exe` 专项（57/57）与全量（603/603）回归报告 |
| [reference/mhgurecomp/](reference/mhgurecomp/LICENSE) | 上游 MIT 开源参考源码（[atkstep.c](reference/mhgurecomp/atkstep.c)、[shellstep.c](reference/mhgurecomp/shellstep.c)、[windows.c](reference/mhgurecomp/windows.c)） |
| [reference/citra/plugin_3gx_bootloader.h](reference/citra/plugin_3gx_bootloader.h) | MIT 开源 Citra 3GX Bootloader 载荷（供 `verify_mhxx_60fps_3gx.py` 独立验证使用） |
| `bin/` *(Git 忽略)* | 预编译 Windows `Release\|x64` 产物：`citra-qt.exe`、`citra.exe`、`tests.exe` |
| [MANIFEST.json](MANIFEST.json) | 本项目全部文件大小与 SHA-256 校验清单 |

---

## 快速使用

### 方式一：其他 3DS 模拟器（Azahar / Lime3DS / 原版 Citra / Mandarine）或 New 3DS 实机（推荐 `.3gx`）

1. 在模拟器设置中开启 **System -> Enable 3GX Plugin Loader**（实机在 Luma3DS Rosalina 菜单开启 Plugin Loader）。
2. 在 SD 卡目录创建 `sdmc/luma/plugins/0004000000197100/`，**二选一**放入一个 `.3gx` 文件（切勿同时放入两个）：
   - **免金手指省心版**：放入 `3gx/mhxx_60fps_allinone_lcd5983.3gx`（开机自动锁定 `59.831226 Hz` 消除 6 秒掉帧 + 修复怪物/反击判定 + 修复贯 1/弓贯通）。
   - **自配金手指版**：放入 `3gx/mhxx_60fps_fix.3gx`，再配合 `cheats/mhxx_60fps_cheats.txt` 中的对应帧率金手指。
3. 特点：纯 ARMv6K + VFPv2（约 3.6 KB）、零 CTRPF 依赖、零后台线程、不占 `.text` 金手指区间、不调用 `SVC 0xA0`。

### 方式二：修改版 Citra 2104（精确 60.00 Hz LCD + Windows 高精度限帧）

1. 将 `bin/citra-qt.exe`（按需包含 `bin/citra.exe`）覆盖到你的 Citra 2104 运行目录。
2. 启用 `cheats/mhxx_60fps_cheats.txt` 中的 **`[60FPS (For 60Hz-Patched Citra 2104)]`**。
3. 查看 `user/log/citra_log.txt`，出现以下日志即表示内置修复已激活：
   ```text
   MHXX JP v1.4.0 60fps gameplay fixes activated (atkstep=true, shellstep=true)
   ```
4. **A/B 对比环境变量**：`CITRA_NO_MHXX_ATKSTEP=1`、`CITRA_NO_MHXX_SHELLSTEP=1`。
5. 若同时误放了 `3gx/mhxx_60fps_fix.3gx`，修改版 Citra 2104 会在 `svc 0x94` 时自动退让给插件，避免双重 Hook 冲突。

---

## 独立复现构建与测试

### 1. 构建并验证两版 `.3gx` 插件（完全不依赖外部目录）

```powershell
pip install -r requirements.txt
python scripts/build_mhxx_60fps_3gx.py
python scripts/verify_mhxx_60fps_3gx.py

# 如本机有已解密的 MHXX JP v1.4.0 code.bin，可附加交叉核对：
python scripts/verify_mhxx_60fps_3gx.py --code-bin path/to/exefs/code.bin
```

### 2. 应用补丁到干净的 Citra 2104 (`70403123c`) 源码并编译

```powershell
# 在 Citra 2104 (commit 70403123c) 根目录执行：
git apply path/to/patches/citra_2104_mhxx_60fps_full.patch

cmake -S . -B build
cmake --build build --config Release --target citra-qt citra tests --parallel
.\build\bin\Release\tests.exe "MhxxFpsFixes*" -s
```

---

## 核心产物 SHA-256 校验

| 文件 | 大小 (Bytes) | SHA-256 |
| --- | ---: | --- |
| `3gx/mhxx_60fps_fix.3gx` | 3,616 | `1f74c4a7e0031d39ed7fafaf6bd42ce0b6553881a804cc9a57134f524c5359a8` |
| `3gx/mhxx_60fps_allinone_lcd5983.3gx` | 3,748 | `1df31b5e31e10eaadc3fc481ac633d2ee80e2664673ccc7cd202c4e4ae99187e` |
| `bin/citra-qt.exe` | 26,550,272 | `c94309527cf1a1a868c197a0f744ea923789ae0b507725301cb1b8e0d492366d` |
| `bin/citra.exe` | 22,300,672 | `48c66cca95917ccae84af7d916301caa8cfb0f585e1555651b94c94f60d84eab` |
| `bin/tests.exe` | 22,070,272 | `574b392e949173335eb0777c09baae5b62a13367803ac0cd27df289185847768` |

---

## 致谢与许可

- 核心玩法修复算法移植自 [MHGURecomp](reference/mhgurecomp/LICENSE)（MIT License，`atkstep.c`、`shellstep.c`、`windows.c`）。
- 3GX Bootloader 测试参考载荷来自 Citra / The Pixellizer Group（[reference/citra/plugin_3gx_bootloader.h](reference/citra/plugin_3gx_bootloader.h)，MIT License）。
- Citra 核心补丁与 `src/mhxx_fps_fixes.*` 遵循 Citra 原始许可协议（GPLv2 or later）。
