#!/usr/bin/env python3
"""
End-to-end ARM11 (Unicorn) verification suite for mhxx_60fps_fix.3gx and
mhxx_60fps_allinone_lcd5983.3gx.

Executes Citra's exact 412-byte 3GX bootloader, verifies checksum validation,
signature guards, hook installation, register preservation, and live ARMv6K + VFPv2
execution of all three hooked MHXX v1.4.0 functions:
  - MhHitAtk::update        (0x0099BFDC)
  - uShellPlw04_000::update (0x00500270)
  - uShellPlw10_000::update (0x0050A92C)
"""

from __future__ import annotations

import argparse
import json
import math
import re
import struct
from pathlib import Path
from keystone import Ks, KS_ARCH_ARM, KS_MODE_ARM
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_ARM, UC_HOOK_INTR
from unicorn.arm_const import *

PROJECT_ROOT = Path(__file__).resolve().parent.parent
BOOTLOADER_HDR = PROJECT_ROOT / "reference" / "citra" / "plugin_3gx_bootloader.h"
OUT_3GX_DIR = PROJECT_ROOT / "3gx"
OUT_REPORT = PROJECT_ROOT / "reports" / "mhxx_60fps_3gx_validation.json"

G_SYS = 0x00D4BD4C
FN_ATK_UPDATE = 0x0099BFDC
FN_W04_UPDATE = 0x00500270
FN_W10_UPDATE = 0x0050A92C
ADDR_FPS_GUARD1 = 0x001CCCC8
ADDR_FPS_GUARD2 = 0x001CCCD0
ADDR_FPS_GUARD3 = 0x0088E584
ADDR_FPS_CONST = 0x001CCFDC

ORIG_ATK0, ORIG_ATK1 = 0xE92D41F0, 0xE1A04000
ORIG_W040, ORIG_W041 = 0xE92D43F0, 0xE1A04000
ORIG_W100, ORIG_W101 = 0xE92D41F0, 0xE1A04000

PLUGIN_EXE_VA = 0x07000000
BOOTLOADER_VA = 0x06FFF000
CODE_VA = 0x07000100
STACK_TOP = 0x0800F000
RETURN_SENTINEL = 0x0800FF00


def load_citra_bootloader_bytes() -> bytes:
    text = BOOTLOADER_HDR.read_text(encoding="utf-8")
    m = re.search(r"g_plugin_loader_bootloader\s*=\s*\{(.*?)\};", text, re.S)
    assert m, "Could not parse g_plugin_loader_bootloader from plugin_3gx_bootloader.h"
    vals = [int(x, 16) for x in re.findall(r"0x[0-9a-fA-F]+", m.group(1))]
    assert len(vals) == 412
    return bytes(vals)


def parse_3gx(path: Path) -> dict:
    blob = path.read_bytes()
    assert blob[:8] == b"3GX$0002", "Invalid 3GX magic"
    version, reserved = struct.unpack_from("<2I", blob, 8)
    infos = struct.unpack_from("<18I", blob, 16)
    exe = struct.unpack_from("<10I", blob, 0x58)
    targets = struct.unpack_from("<2I", blob, 0x80)
    syms = struct.unpack_from("<3I", blob, 0x88)

    code_off, rodata_off, data_off, code_sz, rodata_sz, data_sz, bss_sz, elf_off, _, _ = exe
    flags = infos[8]
    checksum = infos[9]
    load_args = list(infos[10:14])

    # Extract exe_load_func up to NOP terminator (0xE320F000)
    exe_load_func = []
    for i in range(32):
        w = struct.unpack_from("<I", blob, elf_off + i * 4)[0]
        if w == 0xE320F000:
            break
        exe_load_func.append(w)

    tids = list(struct.unpack_from(f"<{targets[0]}I", blob, targets[1])) if targets[0] else []

    return {
        "version": version,
        "flags": flags,
        "checksum": checksum,
        "load_args": load_args,
        "code": blob[code_off : code_off + code_sz],
        "rodata": blob[rodata_off : rodata_off + rodata_sz],
        "data": blob[data_off : data_off + data_sz],
        "bss_size": bss_sz,
        "exe_load_func": exe_load_func,
        "tids": tids,
    }


def approx(a: float, b: float, tol: float = 1e-3) -> bool:
    return abs(a - b) <= tol


def rd32(mu: Uc, addr: int) -> int:
    return struct.unpack("<I", mu.mem_read(addr, 4))[0]


def wr32(mu: Uc, addr: int, val: int) -> None:
    mu.mem_write(addr, struct.pack("<I", val & 0xFFFFFFFF))


def rdf32(mu: Uc, addr: int) -> float:
    return struct.unpack("<f", mu.mem_read(addr, 4))[0]


def wrf32(mu: Uc, addr: int, val: float) -> None:
    mu.mem_write(addr, struct.pack("<f", val))


def rd8(mu: Uc, addr: int) -> int:
    return mu.mem_read(addr, 1)[0]


def wr8(mu: Uc, addr: int, val: int) -> None:
    mu.mem_write(addr, bytes([val & 0xFF]))


class Arm11Harness:
    def __init__(self, plugin_path: Path):
        self.plugin = parse_3gx(plugin_path)
        self.mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
        self.ks = Ks(KS_ARCH_ARM, KS_MODE_ARM)
        self.svcs: list[tuple[int, int, int]] = []

        # Map game code (0x00100000..0x00E00000), bootloader+plugin (0x06FF0000..0x07100000),
        # mock heap/stack (0x08000000..0x08040000), and VFP enable stub (0x09000000)
        self.mu.mem_map(0x00100000, 0x00D00000)
        self.mu.mem_map(0x06FF0000, 0x00110000)
        self.mu.mem_map(0x08000000, 0x00040000)
        self.mu.mem_map(0x09000000, 0x00010000)

        # Enable VFPv2 coprocessor (CPACR + FPEXC)
        en = bytes(self.ks.asm("""
            mrc p15, 0, r12, c1, c0, 2
            orr r12, r12, #0x00f00000
            mcr p15, 0, r12, c1, c0, 2
            mov r12, #0x40000000
            vmsr fpexc, r12
            bx lr
        """, 0x09000000)[0])
        self.mu.mem_write(0x09000000, en)
        self.mu.reg_write(UC_ARM_REG_LR, 0x09000100)
        self.mu.emu_start(0x09000000, 0x09000100)

        # Hook SVC (interrupt #2 on ARM)
        def on_intr(uc: Uc, intno: int, _):
            if intno != 2:
                raise AssertionError(f"Unexpected ARM exception intno={intno} at PC=0x{uc.reg_read(UC_ARM_REG_PC):08X}")
            pc = uc.reg_read(UC_ARM_REG_PC)
            insn = rd32(uc, pc - 4)
            imm = insn & 0xFFFFFF
            r0 = uc.reg_read(UC_ARM_REG_R0)
            r1 = uc.reg_read(UC_ARM_REG_R1)
            self.svcs.append((imm, r0, r1))
            if imm == 0x03:
                raise AssertionError("Bootloader called svcExitProcess (checksum mismatch!)")
            if imm in (0x0A, 0x94, 0xB3):
                uc.reg_write(UC_ARM_REG_R0, 0)
            else:
                raise AssertionError(f"Unexpected SVC 0x{imm:02X} at PC=0x{pc-4:08X}")

        self.mu.hook_add(UC_HOOK_INTR, on_intr)

        # Map plugin text/rodata/data at 0x07000100 (BSS is zeroed by mem_map)
        p = self.plugin
        payload = p["code"] + p["rodata"] + p["data"]
        self.mu.mem_write(CODE_VA, payload)

        # Build & map Citra's exact 3GX bootloader at 0x06FFF000
        # Original 2 game instructions at 0x00100000: mov r0, r0; mov r1, r1 (dummy game entry)
        self.orig_entry_words = (0xE1A00000, 0xE1A01001)
        bl_words = list(struct.unpack("<103I", load_citra_bootloader_bytes()))
        for idx, w in enumerate(bl_words):
            if w == 0xDEAD0000:
                bl_words[idx] = self.orig_entry_words[0]
            elif w == 0xDEAD0001:
                bl_words[idx] = self.orig_entry_words[1]
            elif w == 0xDEAD0002:
                bl_words[idx] = 0x00100000
            elif w == 0xDEAD0003:
                for j, a in enumerate(p["load_args"]):
                    bl_words[idx + j] = a
            elif w == 0xDEAD0004:
                bl_words[idx] = CODE_VA
            elif w == 0xDEAD0005:
                bl_words[idx] = CODE_VA + len(payload)
            elif w == 0xDEAD0006:
                bl_words[idx] = p["checksum"]
            elif w == 0xDEAD0007:
                bl_words[idx] = PLUGIN_EXE_VA - 0xC  # g_plgldrlaunchstatus
            elif w == 0xDEAD0008:
                bl_words[idx] = CODE_VA
            elif w == 0xDEAD0009:
                bl_words[idx] = 1  # no_flash=1 (skip GPU flash addr 0x90202204)
            elif w == 0xDEAD000A:
                for j, ew in enumerate(p["exe_load_func"]):
                    bl_words[idx + j] = ew
        self.mu.mem_write(BOOTLOADER_VA, struct.pack("<103I", *bl_words))

        # Patch 0x00100000 to jump into bootloader (identical to Plugin3GXLoader::MapBootloader)
        wr32(self.mu, 0x00100000, 0xE51FF004)
        wr32(self.mu, 0x00100004, BOOTLOADER_VA)

        # Install valid MHXX v1.4.0 signature + mock function bodies after FN + 8
        self._install_mock_game_functions()

    def _install_mock_game_functions(self) -> None:
        # FPS guard constants (matching code.bin)
        wr32(self.mu, ADDR_FPS_GUARD1, 0xED9F0AC3)
        wr32(self.mu, ADDR_FPS_GUARD2, 0xED840A0C)
        wr32(self.mu, ADDR_FPS_GUARD3, 0xEDD61A0C)
        wr32(self.mu, ADDR_FPS_CONST, 0x41F00000)  # 30.0f

        # Mock state recording area at 0x0800E000:
        #   [+0x00]: atk_seen_delay (f32)
        #   [+0x04]: atk_seen_open  (f32)
        #   [+0x08]: atk_step_to_sub (f32) -> mock engine subtracts this from delay
        #   [+0x10]: w04_seen_age   (f32)
        #   [+0x14]: w04_mode       (u32: 0=fly +50 & age+step, 1=hit: stay still & hits++)
        #   [+0x20]: w10_seen_age   (f32)
        #   [+0x24]: w10_dx         (f32)
        #   [+0x28]: w10_new_timer  (f32)
        #   [+0x2C]: w10_new_vel    (f32)
        #   [+0x30]: w10_new_rearm  (f32, written if >= 0)
        wr32(self.mu, FN_ATK_UPDATE, ORIG_ATK0)
        wr32(self.mu, FN_ATK_UPDATE + 4, ORIG_ATK1)
        atk_body = bytes(self.ks.asm("""
            ldr     r0, =0x0800E000
            vldr    s0, [r4, #0x5C]
            vldr    s1, [r4, #0x60]
            vstr    s0, [r0, #0x00]
            vstr    s1, [r0, #0x04]
            vldr    s2, [r0, #0x08]
            vsub.f32 s0, s0, s2
            vstr    s0, [r4, #0x5C]
            pop     {r4-r8, pc}
        """, FN_ATK_UPDATE + 8)[0])
        self.mu.mem_write(FN_ATK_UPDATE + 8, atk_body)

        wr32(self.mu, FN_W04_UPDATE, ORIG_W040)
        wr32(self.mu, FN_W04_UPDATE + 4, ORIG_W041)
        w04_body = bytes(self.ks.asm("""
            ldr     r0, =0x0800E000
            add     r1, r4, #0x1000
            vldr    s0, [r1, #-4]       // SH_AGE
            vstr    s0, [r0, #0x10]     // record seen age
            vstr    s0, [r1, #0]        // SH_AGE_WAS = SH_AGE
            ldr     r2, [r0, #0x14]     // mode
            cmp     r2, #1
            beq     w04_mock_hit
            // Normal flight: age += step, pos.x += 50 * step
            vldr    s1, [r4, #0x1C]     // step
            vadd.f32 s0, s0, s1
            vstr    s0, [r1, #-4]
            vldr    s2, [r4, #0x40]
            vldr    s3, w04_c50
            vmla.f32 s2, s1, s3
            vstr    s2, [r4, #0x40]
            pop     {r4-r9, pc}
        w04_mock_hit:
            ldrb    r3, [r1, #0x258]    // SH_HITS
            add     r3, r3, #1
            strb    r3, [r1, #0x258]
            pop     {r4-r9, pc}
            .balign 4
        w04_c50:
            .word   0x42480000          // 50.0f
        """, FN_W04_UPDATE + 8)[0])
        self.mu.mem_write(FN_W04_UPDATE + 8, w04_body)

        wr32(self.mu, FN_W10_UPDATE, ORIG_W100)
        wr32(self.mu, FN_W10_UPDATE + 4, ORIG_W101)
        w10_body = bytes(self.ks.asm("""
            ldr     r0, =0x0800E000
            add     r1, r4, #0x1000
            vldr    s0, [r1, #-4]       // SH_AGE
            vstr    s0, [r0, #0x20]     // record seen age
            vstr    s0, [r1, #0]        // SH_AGE_WAS = SH_AGE
            vldr    s1, [r4, #0x1C]     // step
            vadd.f32 s0, s0, s1
            vstr    s0, [r1, #-4]
            // pos.x += w10_dx
            vldr    s2, [r4, #0x40]
            vldr    s3, [r0, #0x24]
            vadd.f32 s2, s2, s3
            vstr    s2, [r4, #0x40]
            // timer = w10_new_timer
            vldr    s3, [r0, #0x28]
            vstr    s3, [r1, #0x264]
            // vel.x = w10_new_vel
            add     r2, r4, #0xC00
            vldr    s3, [r0, #0x2C]
            vstr    s3, [r2, #0xB8]
            // if w10_new_rearm >= 0 -> write AR_REARM
            vldr    s3, [r0, #0x30]
            vcmp.f32 s3, #0.0
            vmrs    apsr_nzcv, fpscr
            vstrge  s3, [r1, #0x8C]
            pop     {r4-r8, pc}
        """, FN_W10_UPDATE + 8)[0])
        self.mu.mem_write(FN_W10_UPDATE + 8, w10_body)

    def run_bootloader(self, min_icache_flushes: int = 2) -> None:
        # Seed known values in r0..r12 to verify bootloader preserves all registers
        saved_in = {reg: 0x11110000 + i for i, reg in enumerate([
            UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
            UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
            UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11, UC_ARM_REG_R12,
        ])}
        for reg, val in saved_in.items():
            self.mu.reg_write(reg, val)
        self.mu.reg_write(UC_ARM_REG_SP, STACK_TOP)
        self.mu.reg_write(UC_ARM_REG_LR, RETURN_SENTINEL)

        # Bootloader jumps from 0x00100000 -> 0x06FFF000 -> 0x07000100 -> restores 0x00100000 -> resumes 0x00100000
        # Stop after the restored 2 instructions at 0x00100000..0x00100008 complete!
        self.mu.emu_start(0x00100000, 0x00100008)

        # Verify bootloader status == 1 (checksum matched!)
        assert rd32(self.mu, PLUGIN_EXE_VA - 0xC) == 1, "Bootloader launch status != 1"
        assert rd32(self.mu, 0x00100000) == self.orig_entry_words[0]
        assert rd32(self.mu, 0x00100004) == self.orig_entry_words[1]
        assert self.mu.reg_read(UC_ARM_REG_SP) == STACK_TOP
        for reg, val in saved_in.items():
            assert self.mu.reg_read(reg) == val, f"Register {reg} clobbered by bootloader/plugin_init"
        assert any(imm == 0xB3 and r1 == 1 for imm, _, r1 in self.svcs), "Missing svcControlProcess(RWX)"
        assert sum(1 for imm, _, _ in self.svcs if imm == 0x94) >= min_icache_flushes, "Missing svcInvalidateEntireInstructionCache"

    def call_guest(self, fn_va: int, r0_arg: int) -> None:
        callee_saved = {
            UC_ARM_REG_R4: 0x44440004,
            UC_ARM_REG_R5: 0x55550005,
            UC_ARM_REG_R6: 0x66660006,
            UC_ARM_REG_R7: 0x77770007,
            UC_ARM_REG_R8: 0x88880008,
            UC_ARM_REG_R9: 0x99990009,
            UC_ARM_REG_R10: 0xAAAA000A,
            UC_ARM_REG_R11: 0xBBBB000B,
        }
        for reg, val in callee_saved.items():
            self.mu.reg_write(reg, val)
        self.mu.reg_write(UC_ARM_REG_R0, r0_arg)
        self.mu.reg_write(UC_ARM_REG_SP, STACK_TOP)
        self.mu.reg_write(UC_ARM_REG_LR, RETURN_SENTINEL)
        self.mu.emu_start(fn_va, RETURN_SENTINEL)
        assert self.mu.reg_read(UC_ARM_REG_SP) == STACK_TOP, "SP unbalanced!"
        for reg, val in callee_saved.items():
            got = self.mu.reg_read(reg)
            assert got == val, f"Callee-saved reg {reg} clobbered: 0x{got:08X} != 0x{val:08X}"


def verify_plugin(plugin_path: Path, expect_fps_patched: bool) -> dict:
    # 1. Verify signature mismatch safety first
    h_bad = Arm11Harness(plugin_path)
    wr32(h_bad.mu, FN_W04_UPDATE, 0xE12FFF1E)  # wrong signature
    h_bad.run_bootloader(min_icache_flushes=1)
    assert rd32(h_bad.mu, FN_ATK_UPDATE) == ORIG_ATK0, "Hook installed despite signature mismatch!"
    assert rd32(h_bad.mu, FN_W10_UPDATE) == ORIG_W100, "Hook installed despite signature mismatch!"
    assert rd32(h_bad.mu, ADDR_FPS_CONST) == 0x41F00000, "FPS patched despite signature mismatch!"

    # 2. Run full bootloader on valid v1.4.0 image
    h = Arm11Harness(plugin_path)
    assert h.plugin["tids"] == [0x00197100], "Target TID must be 0x00197100"
    h.run_bootloader()

    for fn in (FN_ATK_UPDATE, FN_W04_UPDATE, FN_W10_UPDATE):
        assert rd32(h.mu, fn) == 0xE51FF004, f"Missing ldr pc,[pc,#-4] at 0x{fn:08X}"
        tgt = rd32(h.mu, fn + 4)
        assert CODE_VA <= tgt < CODE_VA + 0x2000, f"Bad hook target 0x{tgt:08X}"

    fps_word = rd32(h.mu, ADDR_FPS_CONST)
    if expect_fps_patched:
        assert fps_word == 0x426F532D, f"Expected 59.831226f (0x426F532D), got 0x{fps_word:08X}"
    else:
        assert fps_word == 0x41F00000, f"Pure fix plugin must not touch 0x001CCFDC, got 0x{fps_word:08X}"

    # 3. Test MhHitAtk::update (atkstep)
    SYS = 0x08001000
    OWNER = 0x08002000
    ATK_MON = 0x08003000
    ATK_WPN = 0x08003200
    ATK_VIA = 0x08003400
    wr32(h.mu, G_SYS, SYS)
    wrf32(h.mu, SYS + 0x5C, 1.0)  # 60 FPS

    # 3a. Monster Hellblade tail slam: delay=82, open=20, speed=1.207 -> open=21.802
    wrf32(h.mu, OWNER + 0x2A4, 1.207)
    wr8(h.mu, ATK_MON + 0x05, 1)
    wr32(h.mu, ATK_MON + 0x0C, OWNER)
    wr8(h.mu, ATK_MON + 0x31, 2)
    wrf32(h.mu, ATK_MON + 0x5C, 82.0)
    wrf32(h.mu, ATK_MON + 0x60, 20.0)
    wr8(h.mu, ATK_MON + 0x6D, 2)
    wrf32(h.mu, 0x0800E008, 1.207)  # mock countdown step
    h.call_guest(FN_ATK_UPDATE, ATK_MON)
    assert approx(rdf32(h.mu, 0x0800E000), 82.0)
    assert approx(rdf32(h.mu, 0x0800E004), 21.802)

    # Frame 2 must NOT re-extend open
    h.call_guest(FN_ATK_UPDATE, ATK_MON)
    assert approx(rdf32(h.mu, 0x0800E000), 82.0 - 1.207)
    assert approx(rdf32(h.mu, 0x0800E004), 21.802)

    # 3b. Hunter Critical Juncture counter: delay=0, open=15, via=0 -> delay=1.5, open=13.5
    wr8(h.mu, ATK_WPN + 0x05, 1)
    wr8(h.mu, ATK_WPN + 0x10, 0)
    wr8(h.mu, ATK_WPN + 0x31, 0)
    wrf32(h.mu, ATK_WPN + 0x5C, 0.0)
    wrf32(h.mu, ATK_WPN + 0x60, 15.0)
    wr8(h.mu, ATK_WPN + 0x6D, 1)
    wrf32(h.mu, 0x0800E008, 1.0)
    h.call_guest(FN_ATK_UPDATE, ATK_WPN)
    assert approx(rdf32(h.mu, 0x0800E000), 1.5)
    assert approx(rdf32(h.mu, 0x0800E004), 13.5)

    # 3c. Hunter non-weapon (via=2) bypassed untouched
    wr8(h.mu, ATK_VIA + 0x05, 1)
    wr8(h.mu, ATK_VIA + 0x10, 2)
    wrf32(h.mu, ATK_VIA + 0x5C, 0.0)
    wrf32(h.mu, ATK_VIA + 0x60, 15.0)
    wr8(h.mu, ATK_VIA + 0x6D, 1)
    wrf32(h.mu, 0x0800E008, 0.0)
    h.call_guest(FN_ATK_UPDATE, ATK_VIA)
    assert approx(rdf32(h.mu, 0x0800E000), 0.0)
    assert approx(rdf32(h.mu, 0x0800E004), 15.0)

    # 3d. Native 30 FPS (step=1.995) untouched
    ATK_30 = 0x08003600
    wrf32(h.mu, SYS + 0x5C, 1.995)
    wr8(h.mu, ATK_30 + 0x05, 1)
    wr32(h.mu, ATK_30 + 0x0C, OWNER)
    wr8(h.mu, ATK_30 + 0x31, 2)
    wrf32(h.mu, ATK_30 + 0x5C, 82.0)
    wrf32(h.mu, ATK_30 + 0x60, 20.0)
    wr8(h.mu, ATK_30 + 0x6D, 2)
    h.call_guest(FN_ATK_UPDATE, ATK_30)
    assert approx(rdf32(h.mu, 0x0800E000), 82.0)
    assert approx(rdf32(h.mu, 0x0800E004), 20.0)

    # 4. Test uShellPlw04_000::update (Bowgun Pierce Lv1)
    SHELL = 0x08010000
    wrf32(h.mu, SHELL + 0x1C, 1.0)     # 60 FPS
    wrf32(h.mu, SHELL + 0x40, 600.0)
    wrf32(h.mu, SHELL + 0xFFC, 12.0)
    wrf32(h.mu, SHELL + 0x1000, 11.0)
    wr8(h.mu, SHELL + 0x1258, 0)

    # Frame 13: Hit 1 lands -> engine sees odd-aligned 13.001, true age restored to 12.0
    wr32(h.mu, 0x0800E014, 1)  # hit mode
    h.call_guest(FN_W04_UPDATE, SHELL)
    assert approx(rdf32(h.mu, 0x0800E010), 13.001)
    assert approx(rdf32(h.mu, SHELL + 0x40), 600.0)
    assert approx(rdf32(h.mu, SHELL + 0xFFC), 12.0)

    # Frame 14 (2nd hitstop frame): engine flies +50 & age+1, hook freezes BOTH pos and age
    wr32(h.mu, 0x0800E014, 0)  # fly mode
    h.call_guest(FN_W04_UPDATE, SHELL)
    assert approx(rdf32(h.mu, SHELL + 0x40), 600.0)
    assert approx(rdf32(h.mu, SHELL + 0xFFC), 12.0)

    # Frames 15..18 (4 flight frames): moves 4 * 50 = 200 units, age 12 -> 16
    for _ in range(4):
        h.call_guest(FN_W04_UPDATE, SHELL)
    assert approx(rdf32(h.mu, SHELL + 0x40), 800.0)
    assert approx(rdf32(h.mu, SHELL + 0xFFC), 16.0)

    # Tiny step at age=0 must keep engine-visible age > 0 (signed integer cmp safety)
    wrf32(h.mu, SHELL + 0x1C, 0.01)
    wrf32(h.mu, SHELL + 0xFFC, 0.0)
    h.call_guest(FN_W04_UPDATE, SHELL)
    assert rdf32(h.mu, 0x0800E010) > 1.5

    # Native 30 FPS bowgun shell untouched
    SHELL30 = 0x08014000
    wrf32(h.mu, SHELL30 + 0x1C, 2.0)
    wrf32(h.mu, SHELL30 + 0x40, 100.0)
    wrf32(h.mu, SHELL30 + 0xFFC, 12.0)
    wr8(h.mu, SHELL30 + 0x1258, 0)
    wr32(h.mu, 0x0800E014, 1)
    h.call_guest(FN_W04_UPDATE, SHELL30)
    assert approx(rdf32(h.mu, 0x0800E010), 12.0)
    wr32(h.mu, 0x0800E014, 0)
    h.call_guest(FN_W04_UPDATE, SHELL30)
    assert approx(rdf32(h.mu, SHELL30 + 0x40), 200.0)
    assert approx(rdf32(h.mu, SHELL30 + 0xFFC), 14.0)

    # 5. Test uShellPlw10_000::update (Bow Pierce Arrow)
    def run_arrow(arrow_addr: int) -> None:
        wrf32(h.mu, arrow_addr + 0x1C, 1.0)
        wrf32(h.mu, arrow_addr + 0x40, 0.0)
        wrf32(h.mu, arrow_addr + 0xCB8, 100.0)
        wrf32(h.mu, arrow_addr + 0xFFC, 16.0)
        wrf32(h.mu, arrow_addr + 0x1264, 0.0)
        wrf32(h.mu, arrow_addr + 0x108C, 0.0)

        steps = [
            (100.0, 3.0, 100.0, -1.0),  # U1: hit starts 4f timer (4-1=3)
            (100.0, 2.0, 100.0, -1.0),  # U2: frame 1->2
            (100.0, 1.0, 100.0, -1.0),  # U3: frame 2->3
            (70.0,  0.0,  70.0,  1.0),  # U4: timer expires, slows to 0.7, sets rearm=1.0
        ]
        for dx, t_new, v_new, rearm_new in steps:
            wrf32(h.mu, 0x0800E024, dx)
            wrf32(h.mu, 0x0800E028, t_new)
            wrf32(h.mu, 0x0800E02C, v_new)
            wrf32(h.mu, 0x0800E030, rearm_new)
            h.call_guest(FN_W10_UPDATE, arrow_addr)

    ARROW1 = 0x08020000
    ARROW2 = 0x08022000
    run_arrow(ARROW1)
    assert approx(rdf32(h.mu, ARROW1 + 0x40), 340.0), f"Arrow1 pos={rdf32(h.mu, ARROW1 + 0x40)}"
    assert approx(rdf32(h.mu, ARROW1 + 0x108C), 0.0), f"Arrow1 rearm={rdf32(h.mu, ARROW1 + 0x108C)}"

    run_arrow(ARROW2)
    assert approx(rdf32(h.mu, ARROW2 + 0x40), 340.0), f"Arrow2 pos={rdf32(h.mu, ARROW2 + 0x40)}"
    assert approx(rdf32(h.mu, ARROW2 + 0x108C), 0.0), f"Arrow2 rearm={rdf32(h.mu, ARROW2 + 0x108C)}"

    return {
        "plugin": plugin_path.name,
        "bootloader_checksum_verified": True,
        "signature_guard_verified": True,
        "fps_const_word": f"0x{fps_word:08X}",
        "atkstep_monster_open": round(rdf32(h.mu, ATK_MON + 0x60), 4),
        "atkstep_hunter_delay": round(rdf32(h.mu, ATK_WPN + 0x5C) + 1.0, 4),
        "shellstep_w04_4frame_pos": round(rdf32(h.mu, SHELL + 0x40), 4),
        "shellstep_w10_arrow1_pos": round(rdf32(h.mu, ARROW1 + 0x40), 4),
        "shellstep_w10_arrow2_pos": round(rdf32(h.mu, ARROW2 + 0x40), 4),
        "status": "PASSED",
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Verify MHXX 60FPS 3GX plugins on Unicorn ARM11 CPU.")
    parser.add_argument(
        "--code-bin",
        type=Path,
        default=None,
        help="Optional path to decrypted MHXX JP v1.4.0 exefs/code.bin to cross-check guard words.",
    )
    args = parser.parse_args()

    # Optionally cross-check real code.bin guard words when provided
    if args.code_bin is not None:
        code_data = args.code_bin.read_bytes()
        for va, exp in [
            (FN_ATK_UPDATE, ORIG_ATK0), (FN_ATK_UPDATE + 4, ORIG_ATK1),
            (FN_W04_UPDATE, ORIG_W040), (FN_W04_UPDATE + 4, ORIG_W041),
            (FN_W10_UPDATE, ORIG_W100), (FN_W10_UPDATE + 4, ORIG_W101),
            (ADDR_FPS_GUARD1, 0xED9F0AC3), (ADDR_FPS_GUARD2, 0xED840A0C), (ADDR_FPS_GUARD3, 0xEDD61A0C),
        ]:
            got = struct.unpack_from("<I", code_data, va - 0x00100000)[0]
            assert got == exp, f"code.bin mismatch at 0x{va:08X}: 0x{got:08X} != 0x{exp:08X}"

    reports = [
        verify_plugin(OUT_3GX_DIR / "mhxx_60fps_fix.3gx", expect_fps_patched=False),
        verify_plugin(OUT_3GX_DIR / "mhxx_60fps_allinone_lcd5983.3gx", expect_fps_patched=True),
    ]
    OUT_REPORT.parent.mkdir(parents=True, exist_ok=True)
    OUT_REPORT.write_text(json.dumps(reports, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    for r in reports:
        print(json.dumps(r, ensure_ascii=False))
    print("ALL UNICORN ARM11 3GX END-TO-END TESTS PASSED!")


if __name__ == "__main__":
    main()
