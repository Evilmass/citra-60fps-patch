#!/usr/bin/env python3
"""
Build standalone 3GX plugins for Monster Hunter XX (3DS, JP v1.4.0, Title ID 0004000000197100)
porting MHGURecomp's atkstep.c and shellstep.c fixes to ARMv6K + VFPv2 (3DS ARM11 MPCore).

Outputs (into 3gx/):
  1. mhxx_60fps_fix.3gx
       Pure gameplay fidelity fix (atkstep + shellstep), auto-activates whenever 0 < step < 1.99.
       Use alongside any 60 FPS cheat (60.00 Hz on patched Citra or 59.83 Hz on unmodified emulators).
  2. mhxx_60fps_allinone_lcd5983.3gx
       All-in-one drop-in plugin for unmodified Azahar / Lime3DS / Citra / New 3DS:
       patches 0x001CCFDC -> 59.831226f (0x426F532D) at boot + installs atkstep + shellstep hooks.
       Requires zero Gateway cheats.

Zero CTRPF dependency, zero background threads, zero .text padding cave usage (0x00BF2500..0x00BF3000
remains completely free), and zero SVC 0xA0 calls (100% compatible with Citra 2104, Azahar, Lime3DS,
PabloMK7 Citra, Mandarine, and real New 3DS Luma3DS).
"""

from __future__ import annotations

import hashlib
import json
import struct
from pathlib import Path
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
from keystone import Ks, KS_ARCH_ARM, KS_MODE_ARM

PROJECT_ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = PROJECT_ROOT / "3gx"

PLUGIN_EXE_VA = 0x07000000
PLUGIN_HEADER_SIZE = 0x100
CODE_VA = PLUGIN_EXE_VA + PLUGIN_HEADER_SIZE  # 0x07000100

# MHXX JP v1.4.0 verified virtual addresses & entry words
G_SYS = 0x00D4BD4C
FN_ATK_UPDATE = 0x0099BFDC
FN_W04_UPDATE = 0x00500270
FN_W10_UPDATE = 0x0050A92C

ORIG_ATK_WORD0 = 0xE92D41F0  # push {r4-r8, lr}
ORIG_ATK_WORD1 = 0xE1A04000  # mov r4, r0
ORIG_W04_WORD0 = 0xE92D43F0  # push {r4-r8, sb, lr}
ORIG_W04_WORD1 = 0xE1A04000  # mov r4, r0
ORIG_W10_WORD0 = 0xE92D41F0  # push {r4-r8, lr}
ORIG_W10_WORD1 = 0xE1A04000  # mov r4, r0

# Boot FPS constant patch addresses (for all-in-one LCD 59.83 Hz variant)
ADDR_FPS_GUARD1 = 0x001CCCC8
ORIG_FPS_GUARD1 = 0xED9F0AC3
ADDR_FPS_GUARD2 = 0x001CCCD0
ORIG_FPS_GUARD2 = 0xED840A0C
ADDR_FPS_GUARD3 = 0x0088E584
ORIG_FPS_GUARD3 = 0xEDD61A0C
ADDR_FPS_CONST = 0x001CCFDC
VAL_FPS_LCD5983 = 0x426F532D  # 59.831226f

# BSS layout (4096 bytes, zeroed at boot)
BSS_SIZE = 0x1000
OFF_SEEN_ATK = 0x0000       # 256 * 12 = 0x0C00 ({u32 at, f32 delay, f32 open})
OFF_SEEN_ATK_NEXT = 0x0C00  # u32 (4 bytes)
OFF_HELD_SHELLS = 0x0C10    # 16 * 8 = 0x0080 ({u32 shell, f32 left})
OFF_LAST_SHELLS = 0x0C90    # 16 * 8 = 0x0080 ({u32 shell, f32 age})
OFF_ARROWS = 0x0D10         # 16 * 28 = 0x01C0 ({u32 shell, f32 since, f32 slow_from, f32 hit_at, f32 after, f32 after_slowed, u32 slowed})

# Forbidden non-ARMv6K / non-VFPv2 mnemonics (3DS ARM11 MPCore is ARMv6K + VFPv2)
FORBIDDEN_MNEMONICS = {"movw", "movt", "udiv", "sdiv", "rbit", "bfc", "bfi", "ubfx", "sbfx"}


def make_asm_source(data_va: int, bss_va: int, patch_fps_lcd5983: bool) -> str:
    fps_patch_block = ""
    if patch_fps_lcd5983:
        fps_patch_block = """
    // Optional All-in-One 59.831226 Hz LCD-synced FPS unlock (guarded by 3 instruction words)
    ldr     r0, lit_fps_guard1_addr
    ldr     r1, lit_fps_guard1_word
    ldr     r2, [r0]
    cmp     r2, r1
    bne     init_flush_icache

    ldr     r0, lit_fps_guard2_addr
    ldr     r1, lit_fps_guard2_word
    ldr     r2, [r0]
    cmp     r2, r1
    bne     init_flush_icache

    ldr     r0, lit_fps_guard3_addr
    ldr     r1, lit_fps_guard3_word
    ldr     r2, [r0]
    cmp     r2, r1
    bne     init_flush_icache

    ldr     r0, lit_fps_const_addr
    ldr     r1, lit_fps_lcd5983_val
    str     r1, [r0]
"""

    return f"""
// ============================================================================
// MHXX 3DS JP v1.4.0 60FPS Gameplay Fixes (ARMv6K + VFPv2)
// Entry point at 0x07000100: called once by 3GX bootloader before 0x00100000
// ============================================================================

plugin_init:
    push    {{r4-r11, lr}}
    sub     sp, sp, #4

    // Zero BSS state tables (0x1000 bytes)
    ldr     r0, lit_bss_base
    mov     r1, #0
    mov     r2, #0x1000
init_zero_bss:
    str     r1, [r0], #4
    subs    r2, r2, #4
    bne     init_zero_bss

    // Initialize arrow_factor = 1.0f in .data
    ldr     r0, lit_data_base
    ldr     r1, lit_one_f32
    str     r1, [r0]

    // Verify all 6 MHXX JP v1.4.0 instruction signature words
    ldr     r4, lit_fn_atk
    ldr     r0, [r4, #0]
    ldr     r1, lit_orig_atk0
    cmp     r0, r1
    bne     init_done
    ldr     r0, [r4, #4]
    ldr     r1, lit_orig_mov_r4_r0
    cmp     r0, r1
    bne     init_done

    ldr     r5, lit_fn_w04
    ldr     r0, [r5, #0]
    ldr     r1, lit_orig_w040
    cmp     r0, r1
    bne     init_done
    ldr     r0, [r5, #4]
    ldr     r1, lit_orig_mov_r4_r0
    cmp     r0, r1
    bne     init_done

    ldr     r6, lit_fn_w10
    ldr     r0, [r6, #0]
    ldr     r1, lit_orig_w100
    cmp     r0, r1
    bne     init_done
    ldr     r0, [r6, #4]
    ldr     r1, lit_orig_mov_r4_r0
    cmp     r0, r1
    bne     init_done

    // Patch 3 function entries with: ldr pc, [pc, #-4]; .word hook_va
    ldr     r7, lit_ldr_pc_m4

    ldr     r8, lit_hook_atk
    str     r7, [r4, #0]
    str     r8, [r4, #4]

    ldr     r8, lit_hook_w04
    str     r7, [r5, #0]
    str     r8, [r5, #4]

    ldr     r8, lit_hook_w10
    str     r7, [r6, #0]
    str     r8, [r6, #4]
{fps_patch_block}
init_flush_icache:
    // svcInvalidateEntireInstructionCache (Luma3DS + Citra + Azahar)
    svc     #0x94

init_done:
    add     sp, sp, #4
    pop     {{r4-r11, pc}}

// ============================================================================
// Trampolines to execute original 2 prologue instructions and resume at FN + 8
// ============================================================================
tramp_atk_orig:
    .word   0x{ORIG_ATK_WORD0:08X}
    .word   0x{ORIG_ATK_WORD1:08X}
    ldr     pc, [pc, #-4]
    .word   0x{FN_ATK_UPDATE + 8:08X}

tramp_w04_orig:
    .word   0x{ORIG_W04_WORD0:08X}
    .word   0x{ORIG_W04_WORD1:08X}
    ldr     pc, [pc, #-4]
    .word   0x{FN_W04_UPDATE + 8:08X}

tramp_w10_orig:
    .word   0x{ORIG_W10_WORD0:08X}
    .word   0x{ORIG_W10_WORD1:08X}
    ldr     pc, [pc, #-4]
    .word   0x{FN_W10_UPDATE + 8:08X}

// ============================================================================
// Helper: ceilf(s0) -> s0
// Requires r10 = const_pool. Preserves r0-r11 and s4-s15. Clobbers s0-s3.
// ============================================================================
helper_ceilf:
    vcvt.s32.f32 s1, s0
    vcvt.f32.s32 s2, s1
    vcmp.f32     s0, s2
    vmrs         apsr_nzcv, fpscr
    vmov.f32     s0, s2
    vldrgt       s3, [r10, #0x04]   // 1.0f
    vaddgt.f32   s0, s0, s3
    bx           lr

// ============================================================================
// Helper: find_slot_8(r0 = table_base, r1 = key) -> r0 = index 0..15 or -1
// Used for held_shells[16] and last_shells[16] (stride = 8 bytes)
// ============================================================================
helper_find_slot_8:
    mov     r2, #0
find8_loop:
    ldr     r3, [r0, r2, lsl #3]
    cmp     r3, r1
    moveq   r0, r2
    bxeq    lr
    add     r2, r2, #1
    cmp     r2, #16
    blt     find8_loop
    mvn     r0, #0
    bx      lr

// ============================================================================
// Helper: find_arrow_slot(r0 = arrows_base, r1 = key) -> r0 = index 0..15 or -1
// Stride = 28 bytes
// ============================================================================
helper_find_arrow:
    mov     r2, #0
finda_loop:
    ldr     r3, [r0]
    cmp     r3, r1
    moveq   r0, r2
    bxeq    lr
    add     r0, r0, #28
    add     r2, r2, #1
    cmp     r2, #16
    blt     finda_loop
    mvn     r0, #0
    bx      lr

// ============================================================================
// Helper: grid_before(r0 = &grid, r4 = shell, r10 = const_pool, s0 = step, s1 = due)
// Grid layout: [0]=age0, [4]=end, [8]=end30, [12]=off
// Clobbers r0-r3, r12, s0-s7.
// ============================================================================
helper_grid_before:
    push    {{r5, lr}}
    mov     r5, r0                  // r5 = &grid
    add     r12, r4, #0x1000
    vldr    s4, [r12, #-4]          // s4 = age0 = shell[+0xFFC]
    vadd.f32 s5, s4, s0             // s5 = end = age0 + step
    vmov.f32 s6, s5                 // s6 = end30 = end
    vldr    s7, [r10, #0x00]        // s7 = 0.0f
    vstr    s4, [r5, #0]            // grid.age0
    vstr    s5, [r5, #4]            // grid.end
    vstr    s6, [r5, #8]            // grid.end30
    vstr    s7, [r5, #12]           // grid.off = 0.0f

    // if (!(step > 0.0f && step < HIGH_FPS_MAX_STEP)) return
    vcmp.f32 s0, s7
    vmrs    apsr_nzcv, fpscr
    ble     gb_done
    vldr    s2, [r10, #0x0C]        // 1.99f
    vcmp.f32 s0, s2
    vmrs    apsr_nzcv, fpscr
    bge     gb_done

    // if (due > 0.0f && age0 < due - EPS && end > due) end30 = due
    vcmp.f32 s1, s7
    vmrs    apsr_nzcv, fpscr
    ble     gb_no_due
    vldr    s2, [r10, #0x14]        // 0.001f
    vsub.f32 s3, s1, s2             // due - 0.001f
    vcmp.f32 s4, s3
    vmrs    apsr_nzcv, fpscr
    bge     gb_no_due
    vcmp.f32 s5, s1
    vmrs    apsr_nzcv, fpscr
    ble     gb_no_due
    vmov.f32 s6, s1                 // end30 = due
    vstr    s6, [r5, #8]

gb_no_due:
    // steps30 = fmaxf(1.0f, ceilf((end30 - 0.05f) * 0.5f))
    vldr    s2, [r10, #0x1C]        // 0.05f
    vsub.f32 s0, s6, s2
    vldr    s2, [r10, #0x20]        // 0.5f
    vmul.f32 s0, s0, s2
    bl      helper_ceilf            // s0 = ceilf(...)
    vldr    s2, [r10, #0x04]        // 1.0f
    vcmp.f32 s0, s2
    vmrs    apsr_nzcv, fpscr
    vmovlt.f32 s0, s2               // fmaxf(1.0f, ceilf(...))

    // off = 2.0f * steps30 - end + 0.001f
    vldr    s2, [r10, #0x08]        // 2.0f
    vmul.f32 s0, s0, s2
    vsub.f32 s0, s0, s5
    vldr    s2, [r10, #0x14]        // 0.001f
    vadd.f32 s0, s0, s2             // s0 = off
    vstr    s0, [r5, #12]           // grid.off = off

    // shell[+0xFFC] = age0 + off
    vadd.f32 s1, s4, s0
    add     r12, r4, #0x1000
    vstr    s1, [r12, #-4]

gb_done:
    pop     {{r5, pc}}

// ============================================================================
// Helper: grid_after(r0 = &grid, r4 = shell, r10 = const_pool)
// Clobbers r12, s0-s6.
// ============================================================================
helper_grid_after:
    vldr    s0, [r0, #12]           // off
    vldr    s1, [r0, #4]            // end
    vldr    s2, [r0, #8]            // end30
    vldr    s3, [r10, #0x00]        // 0.0f
    vcmp.f32 s0, s3
    vmrs    apsr_nzcv, fpscr
    bne     ga_apply
    vcmp.f32 s2, s1
    vmrs    apsr_nzcv, fpscr
    bxeq    lr

ga_apply:
    add     r12, r4, #0x1000
    vldr    s4, [r12, #-4]          // shell[+0xFFC]
    vsub.f32 s4, s4, s0             // age = SH_AGE - off
    vldr    s5, [r0, #0]            // age0
    vldr    s6, [r10, #0x14]        // 0.001f
    vadd.f32 s5, s5, s6             // age0 + 0.001f
    vcmp.f32 s4, s5
    vmrs    apsr_nzcv, fpscr
    ble     ga_no_clamp
    vsub.f32 s6, s1, s2             // end - end30
    vsub.f32 s4, s4, s6             // age -= (end - end30)
ga_no_clamp:
    vstr    s4, [r12, #-4]          // SH_AGE = age
    vldr    s5, [r12, #0]           // SH_AGE_WAS
    vsub.f32 s5, s5, s0             // SH_AGE_WAS - off
    vstr    s5, [r12, #0]
    bx      lr

// ============================================================================
// Hook 1: MhHitAtk::update (0x0099BFDC) -- atkstep.c port
// ============================================================================
hook_atk_update:
    push    {{r4-r11, lr}}
    sub     sp, sp, #4

    mov     r4, r0                  // r4 = at
    sub     r12, r4, #0x00100000
    cmp     r12, #0x3F000000
    bhs     atk_bypass

    ldrb    r6, [r4, #0x6D]         // r6 = kind
    cmp     r6, #2                  // KIND_MONSTER
    beq     atk_tracked
    cmp     r6, #1                  // KIND_HUNTER
    bne     atk_bypass
    ldrb    r1, [r4, #0x10]         // AT_VIA
    cmp     r1, #0
    bne     atk_bypass

atk_tracked:
    ldr     r10, lit_const_pool
    ldr     r11, lit_bss_base

    // step = (sys valid) ? *(f32*)(sys + 0x5C) : 2.0f
    ldr     r0, lit_g_sys
    ldr     r0, [r0]
    sub     r12, r0, #0x00100000
    cmp     r12, #0x3F000000
    vldrlo  s4, [r0, #0x5C]         // s4 = step
    vldrhs  s4, [r10, #0x08]        // 2.0f

    vldr    s5, [r4, #0x5C]         // s5 = delay
    vldr    s6, [r4, #0x60]         // s6 = open

    // Scan seen_atk[0..255] (r11 + 0, stride 12)
    mov     r5, #0                  // k = 0
    mov     r7, r11                 // ptr = &seen_atk[0]
atk_scan:
    ldr     r0, [r7, #0]
    cmp     r0, r4
    beq     atk_found
    add     r7, r7, #12
    add     r5, r5, #1
    cmp     r5, #256
    blt     atk_scan
    // Not found: r5 == 256 -> start = true
    b       atk_is_start

atk_found:
    // start = delay > seen[k].delay + EPS || (!(delay > 0.0f) && open > seen[k].open + EPS)
    vldr    s0, [r7, #4]            // seen[k].delay
    vldr    s1, [r10, #0x14]        // 0.001f
    vadd.f32 s0, s0, s1
    vcmp.f32 s5, s0
    vmrs    apsr_nzcv, fpscr
    bgt     atk_is_start

    vldr    s2, [r10, #0x00]        // 0.0f
    vcmp.f32 s5, s2
    vmrs    apsr_nzcv, fpscr
    bgt     atk_call_orig

    vldr    s0, [r7, #8]            // seen[k].open
    vadd.f32 s0, s0, s1
    vcmp.f32 s6, s0
    vmrs    apsr_nzcv, fpscr
    ble     atk_call_orig

atk_is_start:
    // Check: step > 0.0f && step < 1.99f && AT_ALIVE != 0 && open > 0.0f
    vldr    s0, [r10, #0x00]        // 0.0f
    vcmp.f32 s4, s0
    vmrs    apsr_nzcv, fpscr
    ble     atk_call_orig
    vldr    s1, [r10, #0x0C]        // 1.99f
    vcmp.f32 s4, s1
    vmrs    apsr_nzcv, fpscr
    bge     atk_call_orig
    ldrb    r0, [r4, #0x05]         // AT_ALIVE
    cmp     r0, #0
    beq     atk_call_orig
    vcmp.f32 s6, s0
    vmrs    apsr_nzcv, fpscr
    ble     atk_call_orig

    // speed = ((AT_FLAGS & 2) && owner valid) ? *(f32*)(owner + 0x2A4) : 1.0f
    vldr    s7, [r10, #0x04]        // s7 = speed = 1.0f
    ldrb    r0, [r4, #0x31]         // AT_FLAGS
    tst     r0, #2
    beq     atk_have_speed
    ldr     r1, [r4, #0x0C]         // AT_OWNER
    sub     r12, r1, #0x00100000
    cmp     r12, #0x3F000000
    vldrlo  s7, [r1, #0x2A4]        // OWN_SPEED (+0x2A4 on 3DS)

atk_have_speed:
    // s8 = grid = 2.0f * speed
    vldr    s0, [r10, #0x08]        // 2.0f
    vmul.f32 s8, s0, s7
    vldr    s0, [r10, #0x18]        // 0.01f
    vcmp.f32 s8, s0
    vmrs    apsr_nzcv, fpscr
    ble     atk_call_orig

    // s9 = d0 = (delay > 0.0f) ? delay : 0.0f; s10 = end = d0 + open
    vldr    s0, [r10, #0x00]        // 0.0f
    vcmp.f32 s5, s0
    vmrs    apsr_nzcv, fpscr
    vmovgt.f32 s9, s5
    vmovle.f32 s9, s0
    vadd.f32 s10, s9, s6            // s10 = end

    // first = grid * fmaxf(1.0f, ceilf(d0 / grid - EPS)) - 0.5f * step * speed
    vdiv.f32 s0, s9, s8
    vldr    s1, [r10, #0x14]        // 0.001f
    vsub.f32 s0, s0, s1
    bl      helper_ceilf            // s0 = ceilf(...)
    vldr    s1, [r10, #0x04]        // 1.0f
    vcmp.f32 s0, s1
    vmrs    apsr_nzcv, fpscr
    vmovlt.f32 s0, s1
    vmul.f32 s0, s8, s0             // grid * steps
    vldr    s1, [r10, #0x20]        // 0.5f
    vmul.f32 s1, s1, s4             // 0.5 * step
    vmul.f32 s1, s1, s7             // 0.5 * step * speed
    vsub.f32 s11, s0, s1            // s11 = first

    // if (first > d0 + EPS && first < end): delay = first; open = end - first
    vldr    s1, [r10, #0x14]        // 0.001f
    vadd.f32 s2, s9, s1             // d0 + EPS
    vcmp.f32 s11, s2
    vmrs    apsr_nzcv, fpscr
    ble     atk_check_monster
    vcmp.f32 s11, s10
    vmrs    apsr_nzcv, fpscr
    bge     atk_check_monster
    vmov.f32 s5, s11                // delay = first
    vsub.f32 s6, s10, s11           // open = end - first

atk_check_monster:
    // if (kind == KIND_MONSTER): last = grid * ceilf(end / grid - EPS); if (last > end + EPS) open += last - end
    cmp     r6, #2
    bne     atk_store_adj
    vdiv.f32 s0, s10, s8
    vldr    s1, [r10, #0x14]        // 0.001f
    vsub.f32 s0, s0, s1
    bl      helper_ceilf
    vmul.f32 s0, s8, s0             // s0 = last
    vldr    s1, [r10, #0x14]        // 0.001f
    vadd.f32 s2, s10, s1            // end + EPS
    vcmp.f32 s0, s2
    vmrs    apsr_nzcv, fpscr
    ble     atk_store_adj
    vsub.f32 s0, s0, s10            // last - end
    vadd.f32 s6, s6, s0             // open += last - end

atk_store_adj:
    vstr    s5, [r4, #0x5C]
    vstr    s6, [r4, #0x60]

atk_call_orig:
    mov     r0, r4
    bl      tramp_atk_orig

    // Post-hook: update seen_atk[k]
    cmp     r5, #256
    blt     atk_post_have_slot
    add     r12, r11, #0x0C00       // &seen_atk_next
    ldr     r5, [r12]
    add     r0, r5, #1
    and     r0, r0, #0xFF
    str     r0, [r12]
    and     r5, r5, #0xFF

atk_post_have_slot:
    // r7 = r11 + r5 * 12 = r11 + (r5 * 3) << 2
    add     r0, r5, r5, lsl #1
    add     r7, r11, r0, lsl #2
    vldr    s0, [r4, #0x5C]
    vldr    s1, [r4, #0x60]
    str     r4, [r7, #0]
    vstr    s0, [r7, #4]
    vstr    s1, [r7, #8]

    add     sp, sp, #4
    pop     {{r4-r11, pc}}

atk_bypass:
    mov     r0, r4
    add     sp, sp, #4
    pop     {{r4-r11, lr}}
    b       tramp_atk_orig

// ============================================================================
// Hook 2: uShellPlw04_000::update (0x00500270) -- bowgun Pierce fix
// Stack frame (44 bytes; + 36 pushed regs = 80 bytes, 8-byte aligned):
//   [sp+0x00..0x0F] Grid (16B)
//   [sp+0x10..0x1B] p0[3] (12B)
//   [sp+0x1C]       step (f32)
//   [sp+0x20]       hits_before (u32)
//   [sp+0x24]       last_idx (s32)
//   [sp+0x28]       pad (4B)
// ============================================================================
hook_w04_update:
    push    {{r4-r11, lr}}
    sub     sp, sp, #44

    mov     r4, r0                  // r4 = shell
    sub     r12, r4, #0x00100000
    cmp     r12, #0x3F000000
    bhs     w04_bypass

    ldr     r10, lit_const_pool
    ldr     r11, lit_bss_base

    // Capture step, p0[3], hits_before (u8 @ +0x1258)
    vldr    s0, [r4, #0x1C]         // step
    vstr    s0, [sp, #0x1C]
    ldr     r0, [r4, #0x40]
    ldr     r1, [r4, #0x44]
    ldr     r2, [r4, #0x48]
    str     r0, [sp, #0x10]
    str     r1, [sp, #0x14]
    str     r2, [sp, #0x18]
    add     r12, r4, #0x1000
    ldrb    r0, [r12, #0x258]       // SH_HITS (u8)
    str     r0, [sp, #0x20]

    // l = last_slot(shell)
    add     r0, r11, #0x0C90        // last_shells
    mov     r1, r4
    bl      helper_find_slot_8      // r0 = l
    mov     r5, r0
    vldr    s1, [r10, #0x00]        // due = 0.0f
    cmp     r5, #0
    blt     w04_save_l

    // Check cur_age >= last[l].age && cur_age < last[l].age + 4.0f
    add     r6, r11, #0x0C90
    add     r6, r6, r5, lsl #3      // &last[l]
    vldr    s2, [r6, #4]            // last[l].age
    add     r12, r4, #0x1000
    vldr    s3, [r12, #-4]          // cur_age
    vcmp.f32 s3, s2
    vmrs    apsr_nzcv, fpscr
    blt     w04_clear_l
    vldr    s4, [r10, #0x10]        // 4.0f
    vadd.f32 s4, s2, s4             // last[l].age + 4.0f
    vcmp.f32 s3, s4
    vmrs    apsr_nzcv, fpscr
    bge     w04_clear_l
    vmov.f32 s1, s4                 // due = last[l].age + 4.0f
    b       w04_save_l

w04_clear_l:
    mov     r0, #0
    str     r0, [r6, #0]            // last[l].shell = 0
    mvn     r5, #0                  // l = -1

w04_save_l:
    str     r5, [sp, #0x24]

    // GridBefore(&grid, step, due)
    mov     r0, sp
    vldr    s0, [sp, #0x1C]         // step (s1 already has due)
    bl      helper_grid_before

    // Call original uShellPlw04_000::update
    mov     r0, r4
    bl      tramp_w04_orig

    // GridAfter(&grid)
    mov     r0, sp
    bl      helper_grid_after

    // k = held_slot(shell)
    add     r0, r11, #0x0C10        // held_shells
    mov     r1, r4
    bl      helper_find_slot_8
    mov     r6, r0                  // r6 = k

    // Check hits_after != hits_before && step > 0.0f && step < HIGH_FPS_MAX_STEP
    add     r12, r4, #0x1000
    ldrb    r0, [r12, #0x258]       // hits_after
    ldr     r1, [sp, #0x20]         // hits_before
    vldr    s4, [sp, #0x1C]         // s4 = step
    cmp     r0, r1
    beq     w04_check_held
    vldr    s0, [r10, #0x00]        // 0.0f
    vcmp.f32 s4, s0
    vmrs    apsr_nzcv, fpscr
    ble     w04_check_held
    vldr    s1, [r10, #0x0C]        // 1.99f
    vcmp.f32 s4, s1
    vmrs    apsr_nzcv, fpscr
    bge     w04_check_held

    // Hit occurred at high FPS: record last_shells[l] and held_shells[k]
    ldr     r5, [sp, #0x24]         // l
    cmp     r5, #0
    blt     w04_alloc_l
    add     r7, r11, #0x0C90
    ldr     r0, [r7, r5, lsl #3]
    cmp     r0, r4
    beq     w04_have_l
    add     r0, r11, #0x0C90
    mov     r1, r4
    bl      helper_find_slot_8
    mov     r5, r0
    cmp     r5, #0
    bge     w04_have_l
w04_alloc_l:
    add     r0, r11, #0x0C90
    mov     r1, #0
    bl      helper_find_slot_8
    mov     r5, r0
    cmp     r5, #0
    movlt   r5, #0
w04_have_l:
    add     r7, r11, #0x0C90
    add     r7, r7, r5, lsl #3
    add     r12, r4, #0x1000
    vldr    s0, [r12, #-4]          // SH_AGE
    str     r4, [r7, #0]
    vstr    s0, [r7, #4]

    cmp     r6, #0
    bge     w04_have_k
    add     r0, r11, #0x0C10
    mov     r1, #0
    bl      helper_find_slot_8
    mov     r6, r0
    cmp     r6, #0
    movlt   r6, #0
w04_have_k:
    add     r7, r11, #0x0C10
    add     r7, r7, r6, lsl #3
    vldr    s0, [r10, #0x08]        // STOP_FRAMES = 2.0f
    vsub.f32 s0, s0, s4             // 2.0f - step
    str     r4, [r7, #0]
    vstr    s0, [r7, #4]
    b       w04_done

w04_check_held:
    cmp     r6, #0
    blt     w04_done

    // Hold shell position & age for remaining stop duration
    add     r7, r11, #0x0C10
    add     r7, r7, r6, lsl #3      // &held[k]
    vldr    s5, [r7, #4]            // s5 = left
    vldr    s0, [r10, #0x00]        // 0.0f
    vldr    s6, [r10, #0x04]        // s6 = keep = 1.0f
    vmov.f32 s7, s0                 // s7 = hold = 0.0f
    vcmp.f32 s4, s0
    vmrs    apsr_nzcv, fpscr
    ble     w04_apply_hold

    // hold = fminf(left, step); keep = 1.0f - hold / step
    vcmp.f32 s5, s4
    vmrs    apsr_nzcv, fpscr
    vmovle.f32 s7, s5
    vmovgt.f32 s7, s4
    vdiv.f32 s1, s7, s4
    vsub.f32 s6, s6, s1             // keep = 1.0f - hold / step

w04_apply_hold:
    vsub.f32 s5, s5, s7             // left -= hold
    vstr    s5, [r7, #4]
    vcmp.f32 s5, s0
    vmrs    apsr_nzcv, fpscr
    bgt     w04_scale_pos
    mov     r0, #0
    str     r0, [r7, #0]            // held[k].shell = 0

w04_scale_pos:
    // For i=0,1,2: pos[i] = p0[i] + (pos[i] - p0[i]) * keep
    vldr    s0, [sp, #0x10]
    vldr    s1, [r4, #0x40]
    vsub.f32 s1, s1, s0
    vmul.f32 s1, s1, s6
    vadd.f32 s1, s0, s1
    vstr    s1, [r4, #0x40]

    vldr    s0, [sp, #0x14]
    vldr    s1, [r4, #0x44]
    vsub.f32 s1, s1, s0
    vmul.f32 s1, s1, s6
    vadd.f32 s1, s0, s1
    vstr    s1, [r4, #0x44]

    vldr    s0, [sp, #0x18]
    vldr    s1, [r4, #0x48]
    vsub.f32 s1, s1, s0
    vmul.f32 s1, s1, s6
    vadd.f32 s1, s0, s1
    vstr    s1, [r4, #0x48]

    // SH_AGE = SH_AGE_WAS + (SH_AGE - SH_AGE_WAS) * keep
    add     r12, r4, #0x1000
    vldr    s0, [r12, #0]           // age_was
    vldr    s1, [r12, #-4]          // age_now
    vsub.f32 s1, s1, s0
    vmul.f32 s1, s1, s6
    vadd.f32 s1, s0, s1
    vstr    s1, [r12, #-4]

w04_done:
    add     sp, sp, #44
    pop     {{r4-r11, pc}}

w04_bypass:
    mov     r0, r4
    add     sp, sp, #44
    pop     {{r4-r11, lr}}
    b       tramp_w04_orig

// ============================================================================
// Hook 3: uShellPlw10_000::update (0x0050A92C) -- Bow Pierce arrow fix
// Stack frame (52 bytes; + 36 pushed regs = 88 bytes, 8-byte aligned):
//   [sp+0x00..0x0F] Grid (16B)
//   [sp+0x10..0x1B] p0[3] (12B)
//   [sp+0x1C..0x27] v0[3] (12B)
//   [sp+0x28]       step (f32)
//   [sp+0x2C]       timer0 (f32)
//   [sp+0x30]       pad (4B)
// ============================================================================
hook_w10_update:
    push    {{r4-r11, lr}}
    sub     sp, sp, #52

    mov     r4, r0                  // r4 = shell
    sub     r12, r4, #0x00100000
    cmp     r12, #0x3F000000
    bhs     w10_bypass

    ldr     r10, lit_const_pool
    ldr     r11, lit_bss_base

    // Capture step, timer0 (+0x1264), p0[3] (+0x40), v0[3] (+0xCB8)
    vldr    s0, [r4, #0x1C]
    vstr    s0, [sp, #0x28]
    add     r12, r4, #0x1000
    vldr    s1, [r12, #0x264]
    vstr    s1, [sp, #0x2C]

    ldr     r0, [r4, #0x40]
    ldr     r1, [r4, #0x44]
    ldr     r2, [r4, #0x48]
    str     r0, [sp, #0x10]
    str     r1, [sp, #0x14]
    str     r2, [sp, #0x18]

    add     r12, r4, #0xC00
    ldr     r0, [r12, #0xB8]
    ldr     r1, [r12, #0xBC]
    ldr     r2, [r12, #0xC0]
    str     r0, [sp, #0x1C]
    str     r1, [sp, #0x20]
    str     r2, [sp, #0x24]

    // k = arrow_slot(shell)
    add     r0, r11, #0x0D10
    mov     r1, r4
    bl      helper_find_arrow
    vldr    s1, [r10, #0x00]        // due = 0.0f
    cmp     r0, #0
    blt     w10_grid_pre

    // due = SH_AGE + arrows[k].hit_at - arrows[k].since
    mov     r1, #28
    mul     r2, r0, r1
    add     r6, r11, #0x0D10
    add     r6, r6, r2              // &arrows[k]
    add     r12, r4, #0x1000
    vldr    s1, [r12, #-4]          // SH_AGE
    vldr    s2, [r6, #12]           // hit_at
    vldr    s3, [r6, #4]            // since
    vadd.f32 s1, s1, s2
    vsub.f32 s1, s1, s3

w10_grid_pre:
    mov     r0, sp
    vldr    s0, [sp, #0x28]         // step
    bl      helper_grid_before

    // Call original uShellPlw10_000::update
    mov     r0, r4
    bl      tramp_w10_orig

    // GridAfter(&grid)
    mov     r0, sp
    bl      helper_grid_after

    // Read timer (+0x1264), reload step & timer0
    add     r12, r4, #0x1000
    vldr    s5, [r12, #0x264]       // s5 = timer
    vldr    s4, [sp, #0x28]         // s4 = step
    vldr    s6, [sp, #0x2C]         // s6 = timer0

    // k = arrow_slot(shell)
    add     r0, r11, #0x0D10
    mov     r1, r4
    bl      helper_find_arrow
    mov     r5, r0                  // r5 = k

    // Branch 1: step > 0.0f && step < HIGH_FPS_MAX_STEP && timer > timer0 + EPS
    vldr    s0, [r10, #0x00]        // 0.0f
    vcmp.f32 s4, s0
    vmrs    apsr_nzcv, fpscr
    ble     w10_check_tracked
    vldr    s1, [r10, #0x0C]        // 1.99f
    vcmp.f32 s4, s1
    vmrs    apsr_nzcv, fpscr
    bge     w10_check_tracked
    vldr    s2, [r10, #0x14]        // 0.001f
    vadd.f32 s2, s6, s2             // timer0 + EPS
    vcmp.f32 s5, s2
    vmrs    apsr_nzcv, fpscr
    ble     w10_check_tracked

    // New arrow hit started timer:
    // len = timer + step; from = 2.0f * ceilf((len - 2.0f) * 0.5f - EPS); from = max(0, from)
    vadd.f32 s0, s5, s4             // len
    vldr    s1, [r10, #0x08]        // 2.0f
    vsub.f32 s0, s0, s1             // len - 2.0f
    vldr    s2, [r10, #0x20]        // 0.5f
    vmul.f32 s0, s0, s2
    vldr    s2, [r10, #0x14]        // 0.001f
    vsub.f32 s0, s0, s2
    bl      helper_ceilf
    vldr    s1, [r10, #0x08]        // 2.0f
    vmul.f32 s7, s0, s1             // s7 = from
    vldr    s0, [r10, #0x00]        // 0.0f
    vcmp.f32 s7, s0
    vmrs    apsr_nzcv, fpscr
    vmovle.f32 s7, s0               // from = (from > 0.0f) ? from : 0.0f
    vadd.f32 s8, s7, s1             // s8 = hit_at = from + 2.0f

    cmp     r5, #0
    bge     w10_init_slot
    add     r0, r11, #0x0D10
    mov     r1, #0
    bl      helper_find_arrow
    mov     r5, r0
    cmp     r5, #0
    movlt   r5, #0

w10_init_slot:
    mov     r1, #28
    mul     r2, r5, r1
    add     r6, r11, #0x0D10
    add     r6, r6, r2              // &arrows[k]
    mov     r0, #0
    vldr    s0, [r10, #0x00]        // 0.0f
    str     r4, [r6, #0]            // shell
    vstr    s4, [r6, #4]            // since = step
    vstr    s7, [r6, #8]            // slow_from
    vstr    s8, [r6, #12]           // hit_at
    vstr    s0, [r6, #16]           // after = 0
    vstr    s0, [r6, #20]           // after_slowed = 0
    str     r0, [r6, #24]           // slowed = 0
    b       w10_done

w10_check_tracked:
    // else if (k >= 0 && step > 0.0f)
    cmp     r5, #0
    blt     w10_done
    vldr    s0, [r10, #0x00]        // 0.0f
    vcmp.f32 s4, s0
    vmrs    apsr_nzcv, fpscr
    ble     w10_done

    mov     r1, #28
    mul     r2, r5, r1
    add     r6, r11, #0x0D10
    add     r6, r6, r2              // r6 = &arrows[k]

    // t0 = since; t1 = t0 + step; since = t1
    vldr    s7, [r6, #4]            // s7 = t0
    vadd.f32 s8, s7, s4             // s8 = t1
    vstr    s8, [r6, #4]

    // slow = clamp(min(t1, hit_at) - max(t0, slow_from), 0.0f, step) -> s9
    vldr    s1, [r6, #12]           // hit_at
    vcmp.f32 s8, s1
    vmrs    apsr_nzcv, fpscr
    vmovle.f32 s2, s8
    vmovgt.f32 s2, s1               // min(t1, hit_at)

    vldr    s3, [r6, #8]            // slow_from
    vcmp.f32 s7, s3
    vmrs    apsr_nzcv, fpscr
    vmovge.f32 s12, s7
    vmovlt.f32 s12, s3              // max(t0, slow_from)

    vsub.f32 s9, s2, s12            // s9 = slow
    vcmp.f32 s9, s0
    vmrs    apsr_nzcv, fpscr
    vmovlt.f32 s9, s0
    vcmp.f32 s9, s4
    vmrs    apsr_nzcv, fpscr
    vmovgt.f32 s9, s4

    // wait = clamp(t1 - max(t0, hit_at), 0.0f, step) -> s10
    vcmp.f32 s7, s1
    vmrs    apsr_nzcv, fpscr
    vmovge.f32 s2, s7
    vmovlt.f32 s2, s1               // max(t0, hit_at)
    vsub.f32 s10, s8, s2            // s10 = wait
    vcmp.f32 s10, s0
    vmrs    apsr_nzcv, fpscr
    vmovlt.f32 s10, s0
    vcmp.f32 s10, s4
    vmrs    apsr_nzcv, fpscr
    vmovgt.f32 s10, s4

    vldr    s11, [r10, #0x04]       // s11 = keep = 1.0f
    vmov.f32 s12, s0                // s12 = over = 0.0f

    ldr     r0, [r6, #24]           // slowed
    cmp     r0, #0
    bne     w10_apply_pos

    // Sub-branch A: !slowed && timer0 > 0.0f && !(timer > 0.0f)
    vcmp.f32 s6, s0
    vmrs    apsr_nzcv, fpscr
    ble     w10_sub_b
    vcmp.f32 s5, s0
    vmrs    apsr_nzcv, fpscr
    bgt     w10_sub_c

    // Compute n0 = sqrt(v0^2), n1 = sqrt(v1^2)
    vldr    s1, [sp, #0x1C]
    vldr    s2, [sp, #0x20]
    vldr    s3, [sp, #0x24]
    vmul.f32 s1, s1, s1
    vmla.f32 s1, s2, s2
    vmla.f32 s1, s3, s3
    vsqrt.f32 s13, s1               // s13 = n0

    add     r12, r4, #0xC00
    vldr    s1, [r12, #0xB8]
    vldr    s2, [r12, #0xBC]
    vldr    s3, [r12, #0xC0]
    vmul.f32 s1, s1, s1
    vmla.f32 s1, s2, s2
    vmla.f32 s1, s3, s3
    vsqrt.f32 s14, s1               // s14 = n1

    vldr    s15, [r10, #0x04]       // f = 1.0f
    vcmp.f32 s13, s0
    vmrs    apsr_nzcv, fpscr
    vdivgt.f32 s15, s14, s13        // f = n1 / n0

    // over = after_slowed - f * after
    vldr    s1, [r6, #16]           // after
    vldr    s2, [r6, #20]           // after_slowed
    vmul.f32 s1, s15, s1
    vsub.f32 s12, s2, s1            // s12 = over

    // if (f > 0.0f && f < 1.0f) arrow_factor = f
    vcmp.f32 s15, s0
    vmrs    apsr_nzcv, fpscr
    ble     w10_rearm
    vldr    s1, [r10, #0x04]        // 1.0f
    vcmp.f32 s15, s1
    vmrs    apsr_nzcv, fpscr
    bge     w10_rearm
    ldr     r1, lit_data_base
    vstr    s15, [r1]               // arrow_factor = f

w10_rearm:
    // wait0 = *(f32*)(shell + 0x108C); if (wait0 > 0) write max(0, wait0 - (2.0f - step))
    add     r12, r4, #0x1000
    vldr    s1, [r12, #0x8C]
    vcmp.f32 s1, s0
    vmrs    apsr_nzcv, fpscr
    ble     w10_mark_slowed
    vldr    s2, [r10, #0x08]        // 2.0f
    vsub.f32 s2, s2, s4             // 2.0f - step
    vsub.f32 s1, s1, s2             // wait0 - (2.0f - step)
    vcmp.f32 s1, s0
    vmrs    apsr_nzcv, fpscr
    vmovlt.f32 s1, s0
    vstr    s1, [r12, #0x8C]

w10_mark_slowed:
    mov     r0, #1
    str     r0, [r6, #24]           // slowed = 1
    b       w10_apply_pos

w10_sub_b:
    // !slowed && !(timer > 0.0f) -> clear slot
    vcmp.f32 s5, s0
    vmrs    apsr_nzcv, fpscr
    bgt     w10_sub_c
    mov     r0, #0
    str     r0, [r6, #0]
    b       w10_done

w10_sub_c:
    // !slowed && slow > 0.0f
    vcmp.f32 s9, s0
    vmrs    apsr_nzcv, fpscr
    ble     w10_apply_pos
    ldr     r1, lit_data_base
    vldr    s1, [r1]                // s1 = arrow_factor
    vldr    s2, [r10, #0x04]        // 1.0f
    vsub.f32 s2, s2, s1             // 1.0f - arrow_factor
    vmul.f32 s2, s9, s2             // slow * (1 - af)
    vdiv.f32 s2, s2, s4             // / step
    vsub.f32 s11, s11, s2           // keep -= ...

    vldr    s2, [r6, #16]           // after
    vadd.f32 s2, s2, s9
    vstr    s2, [r6, #16]
    vldr    s2, [r6, #20]           // after_slowed
    vmul.f32 s3, s9, s1
    vadd.f32 s2, s2, s3
    vstr    s2, [r6, #20]

w10_apply_pos:
    ldr     r0, [r6, #0]
    cmp     r0, #0
    beq     w10_done

    // keep = max(0.0f, keep - wait / step)
    vdiv.f32 s1, s10, s4
    vsub.f32 s11, s11, s1
    vcmp.f32 s11, s0
    vmrs    apsr_nzcv, fpscr
    vmovlt.f32 s11, s0

    // For i=0,1,2: pos[i] = p0[i] + (pos[i] - p0[i]) * keep - v0[i] * over
    vldr    s1, [sp, #0x10]
    vldr    s2, [r4, #0x40]
    vldr    s3, [sp, #0x1C]
    vsub.f32 s2, s2, s1
    vmul.f32 s2, s2, s11
    vadd.f32 s2, s1, s2
    vmls.f32 s2, s3, s12
    vstr    s2, [r4, #0x40]

    vldr    s1, [sp, #0x14]
    vldr    s2, [r4, #0x44]
    vldr    s3, [sp, #0x20]
    vsub.f32 s2, s2, s1
    vmul.f32 s2, s2, s11
    vadd.f32 s2, s1, s2
    vmls.f32 s2, s3, s12
    vstr    s2, [r4, #0x44]

    vldr    s1, [sp, #0x18]
    vldr    s2, [r4, #0x48]
    vldr    s3, [sp, #0x24]
    vsub.f32 s2, s2, s1
    vmul.f32 s2, s2, s11
    vadd.f32 s2, s1, s2
    vmls.f32 s2, s3, s12
    vstr    s2, [r4, #0x48]

    // if (t1 >= hit_at - EPS) arrows[k].shell = 0
    vldr    s1, [r6, #12]           // hit_at
    vldr    s2, [r10, #0x14]        // 0.001f
    vsub.f32 s1, s1, s2
    vcmp.f32 s8, s1
    vmrs    apsr_nzcv, fpscr
    blt     w10_done
    mov     r0, #0
    str     r0, [r6, #0]

w10_done:
    add     sp, sp, #52
    pop     {{r4-r11, pc}}

w10_bypass:
    mov     r0, r4
    add     sp, sp, #52
    pop     {{r4-r11, lr}}
    b       tramp_w10_orig

// ============================================================================
// Literal & Float Constants Pool (within PC-relative range of all hooks)
// ============================================================================
    .balign 4
const_pool:
    .word   0x00000000  // +0x00: 0.0f
    .word   0x3F800000  // +0x04: 1.0f
    .word   0x40000000  // +0x08: 2.0f (SWITCH_STEP / STOP_FRAMES)
    .word   0x3FFEB852  // +0x0C: 1.99f (HIGH_FPS_MAX_STEP)
    .word   0x40800000  // +0x10: 4.0f (HIT_FLIGHT)
    .word   0x3A83126F  // +0x14: 0.001f (EPS)
    .word   0x3C23D70A  // +0x18: 0.01f (GRID_MIN)
    .word   0x3D4CCCCD  // +0x1C: 0.05f (GRID_TOL)
    .word   0x3F000000  // +0x20: 0.5f

lit_const_pool:         .word   const_pool
lit_hook_atk:           .word   hook_atk_update
lit_hook_w04:           .word   hook_w04_update
lit_hook_w10:           .word   hook_w10_update
lit_data_base:          .word   0x{data_va:08X}
lit_bss_base:           .word   0x{bss_va:08X}
lit_one_f32:            .word   0x3F800000
lit_g_sys:              .word   0x{G_SYS:08X}
lit_fn_atk:             .word   0x{FN_ATK_UPDATE:08X}
lit_fn_w04:             .word   0x{FN_W04_UPDATE:08X}
lit_fn_w10:             .word   0x{FN_W10_UPDATE:08X}
lit_orig_atk0:          .word   0x{ORIG_ATK_WORD0:08X}
lit_orig_w040:          .word   0x{ORIG_W04_WORD0:08X}
lit_orig_w100:          .word   0x{ORIG_W10_WORD0:08X}
lit_orig_mov_r4_r0:     .word   0x{ORIG_ATK_WORD1:08X}
lit_ldr_pc_m4:          .word   0xE51FF004
lit_fps_guard1_addr:    .word   0x{ADDR_FPS_GUARD1:08X}
lit_fps_guard1_word:    .word   0x{ORIG_FPS_GUARD1:08X}
lit_fps_guard2_addr:    .word   0x{ADDR_FPS_GUARD2:08X}
lit_fps_guard2_word:    .word   0x{ORIG_FPS_GUARD2:08X}
lit_fps_guard3_addr:    .word   0x{ADDR_FPS_GUARD3:08X}
lit_fps_guard3_word:    .word   0x{ORIG_FPS_GUARD3:08X}
lit_fps_const_addr:     .word   0x{ADDR_FPS_CONST:08X}
lit_fps_lcd5983_val:    .word   0x{VAL_FPS_LCD5983:08X}
"""


def assemble_payload(patch_fps_lcd5983: bool) -> tuple[bytes, bytes, bytes, dict]:
    ks = Ks(KS_ARCH_ARM, KS_MODE_ARM)

    # Pass 1: determine exact code size
    src1 = make_asm_source(0x07002000, 0x07003000, patch_fps_lcd5983)
    enc1, _ = ks.asm(src1, CODE_VA)
    raw1 = bytes(enc1)
    code_size = (len(raw1) + 15) & ~15

    rodata = b"MHXX60FXv1.4.0\x00\x00"  # 16 bytes
    data = struct.pack("<fIII", 1.0, 0, 0, 0)  # 16 bytes: arrow_factor = 1.0f

    rodata_va = CODE_VA + code_size
    data_va = rodata_va + len(rodata)
    bss_va = data_va + len(data)

    # Pass 2: assemble with final .data and .bss addresses
    src2 = make_asm_source(data_va, bss_va, patch_fps_lcd5983)
    enc2, _ = ks.asm(src2, CODE_VA)
    raw2 = bytes(enc2)
    assert len(raw2) == len(raw1), f"Pass 2 size mismatch: {len(raw2)} != {len(raw1)}"

    # Pad code section with ARM NOP (0xE320F000) to 16-byte alignment
    pad_len = code_size - len(raw2)
    assert pad_len % 4 == 0
    code = raw2 + (struct.pack("<I", 0xE320F000) * (pad_len // 4))

    # Audit every instruction before const_pool for ARMv6K + VFPv2 compliance
    # Find const_pool offset by scanning for our float sequence (0.0f, 1.0f, 2.0f, 1.99f)
    marker = struct.pack("<4I", 0x00000000, 0x3F800000, 0x40000000, 0x3FFEB852)
    pool_off = code.find(marker)
    assert pool_off > 0 and pool_off % 4 == 0, "Failed to locate const_pool in assembled code"

    md = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    # Skip embedded literal words inside trampolines when checking instructions
    tramp_lit_vas = set()
    for i in range(0, pool_off, 4):
        w = struct.unpack_from("<I", code, i)[0]
        if w == 0xE51FF004:  # ldr pc, [pc, #-4] -> next word is target literal
            tramp_lit_vas.add(CODE_VA + i + 4)

    insn_count = 0
    for off in range(0, pool_off, 4):
        va = CODE_VA + off
        if va in tramp_lit_vas:
            continue
        decoded = list(md.disasm(code[off : off + 4], va))
        assert len(decoded) == 1, f"Failed to decode ARM instruction at 0x{va:08X}: {code[off:off+4].hex()}"
        ins = decoded[0]
        insn_count += 1
        base_mn = ins.mnemonic.split(".")[0]
        assert base_mn not in FORBIDDEN_MNEMONICS, f"Forbidden non-ARMv6K insn at 0x{va:08X}: {ins.mnemonic} {ins.op_str}"
        if ins.mnemonic.startswith("vmov") and "#" in ins.op_str:
            raise AssertionError(f"Forbidden VFPv3 immediate vmov at 0x{va:08X}: {ins.mnemonic} {ins.op_str}")

    meta = {
        "code_va": CODE_VA,
        "code_size": len(code),
        "code_insn_count": insn_count,
        "const_pool_va": CODE_VA + pool_off,
        "rodata_va": rodata_va,
        "rodata_size": len(rodata),
        "data_va": data_va,
        "data_size": len(data),
        "bss_va": bss_va,
        "bss_size": BSS_SIZE,
    }
    return code, rodata, data, meta


def build_exe_load_func() -> bytes:
    """Standard 3GX word-sum checksum routine (matches CTRPF/default.3gx & Citra bootloader)."""
    ks = Ks(KS_ARCH_ARM, KS_MODE_ARM)
    asm = """
        push {r6, r7, lr}
        mov  r7, #0
    loop:
        ldr  r6, [r0], #4
        add  r7, r7, r6
        cmp  r0, r1
        bne  loop
        mov  r0, r7
        pop  {r6, r7, pc}
        nop
    """
    enc, _ = ks.asm(asm, 0)
    raw = bytes(enc)
    # Verify exact NOP terminator 0xE320F000
    assert struct.unpack_from("<I", raw, len(raw) - 4)[0] == 0xE320F000
    return raw


def compute_word_sum(blob: bytes) -> int:
    assert len(blob) % 4 == 0
    total = 0
    for (w,) in struct.iter_unpack("<I", blob):
        total = (total + w) & 0xFFFFFFFF
    return total


def pack_3gx(
    out_path: Path,
    title: str,
    author: str,
    summary: str,
    description: str,
    code: bytes,
    rodata: bytes,
    data: bytes,
    bss_size: int,
    target_tids: list[int],
) -> dict:
    HEADER_SIZE = 0x94  # sizeof(_3gx_Header)

    author_b = author.encode("utf-8") + b"\x00"
    title_b = title.encode("utf-8") + b"\x00"
    summary_b = summary.encode("utf-8") + b"\x00"
    desc_b = description.encode("utf-8") + b"\x00"

    exe_load_func = build_exe_load_func()
    targets_b = struct.pack(f"<{len(target_tids)}I", *target_tids) if target_tids else b""

    def align4(n: int) -> int:
        return (n + 3) & ~3

    cursor = HEADER_SIZE
    author_off = cursor; cursor += len(author_b)
    title_off = cursor; cursor += len(title_b)
    summary_off = cursor; cursor += len(summary_b)
    desc_off = cursor; cursor += len(desc_b)

    cursor = align4(cursor)
    targets_off = cursor if targets_b else 0
    cursor += len(targets_b)

    cursor = align4(cursor)
    exe_load_func_off = cursor
    cursor += len(exe_load_func)

    cursor = align4(cursor)
    code_off = cursor
    rodata_off = code_off + len(code)
    data_off = rodata_off + len(rodata)

    payload_all = code + rodata + data
    checksum = compute_word_sum(payload_all)

    # _3gx_Infos.flags:
    #   bit 0: embedded_exe_func = 1
    #   bit 1: embedded_swap_func = 0
    #   bits 2..3: memory_region_size = 1 (2 MiB, minimum valid)
    #   bits 4..5: compatibility = 2 (CONSOLE_CITRA)
    flags = (1 << 0) | (0 << 1) | (1 << 2) | (2 << 4)  # 0x25

    header = bytearray()
    header += b"3GX$0002"
    header += struct.pack("<II", 0x00070200, 0)  # version 0.7.2, reserved=0
    header += struct.pack(
        "<18I",
        len(author_b), author_off,
        len(title_b), title_off,
        len(summary_b), summary_off,
        len(desc_b), desc_off,
        flags,
        checksum,
        0, 0, 0, 0,  # builtin_load_exe_args
        0, 0, 0, 0,  # builtin_swap_load_args
    )
    header += struct.pack(
        "<10I",
        code_off, rodata_off, data_off,
        len(code), len(rodata), len(data),
        bss_size,
        exe_load_func_off,
        0, 0,  # swap_save_func_offset, swap_load_func_offset
    )
    header += struct.pack("<2I", len(target_tids), targets_off)
    header += struct.pack("<3I", 0, 0, 0)  # symtable empty
    assert len(header) == HEADER_SIZE

    blob = bytearray(header)
    blob += author_b + title_b + summary_b + desc_b
    blob += b"\x00" * (align4(len(blob)) - len(blob))
    if targets_b:
        assert len(blob) == targets_off
        blob += targets_b
    blob += b"\x00" * (align4(len(blob)) - len(blob))
    assert len(blob) == exe_load_func_off
    blob += exe_load_func
    blob += b"\x00" * (align4(len(blob)) - len(blob))
    assert len(blob) == code_off
    blob += payload_all

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(bytes(blob))
    return {
        "file": out_path.name,
        "size": len(blob),
        "sha256": hashlib.sha256(blob).hexdigest(),
        "flags": f"0x{flags:02X}",
        "exe_load_checksum": f"0x{checksum:08X}",
        "code_offset": f"0x{code_off:X}",
        "code_size": len(code),
        "rodata_size": len(rodata),
        "data_size": len(data),
        "bss_size": bss_size,
    }


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    results = []

    variants = [
        (
            "mhxx_60fps_fix.3gx",
            False,
            "MHXX 1.4.0 60FPS Fix (atkstep + shellstep)",
            "MHGURecomp -> 3DS Port",
            "Fixes 60fps monster/weapon hit windows and Pierce shots (bowgun & bow).",
            "Pure gameplay fidelity hooks for MHXX JP v1.4.0. Auto-active when step < 1.99. Use with your 60fps cheat.",
        ),
        (
            "mhxx_60fps_allinone_lcd5983.3gx",
            True,
            "MHXX 1.4.0 60FPS All-in-One (59.83Hz LCD + atkstep + shellstep)",
            "MHGURecomp -> 3DS Port",
            "Unlocks 59.831226Hz LCD-synced 60fps + fixes monster/weapon hit windows and Pierce shots.",
            "Drop-in plugin for unmodified Azahar/Lime3DS/Citra/N3DS. Eliminates 6s stutter, hit window drift, and Pierce Lv1 loss without cheats.",
        ),
    ]

    for fname, patch_fps, title, author, summary, desc in variants:
        code, rodata, data, meta = assemble_payload(patch_fps)
        info = pack_3gx(
            OUT_DIR / fname,
            title=title,
            author=author,
            summary=summary,
            description=desc,
            code=code,
            rodata=rodata,
            data=data,
            bss_size=BSS_SIZE,
            target_tids=[0x00197100],
        )
        info["layout"] = meta
        results.append(info)
        print(f"Built {fname}: {info['size']} bytes, code={meta['code_size']}B ({meta['code_insn_count']} ARMv6K insns), checksum={info['exe_load_checksum']}, sha256={info['sha256']}")

    (OUT_DIR / "build_info.json").write_text(json.dumps(results, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
