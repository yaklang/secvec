//go:build !purego && !race

#include "textflag.h"

// arm64 Go emits FMADDS per scalar. Each vector lane keeps the same
// rounding and order. n is a positive multiple of 16.
#define ADDROW(ptr, weight) \
 VLD1.P 64(ptr), [V4.S4, V5.S4, V6.S4, V7.S4]; \
 VFMLA weight.S4, V4.S4, V8.S4; \
 VFMLA weight.S4, V5.S4, V9.S4; \
 VFMLA weight.S4, V6.S4, V10.S4; \
 VFMLA weight.S4, V7.S4, V11.S4

TEXT ·columns(SB), NOSPLIT, $0-56
 MOVD dst+0(FP), R0
 MOVD a+8(FP), R1
 MOVD b+16(FP), R2
 MOVD c+24(FP), R3
 MOVD d+32(FP), R4
 MOVD w+40(FP), R5
 MOVD n+48(FP), R6
 VLD1 (R5), [V12.S4]
 VDUP V12.S[0], V0.S4
 VDUP V12.S[1], V1.S4
 VDUP V12.S[2], V2.S4
 VDUP V12.S[3], V3.S4
four:
 VLD1 (R0), [V8.S4,V9.S4,V10.S4,V11.S4]
 ADDROW(R1,V0)
 ADDROW(R2,V1)
 ADDROW(R3,V2)
 ADDROW(R4,V3)
 VST1.P [V8.S4,V9.S4,V10.S4,V11.S4], 64(R0)
 SUBS $16, R6
 BNE four
 RET

TEXT ·column(SB), NOSPLIT, $0-28
 MOVD dst+0(FP), R0
 MOVD a+8(FP), R1
 MOVD n+16(FP), R6
 FMOVS w+24(FP), F0
 VDUP V0.S[0], V0.S4
one:
 VLD1 (R0), [V8.S4,V9.S4,V10.S4,V11.S4]
 ADDROW(R1,V0)
 VST1.P [V8.S4,V9.S4,V10.S4,V11.S4], 64(R0)
 SUBS $16, R6
 BNE one
 RET
