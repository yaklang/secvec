//go:build !race && !purego

#include "textflag.h"

// Four independent groups of four coordinates. Never reduce across fields.
#define ADD16 \
 VLD1.P 64(R1), [V1.S4, V2.S4, V3.S4, V4.S4]; \
 VLD1 (R0), [V5.S4, V6.S4, V7.S4, V8.S4]; \
 VFMLA V0.S4, V1.S4, V5.S4; \
 VFMLA V0.S4, V2.S4, V6.S4; \
 VFMLA V0.S4, V3.S4, V7.S4; \
 VFMLA V0.S4, V4.S4, V8.S4; \
 VST1.P [V5.S4, V6.S4, V7.S4, V8.S4], 64(R0)

TEXT ·Add(SB), NOSPLIT, $0-28
 MOVD dst+0(FP), R0
 MOVD field+8(FP), R1
 MOVD window+16(FP), R2
 FMOVS weight+24(FP), F0
 VDUP V0.S[0], V0.S4
 ADD16
 ADD16
 ADD16
 VLD1 (R2), [V1.S4, V2.S4]
 VLD1 (R0), [V5.S4, V6.S4]
 ADD $32, R1
 VFMLA V0.S4, V1.S4, V5.S4
 VFMLA V0.S4, V2.S4, V6.S4
 VST1.P [V5.S4, V6.S4], 32(R0)
 ADD16
 ADD16
 ADD16
 ADD16
 RET
