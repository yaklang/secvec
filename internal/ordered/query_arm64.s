//go:build !purego && !race

#include "textflag.h"

// Scan nonzero columns once per tile. Each offset is a byte offset within
// the matrix verified by Prepare. The tile remains in a single row.
TEXT ·query16(SB), NOSPLIT, $0-48
 MOVD dst+0(FP), R0
 MOVD table+8(FP), R1
 MOVD offset+16(FP), R2
 MOVD weights+24(FP), R3
 MOVD n+32(FP), R4
 MOVD rows+40(FP), R5
rows:
 MOVD R2, R6
 MOVD R3, R7
 MOVD R4, R8
 VLD1 (R0), [V8.S4,V9.S4,V10.S4,V11.S4]
cols:
 MOVWU.P 4(R6), R9
 VLD1R.P 4(R7), [V0.S4]
 ADD R9, R1, R9
 VLD1 (R9), [V4.S4,V5.S4,V6.S4,V7.S4]
 VFMLA V0.S4, V4.S4, V8.S4
 VFMLA V0.S4, V5.S4, V9.S4
 VFMLA V0.S4, V6.S4, V10.S4
 VFMLA V0.S4, V7.S4, V11.S4
 SUBS $1,R8
 BNE cols
 VST1.P [V8.S4,V9.S4,V10.S4,V11.S4], 64(R0)
 ADD $64,R1
 SUBS $16,R5
 BNE rows
 RET
