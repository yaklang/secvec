//go:build !race && !purego && !amd64.v3

#include "textflag.h"

// Unaligned loads throughout. Keep the rounded product as the first
// operand of the add, matching the scalar loop.
#define ADD8(base, off) \
 MOVUPS off(base), X1; \
 MOVUPS off+16(base), X2; \
 MULPS X0, X1; \
 MULPS X0, X2; \
 MOVUPS off(DI), X3; \
 MOVUPS off+16(DI), X4; \
 ADDPS X3, X1; \
 ADDPS X4, X2; \
 MOVUPS X1, off(DI); \
 MOVUPS X2, off+16(DI)

TEXT ·Add(SB), NOSPLIT, $0-28
 MOVQ dst+0(FP), DI
 MOVQ field+8(FP), SI
 MOVQ window+16(FP), AX
 MOVSS weight+24(FP), X0
 SHUFPS $0, X0, X0
 ADD8(SI, 0)
 ADD8(SI, 32)
 ADD8(SI, 64)
 ADD8(SI, 96)
 ADD8(SI, 128)
 ADD8(SI, 160)
 ADDQ $192, DI
 ADD8(AX, 0)
 ADDQ $224, SI
 ADDQ $32, DI
 ADD8(SI, 0)
 ADD8(SI, 32)
 ADD8(SI, 64)
 ADD8(SI, 96)
 ADD8(SI, 128)
 ADD8(SI, 160)
 ADD8(SI, 192)
 ADD8(SI, 224)
 RET

#define SCALE8(off) \
 MOVUPS off(DI), X1; \
 MOVUPS off+16(DI), X2; \
 MULPS X0, X1; \
 MULPS X0, X2; \
 MOVUPS X1, off(DI); \
 MOVUPS X2, off+16(DI)

TEXT ·Scale(SB), NOSPLIT, $0-12
 MOVQ dst+0(FP), DI
 MOVSS inv+8(FP), X0
 SHUFPS $0, X0, X0
 SCALE8(0)
 SCALE8(32)
 SCALE8(64)
 SCALE8(96)
 SCALE8(128)
 SCALE8(160)
 SCALE8(192)
 SCALE8(224)
 SCALE8(256)
 SCALE8(288)
 SCALE8(320)
 SCALE8(352)
 SCALE8(384)
 SCALE8(416)
 SCALE8(448)
 RET
