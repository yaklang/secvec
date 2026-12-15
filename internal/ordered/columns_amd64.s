//go:build !purego && !race && !amd64.v3

#include "textflag.h"

// SSE2 uses two separate roundings, as in the baseline Go loop.
#define FOUR(off) \
 MOVUPS off(SI), X4; \
 MOVUPS off(AX), X5; \
 MOVUPS off(BX), X6; \
 MOVUPS off(CX), X7; \
 MOVUPS off(DI), X8; \
 MULPS X0, X4; \
 MULPS X1, X5; \
 MULPS X2, X6; \
 MULPS X3, X7; \
 ADDPS X8, X4; \
 ADDPS X4, X5; \
 ADDPS X6, X5; \
 ADDPS X5, X7; \
 MOVUPS X7, off(DI)

TEXT ·columns(SB), NOSPLIT, $0-56
 MOVQ dst+0(FP), DI
 MOVQ a+8(FP), SI
 MOVQ b+16(FP), AX
 MOVQ c+24(FP), BX
 MOVQ d+32(FP), CX
 MOVQ w+40(FP), DX
 MOVQ n+48(FP), R8
 MOVSS 0(DX), X0
 MOVSS 4(DX), X1
 MOVSS 8(DX), X2
 MOVSS 12(DX), X3
 SHUFPS $0, X0, X0
 SHUFPS $0, X1, X1
 SHUFPS $0, X2, X2
 SHUFPS $0, X3, X3
four:
 FOUR(0)
 FOUR(16)
 FOUR(32)
 FOUR(48)
 ADDQ $64, DI
 ADDQ $64, SI
 ADDQ $64, AX
 ADDQ $64, BX
 ADDQ $64, CX
 SUBQ $16, R8
 JNE four
 RET

#define ONE(off) \
 MOVUPS off(SI), X1; \
 MOVUPS off(DI), X2; \
 MULPS X0, X1; \
 ADDPS X2, X1; \
 MOVUPS X1, off(DI)

TEXT ·column(SB), NOSPLIT, $0-28
 MOVQ dst+0(FP), DI
 MOVQ a+8(FP), SI
 MOVQ n+16(FP), R8
 MOVSS w+24(FP), X0
 SHUFPS $0, X0, X0
one:
 ONE(0)
 ONE(16)
 ONE(32)
 ONE(48)
 ADDQ $64, DI
 ADDQ $64, SI
 SUBQ $16, R8
 JNE one
 RET
