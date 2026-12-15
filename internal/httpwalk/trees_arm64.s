//go:build !purego && !race

#include "textflag.h"
#include "go_asm.h"

// The eight independent paths start at heap index 1. First load the
// coordinates and cuts for a whole level. A comparison of x with the
// first float above the original cut sets carry for >= and unordered.
// ADC then computes exactly 2*i + right, including NaN going right.
#define SETUP(N, BASE, FEAT, IDX) \
	ADD $(N*tree__size+tree_feature), R0, FEAT; \
	ADD $(N*tree__size), R0, BASE; \
	MOVD $1, IDX

#define FETCH(BASE, FEAT, IDX, VAL, CUT) \
	MOVBU (FEAT)(IDX), R0; \
	FMOVS (BASE)(IDX<<2), CUT; \
	FMOVS (R1)(R0<<2), VAL

#define CHILD(IDX, VAL, CUT) \
	FCMPS CUT, VAL; \
	ADC IDX, IDX, IDX

#define LEVEL \
	FETCH(R10, R2, R19, F1, F9); \
	FETCH(R11, R3, R20, F2, F10); \
	FETCH(R12, R4, R21, F3, F11); \
	FETCH(R13, R5, R22, F4, F12); \
	FETCH(R14, R6, R23, F5, F13); \
	FETCH(R15, R7, R24, F6, F14); \
	FETCH(R16, R8, R25, F7, F15); \
	FETCH(R17, R9, R26, F8, F16); \
	CHILD(R19, F1, F9); \
	CHILD(R20, F2, F10); \
	CHILD(R21, F3, F11); \
	CHILD(R22, F4, F12); \
	CHILD(R23, F5, F13); \
	CHILD(R24, F6, F14); \
	CHILD(R25, F7, F15); \
	CHILD(R26, F8, F16)

#define LEAF(BASE, IDX, VAL) \
	ADD $tree_leaf, BASE, R2; \
	AND R0, IDX, IDX; \
	FMOVD (R2)(IDX<<3), VAL

// Blocks contain no pointers and the vector bounds were checked in Go.
// R10 is the address of the current block. No load crosses the last one.
TEXT ·accumulate(SB), NOSPLIT, $0-48
	MOVD first+0(FP), R0
	MOVD v+8(FP), R1
	FMOVD sum+16(FP), F0
block:
	SETUP(0, R10, R2, R19)
	SETUP(1, R11, R3, R20)
	SETUP(2, R12, R4, R21)
	SETUP(3, R13, R5, R22)
	SETUP(4, R14, R6, R23)
	SETUP(5, R15, R7, R24)
	SETUP(6, R16, R8, R25)
	SETUP(7, R17, R9, R26)
	LEVEL
	LEVEL
	LEVEL
	MOVD mask+32(FP), R0
	CMP $7, R0
	BEQ leaves
	LEVEL
	LEVEL
	MOVD $31, R0
leaves:
	LEAF(R10, R19, F1)
	LEAF(R11, R20, F2)
	LEAF(R12, R21, F3)
	LEAF(R13, R22, F4)
	LEAF(R14, R23, F5)
	LEAF(R15, R24, F6)
	LEAF(R16, R25, F7)
	LEAF(R17, R26, F8)
	FADDD F1, F0, F0
	FADDD F2, F0, F0
	FADDD F3, F0, F0
	FADDD F4, F0, F0
	FADDD F5, F0, F0
	FADDD F6, F0, F0
	FADDD F7, F0, F0
	FADDD F8, F0, F0
	MOVD last+24(FP), R2
	CMP R2, R10
	BEQ done
	ADD $Block__size, R10, R0
	B block
done:
	FMOVD F0, ret+40(FP)
	RET
