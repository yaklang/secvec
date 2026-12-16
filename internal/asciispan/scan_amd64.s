//go:build !purego && !race && amd64.v3 && secvec_avx2_spans

#include "textflag.h"

// Four independent groups in a full 32-byte block. Each 32-bit
// gather begins at a 16-bit table entry, including the padded last
// entry. Shift away the unused adjacent word before testing Stop.
#define GATHER(off, dst) \
 VPMOVZXBD off(SI), Y1; \
 VPCMPEQD Y2, Y2, Y2; \
 VPGATHERDD Y2, 256(DI)(Y1*2), dst; \
 VPSLLD $16, dst, dst

TEXT ·scanBlocks(SB), NOSPLIT, $0-42
 MOVQ t+0(FP), DI
 MOVQ data_base+8(FP), SI
 MOVQ data_len+16(FP), CX
 XORQ AX, AX
 VPXOR Y0,Y0,Y0
loop:
 CMPQ CX,$32
 JL reduce
 GATHER(0,Y3)
 GATHER(8,Y4)
 GATHER(16,Y5)
 GATHER(24,Y6)
 VPOR Y3,Y4,Y7
 VPOR Y5,Y6,Y8
 VPOR Y7,Y8,Y7
 VMOVMSKPS Y7,DX
 TESTL DX,DX
 JNE stop
 VPOR Y7,Y0,Y0
 ADDQ $32,AX
 ADDQ $32,SI
 SUBQ $32,CX
 JMP loop
stop:
 VMOVMSKPS Y3,DX
 TESTL DX,DX
 JNE partial
 VPOR Y3,Y0,Y0
 ADDQ $8,AX
 VMOVDQA Y4,Y3
 VMOVMSKPS Y3,DX
 TESTL DX,DX
 JNE partial
 VPOR Y3,Y0,Y0
 ADDQ $8,AX
 VMOVDQA Y5,Y3
 VMOVMSKPS Y3,DX
 TESTL DX,DX
 JNE partial
 VPOR Y3,Y0,Y0
 ADDQ $8,AX
 VMOVDQA Y6,Y3
 VMOVMSKPS Y3,DX
partial:
 BSFL DX,DX
 ADDQ DX,AX
 MOVQ $0x0706050403020100,R8
 MOVQ R8,X8
 VPMOVZXBD X8,Y8
 MOVD DX,X7
 VPBROADCASTD X7,Y7
 VPCMPGTD Y8,Y7,Y7
 VPAND Y7,Y3,Y3
 VPOR Y3,Y0,Y0
reduce:
 VEXTRACTI128 $1,Y0,X1
 VPOR X0,X1,X0
 VPSRLDQ $8,X0,X1
 VPOR X0,X1,X0
 VPSRLDQ $4,X0,X1
 VPOR X0,X1,X0
 VMOVD X0,DX
 SHRL $16,DX
 MOVQ AX,n+32(FP)
 MOVW DX,flags+40(FP)
 VZEROUPPER
 RET
