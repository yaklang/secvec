//go:build cgo

package secvec

/*
#cgo CFLAGS: -O3
#cgo LDFLAGS: -lm
#include <stdlib.h>
#include <string.h>
#include "nn_fast.h"
*/
import "C"

import (
	"math"
	"runtime"
	"sync"
	"sync/atomic"
	"unsafe"

	"github.com/yaklang/secvec/vecplan"
)

// cFastModel holds a single read-only, 64-byte-aligned C heap slab containing sv_infer_ctx_t
// plus all pre-transposed prototype & neural weights for a single-CGO-call, 0-alloc inference.
type cFastModel struct {
	slabBytes      int
	slab           unsafe.Pointer
	ctx, vectorCtx *C.sv_infer_ctx_t
}

type cInferBuf struct {
	keys  [16]C.sv_key_row_t
	sc    *C.sv_infer_scratch_t
	batch []C.sv_infer_out_t
}

var slabGeneration atomic.Uint64

var cInferBufPool = sync.Pool{
	New: func() any {
		p := (*C.sv_infer_scratch_t)(C.calloc(1, C.size_t(unsafe.Sizeof(C.sv_infer_scratch_t{}))))
		b := &cInferBuf{sc: p}
		runtime.SetFinalizer(b, func(x *cInferBuf) {
			if x != nil && x.sc != nil {
				C.free(unsafe.Pointer(x.sc))
				x.sc = nil
			}
		})
		return b
	},
}

func init() {
	C.sv_nn_init_cpu()
}

func align64(n uintptr) uintptr {
	return (n + 63) &^ 63
}

func align8Int(n int) int {
	return (n + 7) &^ 7
}

func buildCFastModel(m *Model) *cFastModel {
	if m == nil || !m.fastReady || m.totalProtos <= 0 || len(m.Classes) == 0 || len(m.Classes) > 64 {
		return nil
	}
	D := m.effectiveDim()
	if D <= 0 || D > DimPVec4x || len(m.FeatureWeights) < D {
		return nil
	}
	numC := len(m.Classes)
	totalP := m.totalProtos
	protoStride := align8Int(totalP)

	headMode := int32(0)
	mlpInDim := D
	mlpOut := 0
	neuralWeight := float32(0)
	if m.DeepV3 != nil && m.DeepV3.OutClasses > 0 && m.DeepV3.Hidden1 > 0 && m.DeepV3.Hidden2 > 0 &&
		m.DeepV3.Hidden1 <= 192 && m.DeepV3.Hidden2 <= 128 && m.DeepV3.CrossRank <= 32 {
		headMode = 3
		neuralWeight = 0.78
		mlpInDim = m.DeepV3.InputDim
		if mlpInDim <= 0 {
			mlpInDim = D
		}
		mlpOut = minInt(m.DeepV3.OutClasses, numC)
	} else if m.MLP != nil && m.MLP.OutClasses > 0 && m.MLP.HiddenDim > 0 && m.MLP.HiddenDim <= 192 &&
		len(m.MLP.w1T) > 0 && len(m.MLP.w2T) > 0 {
		headMode = 2
		neuralWeight = 0.72
		mlpInDim = m.MLP.InputDim
		if mlpInDim <= 0 {
			mlpInDim = D
		}
		mlpOut = minInt(m.MLP.OutClasses, numC)
	}

	// Calculate total contiguous C slab size (every array 64-byte aligned for SIMD!)
	var off uintptr
	alloc := func(bytes uintptr) uintptr {
		off = align64(off)
		res := off
		off += bytes
		return res
	}

	offCtx := alloc(unsafe.Sizeof(C.sv_infer_ctx_t{}))
	offFW := alloc(uintptr(D) * 4)
	offIntraW := alloc(uintptr(D) * 4)
	var offProtoColT, offProtoQ, offProtoScale, offRadius, offSin, offDeviation, offBandRad, offIDs, offFineNorm, offCoarse, offFine uintptr
	offProtoInv := alloc(uintptr(16*totalP) * 4)
	offClassOff := alloc(uintptr(numC+1) * 4)
	var routeGroups, superStride int
	var parents []sphereParent
	var offSuper, offSuperCos, offSuperSin, offSuperMean, offSuperDev, offSuperBand, offRanges uintptr

	if totalP <= 512 {
		offProtoColT = alloc(uintptr(D*protoStride) * 4)
	} else {
		offProtoQ = alloc(uintptr(D * totalP))
		offProtoScale = alloc(uintptr(totalP) * 4)
		for _, c := range m.Classes {
			routeGroups += (len(c.Prototypes) + 15) / 16
		}
		masks := 1 << (D/64 - 1)
		stride := (routeGroups + 15) &^ 15
		parents = m.sphereParents(routeGroups)
		if len(parents) > 0 {
			superStride = (len(parents) + 15) &^ 15
			offRanges = alloc(uintptr(3 * len(parents) * 4))
			offSuper = alloc(uintptr(masks * D * superStride * 4))
			offSuperCos = alloc(uintptr(masks * superStride * 4))
			offSuperSin = alloc(uintptr(masks * superStride * 4))
			offSuperMean = alloc(uintptr(masks * superStride * 4))
			offSuperDev = alloc(uintptr(masks * superStride * 4))
			offSuperBand = alloc(uintptr(masks * sphereBands * superStride * 4))
		}
		offRadius = alloc(uintptr(routeGroups*masks) * 4)
		offSin = alloc(uintptr(routeGroups*masks) * 4)
		offDeviation = alloc(uintptr(routeGroups*masks) * 4)
		offBandRad = alloc(uintptr(stride*sphereBands*masks) * 4)
		offIDs = alloc(uintptr(routeGroups*sphereTile) * 4)
		offFineNorm = alloc(uintptr(routeGroups*sphereTile*masks) * 4)
		offCoarse = alloc(uintptr(stride*D*masks) * 4)
		offFine = alloc(uintptr(routeGroups*D*sphereTile) * 4)
	}
	offDimKind := alloc(uintptr(D))
	offClsTrained := alloc(uintptr(numC))
	offClsAtk := alloc(uintptr(numC))

	biasWidth := align8Int(mlpOut)
	if runtime.GOARCH == "amd64" && biasWidth <= 32 {
		biasWidth = 32
	}
	var offV2W1T, offV2B1, offV2W2T, offV2B2 uintptr
	var offCrossV, offCrossVT, offCrossU, offCrossB, offV3W1, offV3W1T, offV3B1, offV3W2, offV3W2T, offV3B2, offV3W3, offV3B3, offV3Sub uintptr
	var offTreeFeat, offTreeThr, offTreeLeaf, offClassBias uintptr
	var v3RankPad, v3H1Pad, v3H2Pad, treeClassStride int

	if headMode == 2 {
		offV2W1T = alloc(uintptr(mlpInDim*m.MLP.HiddenDim) * 4)
		offV2B1 = alloc(uintptr(m.MLP.HiddenDim) * 4)
		offV2W2T = alloc(uintptr(m.MLP.HiddenDim*mlpOut) * 4)
		offV2B2 = alloc(uintptr(mlpOut) * 4)
	} else if headMode == 3 {
		v3 := m.DeepV3
		v3RankPad = align8Int(v3.CrossRank)
		v3H1Pad = align8Int(v3.Hidden1)
		v3H2Pad = align8Int(v3.Hidden2)
		if v3.CrossRank > 0 && len(v3.CrossV) >= v3.CrossRank*mlpInDim && len(v3.CrossU) >= mlpInDim*v3.CrossRank && len(v3.CrossB) >= mlpInDim {
			offCrossV = alloc(uintptr(v3.CrossRank*mlpInDim) * 4)
			offCrossVT = alloc(uintptr(mlpInDim*v3RankPad) * 4)
			offCrossU = alloc(uintptr(mlpInDim*v3RankPad) * 4)
			offCrossB = alloc(uintptr(mlpInDim) * 4)
		}
		offV3W1 = alloc(uintptr(v3.Hidden1*mlpInDim) * 4)
		offV3W1T = alloc(uintptr(mlpInDim*v3H1Pad) * 4)
		offV3B1 = alloc(uintptr(v3H1Pad) * 4)
		offV3W2 = alloc(uintptr(v3.Hidden2*v3.Hidden1) * 4)
		offV3W2T = alloc(uintptr(v3.Hidden1*v3H2Pad) * 4)
		offV3B2 = alloc(uintptr(v3H2Pad) * 4)
		offV3W3 = alloc(uintptr(mlpOut*v3H2Pad) * 4)
		offV3B3 = alloc(uintptr(mlpOut) * 4)
		if v3.SubCenters > 0 && len(v3.SubUnit) >= mlpOut*v3.SubCenters*v3.Hidden2 {
			offV3Sub = alloc(uintptr(mlpOut*v3.SubCenters*v3H2Pad) * 4)
		}
	}
	if headMode >= 2 && m.TreeV3 != nil && mlpOut > 0 {
		tr := m.TreeV3
		if len(tr.ClassBias) >= mlpOut {
			offClassBias = alloc(uintptr(biasWidth) * 4)
		}
		if tr.NumTrees > 0 && tr.Depth > 0 && tr.Depth <= 10 && tr.OutClasses > 0 {
			nLeaves := 1 << uint(tr.Depth)
			if len(tr.FeatIdx) >= tr.NumTrees*tr.Depth &&
				len(tr.Thresholds) >= tr.NumTrees*tr.Depth &&
				len(tr.LeafValues) >= tr.NumTrees*nLeaves*tr.OutClasses {
				treeClassStride = align8Int(tr.OutClasses)
				if runtime.GOARCH == "amd64" && treeClassStride <= 32 {
					treeClassStride = 32
				}
				offTreeFeat = alloc(uintptr(tr.NumTrees*tr.Depth) * 2)
				offTreeThr = alloc(uintptr(tr.NumTrees*tr.Depth) * 4)
				offTreeLeaf = alloc(uintptr(tr.NumTrees*nLeaves*treeClassStride) * 4)
			}
		}
	}

	var offLex, offLexUsed, offVector, offVectorBias uintptr
	lex, _ := m.lexical.(*quantizedLexical)
	packedRows := 0
	if C.SV_LEXICAL_HALF != 0 && lex != nil && lex.sparse != nil && lex.sparse.used != nil &&
		lex.classes == mlpOut && mlpOut > 16 && mlpOut <= 32 {
		for _, used := range lex.sparse.used {
			packedRows += int(used)
		}
		// Cap growth at half the existing native table. Dense and narrow
		// custom heads can otherwise spend more on padding than on weights.
		if packedRows*64+lexicalBuckets*2 > (len(lex.weights)+lexicalBuckets)*3/2 {
			packedRows = 0
		}
	}
	if packedRows > 0 {
		offLex = alloc(uintptr(packedRows * 64))
		offLexUsed = alloc(lexicalBuckets * 2)
	} else if lex != nil {
		offLex = alloc(uintptr(len(lex.weights)))
		if lex.sparse != nil && lex.sparse.used != nil {
			offLexUsed = alloc(lexicalBuckets)
		}
	}
	if m.vectorCal != nil {
		offVector = alloc(unsafe.Sizeof(C.sv_infer_ctx_t{}))
		offVectorBias = alloc(uintptr(biasWidth) * 4)
	}

	totalBytes := align64(off)
	slab := C.calloc(1, C.size_t(totalBytes+63))
	if slab == nil {
		return nil
	}
	ptrAt := func(o uintptr) unsafe.Pointer {
		return unsafe.Add(slab, ((-uintptr(slab))&63)+o)
	}
	copyF32 := func(o uintptr, src []float32, count int) *C.float {
		dst := ptrAt(o)
		if count > 0 && len(src) >= count {
			C.memcpy(dst, unsafe.Pointer(&src[0]), C.size_t(count*4))
		}
		return (*C.float)(dst)
	}

	ctx := (*C.sv_infer_ctx_t)(ptrAt(offCtx))
	ctx.generation = C.uint64_t(slabGeneration.Add(1))
	ctx.D = C.int32_t(D)
	ctx.numC = C.int32_t(numC)
	ctx.totalProtos = C.int32_t(totalP)
	ctx.protoStride = C.int32_t(protoStride)
	ctx.spaceKind = C.int32_t(m.Space)
	ctx.protoTemp = C.float(m.ProtoTemp)
	ctx.mlpTemp = C.float(m.MLPTemp)
	ctx.neuralWeight = C.float(neuralWeight)
	if m.logitFusion {
		ctx.logitFusion = 1
	}
	ctx.headMode = C.int32_t(headMode)
	ctx.mlpInDim = C.int32_t(mlpInDim)
	ctx.mlpOut = C.int32_t(mlpOut)

	ctx.featureWeights = copyF32(offFW, m.FeatureWeights, D)
	iwDst := unsafe.Slice((*float32)(ptrAt(offIntraW)), D)
	for i := 0; i < D; i++ {
		iwDst[i] = dimIntraBlockWeight(i)
	}
	ctx.intraWeights = (*C.float)(ptrAt(offIntraW))

	if routeGroups == 0 {
		// Row-padded [D * protoStride] prototype matrix (slab zero-initialized by calloc)
		pColDst := unsafe.Slice((*float32)(ptrAt(offProtoColT)), D*protoStride)
		for d := 0; d < D; d++ {
			copy(pColDst[d*protoStride:d*protoStride+totalP], m.protoColT[d*totalP:(d+1)*totalP])
		}
		ctx.protoColT = (*C.float)(ptrAt(offProtoColT))

	}
	if routeGroups > 0 {
		q8 := unsafe.Slice((*int8)(ptrAt(offProtoQ)), D*totalP)
		scales := unsafe.Slice((*float32)(ptrAt(offProtoScale)), totalP)
		for p := 0; p < totalP; p++ {
			var peak float64
			for d := 0; d < D; d++ {
				peak = math.Max(peak, math.Abs(float64(m.protoColT[d*totalP+p])))
			}
			scale := float32(peak / 127)
			if scale == 0 && peak != 0 {
				scale = math.SmallestNonzeroFloat32
			}
			scales[p] = scale
			if scale > 0 {
				for d := 0; d < D; d++ {
					q := math.Round(float64(m.protoColT[d*totalP+p]) / float64(scale))
					q8[p*D+d] = int8(math.Max(-127, math.Min(127, q)))
				}
			}
		}
		ctx.protoQ8 = (*C.int8_t)(ptrAt(offProtoQ))
		ctx.protoScale = (*C.float)(ptrAt(offProtoScale))
	}

	// Flatten protoInvNorm[0..15] into [16 * totalP]
	invBase := ptrAt(offProtoInv)
	for mask := 1; mask < 16; mask++ {
		if len(m.protoInvNorm[mask]) == totalP {
			dst := unsafe.Pointer(uintptr(invBase) + uintptr(mask*totalP*4))
			C.memcpy(dst, unsafe.Pointer(&m.protoInvNorm[mask][0]), C.size_t(totalP*4))
		}
	}
	ctx.protoInvNorm = (*C.float)(invBase)

	if routeGroups > 0 {
		masks := 1 << (D/64 - 1)
		stride := (routeGroups + 15) &^ 15
		view := func(off uintptr, n int) []float32 { return unsafe.Slice((*float32)(ptrAt(off)), n) }
		ids := unsafe.Slice((*int32)(ptrAt(offIDs)), routeGroups*sphereTile)
		fine := view(offFine, routeGroups*D*sphereTile)
		m.packSphereLeaves(ids, fine, parents)
		m.fitSphereCaps(ids, fine, view(offCoarse, masks*D*stride), view(offRadius, masks*routeGroups), view(offSin, masks*routeGroups), view(offFineNorm, masks*routeGroups*sphereTile), view(offDeviation, masks*routeGroups), view(offBandRad, masks*sphereBands*stride), routeGroups, stride)
		if len(parents) > 0 {
			ranges := unsafe.Slice((*int32)(ptrAt(offRanges)), len(parents)*3)
			for i, p := range parents {
				ranges[3*i], ranges[3*i+1], ranges[3*i+2] = int32(p.class), int32(p.first), int32(p.end)
			}
			m.fitSuperCaps(parents, ids, view(offSuper, masks*D*superStride), view(offSuperCos, masks*superStride), view(offSuperSin, masks*superStride), view(offSuperMean, masks*superStride), view(offSuperDev, masks*superStride), view(offSuperBand, masks*sphereBands*superStride), superStride)
			ctx.superCount = C.int32_t(len(parents))
			ctx.superStride = C.int32_t(superStride)
			ctx.superRanges = (*C.int32_t)(ptrAt(offRanges))
			ctx.superCenters = (*C.float)(ptrAt(offSuper))
			ctx.superCos = (*C.float)(ptrAt(offSuperCos))
			ctx.superSin = (*C.float)(ptrAt(offSuperSin))
			ctx.superMean = (*C.float)(ptrAt(offSuperMean))
			ctx.superDeviation = (*C.float)(ptrAt(offSuperDev))
			ctx.superBandRad = (*C.float)(ptrAt(offSuperBand))
		}
		ctx.routeIDs = (*C.int32_t)(ptrAt(offIDs))
		ctx.routeStride = C.int32_t(stride)
		ctx.routeGroups = C.int32_t(routeGroups)
		ctx.routeCoarse = (*C.float)(ptrAt(offCoarse))
		ctx.routeFine = (*C.float)(ptrAt(offFine))
		ctx.routeFineNorm = (*C.float)(ptrAt(offFineNorm))
		ctx.routeRadius = (*C.float)(ptrAt(offRadius))
		ctx.routeDeviation = (*C.float)(ptrAt(offDeviation))
		ctx.routeBandRad = (*C.float)(ptrAt(offBandRad))
		ctx.routeSin = (*C.float)(ptrAt(offSin))
	}
	// Class prototype offsets & verdict metadata
	clsOffPtr := (*[65]C.int32_t)(ptrAt(offClassOff))
	for i := 0; i <= numC; i++ {
		clsOffPtr[i] = C.int32_t(m.classProtoOff[i])
	}
	ctx.classProtoOff = (*C.int32_t)(ptrAt(offClassOff))

	clsTrSlice := unsafe.Slice((*uint8)(ptrAt(offClsTrained)), numC)
	clsAtkSlice := unsafe.Slice((*uint8)(ptrAt(offClsAtk)), numC)
	for c := 0; c < numC; c++ {
		if m.Classes[c].TrainedMLP {
			clsTrSlice[c] = 1
		}
		if m.Classes[c].Meta.IsAttack {
			clsAtkSlice[c] = 1
		}
	}
	ctx.classTrainedMLP = (*C.uint8_t)(ptrAt(offClsTrained))
	ctx.classIsAttack = (*C.uint8_t)(ptrAt(offClsAtk))

	// Dimension interpretability kind LUT (0=whitebox, 1=greybox, 2=opaque)
	dkPtr := (*[DimPVec4x]C.uint8_t)(ptrAt(offDimKind))
	for i := 0; i < D; i++ {
		switch allDimSpecs[i].Kind {
		case InterpWhiteBox:
			dkPtr[i] = 0
		case InterpGreyBox:
			dkPtr[i] = 1
		default:
			dkPtr[i] = 2
		}
	}
	ctx.dimKind = (*C.uint8_t)(ptrAt(offDimKind))

	if headMode == 2 {
		H := m.MLP.HiddenDim
		ctx.v2H = C.int32_t(H)
		ctx.v2W1T = copyF32(offV2W1T, m.MLP.w1T, mlpInDim*H)
		ctx.v2B1 = copyF32(offV2B1, m.MLP.B1, H)
		fullC := m.MLP.OutClasses
		w2Dst := unsafe.Slice((*float32)(ptrAt(offV2W2T)), H*mlpOut)
		for h := 0; h < H; h++ {
			copy(w2Dst[h*mlpOut:(h+1)*mlpOut], m.MLP.w2T[h*fullC:h*fullC+mlpOut])
		}
		ctx.v2W2T = (*C.float)(ptrAt(offV2W2T))
		ctx.v2B2 = copyF32(offV2B2, m.MLP.B2, mlpOut)
	} else if headMode == 3 {
		v3 := m.DeepV3
		R, H1, H2 := v3.CrossRank, v3.Hidden1, v3.Hidden2
		ctx.v3Rank = C.int32_t(R)
		ctx.v3RankPad = C.int32_t(v3RankPad)
		ctx.v3H1 = C.int32_t(H1)
		ctx.v3H1Pad = C.int32_t(v3H1Pad)
		ctx.v3H2 = C.int32_t(H2)
		ctx.v3H2Pad = C.int32_t(v3H2Pad)
		ctx.v3SubK = C.int32_t(v3.SubCenters)
		ctx.v3CosScale = C.float(v3.CosScale)
		ctx.v3CosAlpha = C.float(v3.CosAlpha)
		if offCrossV != 0 {
			ctx.v3CrossV = copyF32(offCrossV, v3.CrossV, R*mlpInDim)
			vtDst := unsafe.Slice((*float32)(ptrAt(offCrossVT)), mlpInDim*v3RankPad)
			for r := 0; r < R; r++ {
				for d := 0; d < mlpInDim; d++ {
					vtDst[d*v3RankPad+r] = v3.CrossV[r*mlpInDim+d]
				}
			}
			ctx.v3CrossVT = (*C.float)(ptrAt(offCrossVT))
			uDst := unsafe.Slice((*float32)(ptrAt(offCrossU)), mlpInDim*v3RankPad)
			for d := 0; d < mlpInDim; d++ {
				copy(uDst[d*v3RankPad:d*v3RankPad+R], v3.CrossU[d*R:(d+1)*R])
			}
			ctx.v3CrossU = (*C.float)(ptrAt(offCrossU))
			ctx.v3CrossB = copyF32(offCrossB, v3.CrossB, mlpInDim)
		} else {
			ctx.v3Rank = 0
			ctx.v3RankPad = 0
		}
		ctx.v3W1 = copyF32(offV3W1, v3.W1, H1*mlpInDim)
		w1tDst := unsafe.Slice((*float32)(ptrAt(offV3W1T)), mlpInDim*v3H1Pad)
		for h := 0; h < H1; h++ {
			for d := 0; d < mlpInDim; d++ {
				w1tDst[d*v3H1Pad+h] = v3.W1[h*mlpInDim+d]
			}
		}
		ctx.v3W1T = (*C.float)(ptrAt(offV3W1T))
		ctx.v3B1 = copyF32(offV3B1, v3.B1, H1)
		ctx.v3W2 = copyF32(offV3W2, v3.W2, H2*H1)
		w2tDst := unsafe.Slice((*float32)(ptrAt(offV3W2T)), H1*v3H2Pad)
		for j := 0; j < H2; j++ {
			for h := 0; h < H1; h++ {
				w2tDst[h*v3H2Pad+j] = v3.W2[j*H1+h]
			}
		}
		ctx.v3W2T = (*C.float)(ptrAt(offV3W2T))
		ctx.v3B2 = copyF32(offV3B2, v3.B2, H2)
		w3Dst := unsafe.Slice((*float32)(ptrAt(offV3W3)), mlpOut*v3H2Pad)
		for c := 0; c < mlpOut; c++ {
			copy(w3Dst[c*v3H2Pad:c*v3H2Pad+H2], v3.W3[c*H2:(c+1)*H2])
		}
		ctx.v3W3 = (*C.float)(ptrAt(offV3W3))
		ctx.v3B3 = copyF32(offV3B3, v3.B3, mlpOut)
		if offV3Sub != 0 {
			subDst := unsafe.Slice((*float32)(ptrAt(offV3Sub)), mlpOut*v3.SubCenters*v3H2Pad)
			totalRows := mlpOut * v3.SubCenters
			for row := 0; row < totalRows; row++ {
				copy(subDst[row*v3H2Pad:row*v3H2Pad+H2], v3.SubUnit[row*H2:(row+1)*H2])
			}
			ctx.v3SubUnit = (*C.float)(ptrAt(offV3Sub))
		} else {
			ctx.v3SubK = 0
		}
	}
	if headMode >= 2 && m.TreeV3 != nil && mlpOut > 0 {
		tr := m.TreeV3
		if offClassBias != 0 {
			ctx.classBias = copyF32(offClassBias, tr.ClassBias, mlpOut)
		}
		if offTreeFeat != 0 && offTreeThr != 0 && offTreeLeaf != 0 {
			nSplits := tr.NumTrees * tr.Depth
			nLeaves := 1 << uint(tr.Depth)
			ctx.treeCount = C.int32_t(tr.NumTrees)
			ctx.treeDepth = C.int32_t(tr.Depth)
			ctx.treeClasses = C.int32_t(tr.OutClasses)
			ctx.treeClassStride = C.int32_t(treeClassStride)
			feat := unsafe.Slice((*uint16)(ptrAt(offTreeFeat)), nSplits)
			thr := unsafe.Slice((*float32)(ptrAt(offTreeThr)), nSplits)
			// Interleave four trees at each depth so one comparison computes four split bits.
			full := tr.NumTrees &^ 3
			for t := 0; t < full; t += 4 {
				for d := 0; d < tr.Depth; d++ {
					for lane := 0; lane < 4; lane++ {
						src, dst := (t+lane)*tr.Depth+d, t*tr.Depth+4*d+lane
						feat[dst], thr[dst] = tr.FeatIdx[src], tr.Thresholds[src]
					}
				}
			}
			copy(feat[full*tr.Depth:], tr.FeatIdx[full*tr.Depth:])
			copy(thr[full*tr.Depth:], tr.Thresholds[full*tr.Depth:])
			ctx.treeFeatIdx = (*C.uint16_t)(ptrAt(offTreeFeat))
			ctx.treeThresholds = (*C.float)(ptrAt(offTreeThr))
			leafDst := unsafe.Slice((*float32)(ptrAt(offTreeLeaf)), tr.NumTrees*nLeaves*treeClassStride)
			srcLeaf := tr.LeafValues
			tc := tr.OutClasses
			totalLeaves := tr.NumTrees * nLeaves
			for li := 0; li < totalLeaves; li++ {
				copy(leafDst[li*treeClassStride:li*treeClassStride+tc], srcLeaf[li*tc:(li+1)*tc])
			}
			ctx.treeLeafValues = (*C.float)(ptrAt(offTreeLeaf))
		}
	}

	if lex != nil {
		ctx.lexicalClasses = C.int32_t(lex.classes)
		ctx.lexicalScale = C.float(lex.scale)
		if packedRows > 0 {
			ctx.lexicalIndex = (*C.uint16_t)(ptrAt(offLexUsed))
			ctx.lexicalPacked = ptrAt(offLex)
			C.sv_pack_lexical(ctx.lexicalPacked, ctx.lexicalIndex, (*C.int8_t)(&lex.weights[0]),
				(*C.uint8_t)(&lex.sparse.used[0]), ctx.lexicalClasses)
		} else {
			copy(unsafe.Slice((*int8)(ptrAt(offLex)), len(lex.weights)), lex.weights)
			ctx.lexicalWeights = (*C.int8_t)(ptrAt(offLex))
			if lex.sparse != nil && lex.sparse.used != nil {
				copy(unsafe.Slice((*uint8)(ptrAt(offLexUsed)), lexicalBuckets), lex.sparse.used[:])
				ctx.lexicalUsed = (*C.uint8_t)(ptrAt(offLexUsed))
			}
		}
	}
	if m.dampLexical {
		ctx.dampLexical = 1
	}
	vectorCtx := ctx
	if m.vectorCal != nil {
		vectorCtx = (*C.sv_infer_ctx_t)(ptrAt(offVector))
		*vectorCtx = *ctx
		vectorCtx.generation = C.uint64_t(slabGeneration.Add(1))
		vectorCtx.mlpTemp = C.float(m.vectorCal.Temp)
		vectorCtx.classBias = copyF32(offVectorBias, m.vectorCal.Bias, mlpOut)
		vectorCtx.lexicalWeights = nil
		vectorCtx.lexicalIndex = nil
		vectorCtx.lexicalPacked = nil
		if m.vectorCal.Arithmetic {
			vectorCtx.logitFusion, vectorCtx.dampLexical = 0, 0
		}
	}
	cm := &cFastModel{slabBytes: int(totalBytes) + 63, slab: slab, ctx: ctx, vectorCtx: vectorCtx}
	runtime.SetFinalizer(cm, func(c *cFastModel) {
		if c != nil && c.slab != nil {
			C.free(c.slab)
			c.slab = nil
			c.ctx = nil
		}
	})
	return cm
}

type cFastVerdict struct {
	maxSim          float32
	maxProtoClass   int
	metricMaxSim    float32
	activeMask      int
	winIdx          int
	winScore        float32
	winSim          float32
	bestBenignIdx   int
	bestBenignScore float32
	bestBenignSim   float32
	atkMass         float64
	lexicalAttack   float32
}

// Only a numerical tie needs the unscaled residual. It must be copied
// before recycling scratch, since the reference pass never reads payload.
func (cm *cFastModel) runCFusedFastVerdict(rawIn []float32, D int, payload []byte, residual *[64]float32) (cFastVerdict, bool) {
	if len(payload) == 0 {
		return cm.runCFusedObserved(rawIn, D, nil, residual, nil, nil)
	}
	var signal lexicalSignal
	signal.keys.Collect(payload)
	return cm.runCFusedObserved(rawIn, D, &signal, residual, nil, nil)
}

func loadOrderedKeys(dst *C.sv_key_row_t, src []uint16) {
	dst.count = C.int32_t(len(src))
	copy(unsafe.Slice((*uint16)(unsafe.Pointer(&dst.index[0])), len(dst.index)), src)
}

func (cm *cFastModel) runCFusedObserved(rawIn []float32, D int, signal *lexicalSignal, residual *[64]float32, trace *familyTrace, classes []ClassEntry) (cFastVerdict, bool) {
	buf := cInferBufPool.Get().(*cInferBuf)
	sc := buf.sc

	inDst := unsafe.Slice((*float32)(unsafe.Pointer(&sc.rawIn[0])), D)
	if len(rawIn) >= D {
		copy(inDst, rawIn[:D])
	} else {
		n := copy(inDst, rawIn)
		for i := n; i < D; i++ {
			inDst[i] = 0
		}
	}

	ctx := cm.ctx
	var keys *C.sv_key_row_t
	if signal == nil {
		ctx = cm.vectorCtx
	} else {
		keys = &buf.keys[0]
		loadOrderedKeys(keys, signal.keys.Index[:signal.keys.Count])
	}
	// The heads-only log buffer is unused during a fused verdict.
	var observed *C.double
	if trace != nil {
		observed = &sc.logProtoProb[0]
	}
	tie := C.sv_predict_observed(ctx, sc, keys, observed) != 0
	if observed != nil && !tie && *observed >= 0 {
		trace.observePayload(classes, unsafe.Slice((*float64)(unsafe.Pointer(observed)), len(classes)))
	}
	if tie && signal != nil {
		*residual = *(*[64]float32)(unsafe.Pointer(&sc.dots[0]))
	}

	res := readCFastVerdict(&sc.outMeta)
	cInferBufPool.Put(buf)
	runtime.KeepAlive(cm)
	return res, tie
}

func readCFastVerdict(m *C.sv_infer_out_t) cFastVerdict {
	return cFastVerdict{
		maxSim:          float32(m.maxSim),
		maxProtoClass:   int(m.maxProtoClass),
		metricMaxSim:    float32(m.metricMaxSim),
		activeMask:      int(m.activeMask),
		winIdx:          int(m.winIdx),
		winScore:        float32(m.winScore),
		winSim:          float32(m.winSim),
		bestBenignIdx:   int(m.bestBenignIdx),
		bestBenignScore: float32(m.bestBenignScore),
		bestBenignSim:   float32(m.bestBenignSim),
		atkMass:         float64(m.atkMass), lexicalAttack: float32(m.lexicalAttack),
	}
}

// Ordered key rows distinguish an empty field (nil) from a short,
// non-empty field with no lexical triples (a non-nil zero-length row).
func (m *Model) predictBatchViaC(vecs []PVec2x, out []Prediction, raw []byte, ends []uintptr) {
	if len(ends) == 0 {
		m.predictKeyBatch(vecs, out, nil)
		return
	}
	// Adapter only for independently supplied public vector/spelling pairs.
	// Keep input scratch bounded, even when the caller provides a large batch.
	var rows [16][]uint16
	var keys [16]vecplan.LexicalKeys
	var at uintptr
	for start := 0; start < len(vecs); {
		end := min(start+len(rows), len(vecs))
		for i, next := range ends[start:end] {
			rows[i] = nil
			if at != next {
				keys[i].Collect(raw[at:next])
				rows[i] = keys[i].Index[:keys[i].Count]
			}
			at = next
		}
		m.predictKeyBatch(vecs[start:end], out[start:end], rows[:end-start])
		start = end
	}
}
func (m *Model) predictKeyBatch(vecs []PVec2x, out []Prediction, ordered [][]uint16) {
	if m.boundedSuppression && m.Space == SpacePayload {
		evalD := m.effectiveDim()
		needCopy := false
		for i := range vecs {
			if ComputeEscapeEnergy2x(vecs[i][:minInt(DimPVec2x, evalD)]) >= boundedSuppressionEscapeFloor {
				needCopy = true
				break
			}
		}
		if needCopy {
			var stackVecs [16]PVec2x
			var adj []PVec2x
			if len(vecs) <= len(stackVecs) {
				adj = stackVecs[:len(vecs)]
			} else {
				adj = make([]PVec2x, len(vecs))
			}
			for i := range vecs {
				if !applyBoundedSuppressionSlice(adj[i][:], vecs[i][:], evalD) {
					adj[i] = vecs[i]
				}
			}
			vecs = adj
		}
	}
	buf := cInferBufPool.Get().(*cInferBuf)
	if cap(buf.batch) < len(vecs) {
		buf.batch = make([]C.sv_infer_out_t, len(vecs))
	}
	batch := buf.batch[:len(vecs)]
	D := m.effectiveDim()
	// Keep the numeric transfer bounded even when an API caller supplies
	// a very large batch. Unused rows are never projected. Resolve a tie
	// before overwriting the ungated residual or processing the next row.
	for base := 0; base < len(vecs); {
		width := len(vecs) - base
		var rows *C.sv_key_row_t
		if len(ordered) != 0 {
			width = min(width, len(buf.keys))
			rows = &buf.keys[0]
			for i, row := range ordered[base : base+width] {
				buf.keys[i].count = -1
				if row != nil {
					loadOrderedKeys(&buf.keys[i], row)
				}
			}
		}
		for first := 0; first < width; {
			tie := int(C.sv_predict_2x_checked(m.cFast.ctx, buf.sc, (*C.float)(unsafe.Pointer(&vecs[base][0])),
				C.size_t(first), C.size_t(width), &batch[base], m.cFast.vectorCtx, rows))
			for i := base + first; i < base+tie; i++ {
				out[i] = m.finishFastVerdict(vecs[i][:], D, readCFastVerdict(&batch[i]), len(ordered) == 0 || ordered[i] == nil)
			}
			if tie == width {
				break
			}
			j := base + tie
			vectorOnly := len(ordered) == 0 || ordered[j] == nil
			var residual [64]float32
			if !vectorOnly {
				residual = *(*[64]float32)(unsafe.Pointer(&buf.sc.dots[0]))
			}
			out[j] = m.predictHeads(vecs[j][:], &residual, vectorOnly, false, false, nil)
			first = tie + 1
		}
		base += width
	}
	cInferBufPool.Put(buf)
	runtime.KeepAlive(m)
}

// runCFusedInfer executes the single-CGO-call auto-vectorized inference kernel with 0 heap allocations
// using a pooled C-allocated scratch struct (zero Go pointers cross the CGO boundary!).
func (cm *cFastModel) runCFusedInfer(
	raw []float32,
	protoSim []float32,
	bestProto []int32,
	protoProb, mlpProb []float64, vectorOnly, logarithmic bool,
) (maxSim float32, maxProtoClass int, metricMaxSim float32, activeMask int) {
	buf := cInferBufPool.Get().(*cInferBuf)
	sc := buf.sc

	inDst := unsafe.Slice((*float32)(unsafe.Pointer(&sc.rawIn[0])), len(raw))
	copy(inDst, raw)

	ctx := cm.ctx
	if vectorOnly {
		ctx = cm.vectorCtx
	}
	var wantLogs C.int
	if logarithmic {
		wantLogs = 1
	}
	C.sv_predict_heads_scratch(ctx, sc, wantLogs)

	numC := len(protoSim)
	copy(protoSim, unsafe.Slice((*float32)(unsafe.Pointer(&sc.outProtoSim[0])), numC))
	copy(bestProto, unsafe.Slice((*int32)(unsafe.Pointer(&sc.outBestProto[0])), numC))
	if logarithmic {
		copy(protoProb, unsafe.Slice((*float64)(unsafe.Pointer(&sc.logProtoProb[0])), numC))
		copy(mlpProb, unsafe.Slice((*float64)(unsafe.Pointer(&sc.logMLPProb[0])), len(mlpProb)))
	} else {
		for c := range protoProb {
			protoProb[c] = float64(sc.outProtoProb[c])
		}
		for c := range mlpProb {
			mlpProb[c] = float64(sc.outMLPProb[c])
		}
	}
	maxSim = float32(sc.outMeta.maxSim)
	maxProtoClass = int(sc.outMeta.maxProtoClass)
	metricMaxSim = float32(sc.outMeta.metricMaxSim)
	activeMask = int(sc.outMeta.activeMask)

	cInferBufPool.Put(buf)
	runtime.KeepAlive(cm)
	return maxSim, maxProtoClass, metricMaxSim, activeMask
}

const hasCFastNN = true

// runCV3ForwardBatch runs C99 -O3 forward pass for N samples (used for Teacher ensemble soft-target extraction & calibration).
func runCV3ForwardBatch(
	N, D, R, H1, H2, CNum, SubK int,
	cosScale, cosAlpha, temperature float32,
	X, crossV, crossU, crossB, W1, B1, W2, B2, W3, B3, subUnit, outProbs []float32,
) {
	if N <= 0 {
		return
	}
	var pCrossV, pCrossU, pCrossB, pSub *C.float
	if R > 0 && len(crossV) > 0 {
		pCrossV = (*C.float)(unsafe.Pointer(&crossV[0]))
		pCrossU = (*C.float)(unsafe.Pointer(&crossU[0]))
		pCrossB = (*C.float)(unsafe.Pointer(&crossB[0]))
	}
	if SubK > 0 && len(subUnit) > 0 {
		pSub = (*C.float)(unsafe.Pointer(&subUnit[0]))
	}
	C.sv_v3_forward_batch(
		C.int32_t(N), C.int32_t(D), C.int32_t(R), C.int32_t(H1), C.int32_t(H2), C.int32_t(CNum), C.int32_t(SubK),
		C.float(cosScale), C.float(cosAlpha), C.float(temperature),
		(*C.float)(unsafe.Pointer(&X[0])),
		pCrossV, pCrossU, pCrossB,
		(*C.float)(unsafe.Pointer(&W1[0])), (*C.float)(unsafe.Pointer(&B1[0])),
		(*C.float)(unsafe.Pointer(&W2[0])), (*C.float)(unsafe.Pointer(&B2[0])),
		(*C.float)(unsafe.Pointer(&W3[0])), (*C.float)(unsafe.Pointer(&B3[0])),
		pSub,
		(*C.float)(unsafe.Pointer(&outProbs[0])),
	)
}

type v3TrainParams struct {
	SampleWeights            []float32
	D, R, H1, H2, CNum, SubK int
	CosScale, CosAlpha       float32
	ArcMargin, LogitAdjTau   float32
	LabelSmooth, FocalGamma  float32
	HardNegBoost, MatWeight  float32
	DistillAlpha, DistillT   float32

	ClassW         []float32
	LogPrior       []float32
	IsAttack       []uint8
	ConfusePenalty []float32

	CrossV, CrossU, CrossB []float32
	W1, B1, W2, B2, W3, B3 []float32
	SubUnit                []float32
}

type v3TrainGrads struct {
	GCrossV, GCrossU, GCrossB []float32
	GW1, GB1, GW2, GB2        []float32
	GW3, GB3, GSub            []float32
}

// runCV3TrainChunk computes exact forward + backward gradients in C99 -O3 for a slice of sample indices.
// Uses runtime.Pinner so C struct pointers to Go slices are 100% safe under cgocheck=2 and -race.
func runCV3TrainChunk(
	p *v3TrainParams,
	g *v3TrainGrads,
	sampleIdxs []int32,
	allX []float32,
	allTargets []int32,
	allHardNeg []uint8,
	allSoftTargets []float32,
) {
	if len(sampleIdxs) == 0 {
		return
	}
	var pin runtime.Pinner
	defer pin.Unpin()

	pinF := func(s []float32) *C.float {
		if len(s) == 0 {
			return nil
		}
		pin.Pin(&s[0])
		return (*C.float)(unsafe.Pointer(&s[0]))
	}
	pinU8 := func(s []uint8) *C.uint8_t {
		if len(s) == 0 {
			return nil
		}
		pin.Pin(&s[0])
		return (*C.uint8_t)(unsafe.Pointer(&s[0]))
	}

	cCtx := (*C.sv_train_v3_ctx_t)(C.calloc(1, C.size_t(unsafe.Sizeof(C.sv_train_v3_ctx_t{}))))
	defer C.free(unsafe.Pointer(cCtx))

	cCtx.D = C.int32_t(p.D)
	cCtx.R = C.int32_t(p.R)
	cCtx.H1 = C.int32_t(p.H1)
	cCtx.H2 = C.int32_t(p.H2)
	cCtx.C = C.int32_t(p.CNum)
	cCtx.SubK = C.int32_t(p.SubK)
	cCtx.cosScale = C.float(p.CosScale)
	cCtx.cosAlpha = C.float(p.CosAlpha)
	cCtx.arcMargin = C.float(p.ArcMargin)
	cCtx.logitAdjTau = C.float(p.LogitAdjTau)
	cCtx.labelSmooth = C.float(p.LabelSmooth)
	cCtx.focalGamma = C.float(p.FocalGamma)
	cCtx.hardNegBoost = C.float(p.HardNegBoost)
	cCtx.matWeight = C.float(p.MatWeight)
	cCtx.distillAlpha = C.float(p.DistillAlpha)
	cCtx.distillTemp = C.float(p.DistillT)

	cCtx.classW = pinF(p.ClassW)
	cCtx.logPrior = pinF(p.LogPrior)
	cCtx.isAttack = pinU8(p.IsAttack)
	cCtx.confusePenalty = pinF(p.ConfusePenalty)

	cCtx.crossV = pinF(p.CrossV)
	cCtx.crossU = pinF(p.CrossU)
	cCtx.crossB = pinF(p.CrossB)
	cCtx.W1 = pinF(p.W1)
	cCtx.B1 = pinF(p.B1)
	cCtx.W2 = pinF(p.W2)
	cCtx.B2 = pinF(p.B2)
	cCtx.sampleWeights = pinF(p.SampleWeights)
	cCtx.W3 = pinF(p.W3)
	cCtx.B3 = pinF(p.B3)
	cCtx.subUnit = pinF(p.SubUnit)

	cCtx.gCrossV = pinF(g.GCrossV)
	cCtx.gCrossU = pinF(g.GCrossU)
	cCtx.gCrossB = pinF(g.GCrossB)
	cCtx.gW1 = pinF(g.GW1)
	cCtx.gB1 = pinF(g.GB1)
	cCtx.gW2 = pinF(g.GW2)
	cCtx.gB2 = pinF(g.GB2)
	cCtx.gW3 = pinF(g.GW3)
	cCtx.gB3 = pinF(g.GB3)
	cCtx.gSub = pinF(g.GSub)

	var pSoft *C.float
	if len(allSoftTargets) > 0 {
		pSoft = (*C.float)(unsafe.Pointer(&allSoftTargets[0]))
	}
	C.sv_train_v3_chunk(
		cCtx,
		(*C.int32_t)(unsafe.Pointer(&sampleIdxs[0])),
		C.int32_t(len(sampleIdxs)),
		(*C.float)(unsafe.Pointer(&allX[0])),
		(*C.int32_t)(unsafe.Pointer(&allTargets[0])),
		(*C.uint8_t)(unsafe.Pointer(&allHardNeg[0])),
		pSoft,
	)
}

func (cm *cFastModel) lexicalTables() LexicalTables {
	result := LexicalTables{Weights: cm.ctx.lexicalWeights != nil, Index: cm.ctx.lexicalIndex != nil, Packed: cm.ctx.lexicalPacked != nil,
		VectorWeights: cm.vectorCtx.lexicalWeights != nil, VectorIndex: cm.vectorCtx.lexicalIndex != nil, VectorPacked: cm.vectorCtx.lexicalPacked != nil}
	runtime.KeepAlive(cm)
	return result
}
