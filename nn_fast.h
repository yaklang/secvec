#ifndef SECVEC_NN_FAST_H
#define SECVEC_NN_FAST_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#if defined(__aarch64__) && defined(__ARM_FP16_FORMAT_IEEE)
#define SV_LEXICAL_HALF 1
#else
#define SV_LEXICAL_HALF 0
#endif

// The caller supplies zeroed slab storage. All int8 values (including
// -128) are exactly representable in binary16. Only storage changes.
static inline void sv_pack_lexical(void* rows, uint16_t* index, const int8_t* src,
                                   const uint8_t* used, int classes) {
#if SV_LEXICAL_HALF
    __fp16* dst = (__fp16*)rows;
    int n = 0;
    for (int i = 0; i < 16384; ++i) {
        if (!used[i]) continue;
        index[i] = (uint16_t)(++n);
        for (int j = 0; j < classes; ++j)
            dst[j] = (__fp16)src[i * classes + j];
        dst += 32;
    }
#endif
}

// Inference configuration & parameter pointers for fused single-CGO-call prediction.
typedef struct {
    uint64_t generation;    // Unique immutable slab identity for pooled verdict reuse
    int32_t D;              // 64, 128, or 256
    int32_t numC;           // Number of classes (<= 64 on fast path)
    int32_t totalProtos;    // Total flattened prototypes across all classes
    int32_t protoStride;    // align8(totalProtos) for aligned SIMD loads with zero tail
    int32_t spaceKind;      // 1=Payload, 2=Flow, 3=Wire
    float protoTemp;
    float mlpTemp;
    int32_t logitFusion;
    const int8_t* lexicalWeights; // [16384 * lexicalClasses], bucket-major
    const uint8_t* lexicalUsed;  // optional per-bucket 0/1 mask
    const uint16_t* lexicalIndex; // packed row number + 1, or zero if empty
    const void* lexicalPacked;    // [nonempty rows * 32], binary16 storage
    int32_t lexicalClasses;
    float lexicalScale;
    int32_t dampLexical;
    float neuralWeight;     // 0.78 for v3, 0.72 for v2, 0.0 for proto-only

    const float* featureWeights;  // [D]
    const float* intraWeights;    // [D] dimIntraBlockWeight(d) for exact TierUnitInto parity
    const float* protoColT;       // [D * protoStride] (row d, col p, zero-padded to protoStride)
    const int8_t* protoQ8;        // [totalProtos * D] per-prototype symmetric SQ8
    const float* routeRadius;     // [active masks * routeGroups], cosine of the cap radius
    const float* routeCoarse;     // [active masks * D * routeStride], normalized spherical centers
    const float* routeFine;       // [D * routeGroups * 16], zero-padded FP32 SIMD tiles
    const float* routeSin;
    const float* routeFineNorm;
    const float* routeDeviation;  // L-infinity radius in normalized coordinates
    const float* routeBandRad;    // [active masks * 16 * routeStride], 16-band subspace L2 radii
    const int32_t* routeIDs;
    int32_t routeStride;
    int32_t routeGroups;
    int32_t superCount;
    int32_t superStride;
    const int32_t* superRanges; // three integers per parent: class, first leaf, end leaf
    const float *superCenters, *superCos, *superSin, *superMean, *superDeviation, *superBandRad;
    const float* protoScale;     // [totalProtos]
    const float* protoInvNorm;    // [16 * totalProtos] flattened; mask*totalProtos offset
    const int32_t* classProtoOff; // [numC + 1]
    const uint8_t* dimKind;       // [D]: 0=whitebox, 1=greybox, 2=opaque
    const uint8_t* classTrainedMLP; // [numC]: 1 if class was trained in neural head
    const uint8_t* classIsAttack;   // [numC]: 1 if class is an attack family

    // Head mode: 0 = proto-only, 2 = v2 2-layer ReLU MLP, 3 = v3 DCN-v2 Cross + 2-Layer ResSiLU + Sub-Center Cosine
    int32_t headMode;
    int32_t mlpInDim;
    int32_t mlpOut;

    // v2 MLP pointers (when headMode == 2)
    int32_t v2H;
    const float* v2W1T; // [mlpInDim * v2H]
    const float* v2B1;  // [v2H]
    const float* v2W2T; // [v2H * mlpOut]
    const float* v2B2;  // [mlpOut]

    // v3 Deep Residual Cross + Sub-Center Metric pointers (when headMode == 3)
    int32_t v3Rank;       // Low-rank DCN-v2 cross rank R (e.g. 16)
    int32_t v3RankPad;    // align8(v3Rank)
    int32_t v3H1;         // Hidden layer 1 (e.g. 96)
    int32_t v3H1Pad;      // align8(v3H1)
    int32_t v3H2;         // Hidden layer 2 / metric dim (e.g. 64)
    int32_t v3H2Pad;      // align8(v3H2)
    int32_t v3SubK;       // Sub-centers per class (e.g. 3)
    float v3CosScale;     // Cosine logit scale (e.g. 12.0)
    float v3CosAlpha;     // Weight of cosine metric logits vs linear logits (e.g. 0.35)
    const float* v3CrossV;   // [R * mlpInDim]
    const float* v3CrossVT;  // [mlpInDim * v3RankPad] transposed & zero-padded for SIMD
    const float* v3CrossU;   // [mlpInDim * v3RankPad] zero-padded per row
    const float* v3CrossB;   // [mlpInDim]
    const float* v3W1;       // [H1 * mlpInDim]
    const float* v3W1T;      // [mlpInDim * v3H1Pad] transposed & zero-padded for SIMD
    const float* v3B1;       // [v3H1Pad]
    const float* v3W2;       // [H2 * H1]
    const float* v3W2T;      // [H1 * v3H2Pad] transposed & zero-padded for SIMD
    const float* v3B2;       // [v3H2Pad]
    const float* v3W3;       // [mlpOut * v3H2Pad]
    const float* v3B3;       // [mlpOut]
    const float* v3SubUnit;  // [mlpOut * v3SubK * v3H2Pad] (row-normalized unit sub-centers)

    // Optional Matryoshka Oblivious GBDT residual forest + Neyman-Pearson class bias
    int32_t treeCount;
    int32_t treeDepth;
    int32_t treeClasses;
    int32_t treeClassStride;     // align8(treeClasses) for aligned zero-tail SIMD adds
    const uint16_t* treeFeatIdx; // Full four-tree groups are depth-major; tail trees are row-major.
    const float* treeThresholds; // Full four-tree groups are depth-major; tail trees are row-major.
    const float* treeLeafValues; // [treeCount * (1 << treeDepth) * treeClassStride]
    const float* classBias;      // [align8(mlpOut)] or NULL
} sv_infer_ctx_t;

typedef struct {
    float maxSim;
    int32_t maxProtoClass;
    float metricMaxSim;
    int32_t activeMask;
    int32_t winIdx;
    float winScore;
    float winSim;
    int32_t bestBenignIdx;
    float bestBenignScore;
    float bestBenignSim;
    float atkMass;
    float lexicalAttack;
} sv_infer_out_t;

typedef struct {
    float rawIn[256];
    float outProtoSim[64];
    int32_t outBestProto[64];
    float outProtoProb[64];
    float outMLPProb[64];
    sv_infer_out_t outMeta;
    float dots[1024]; // Small-model AVX2 scratch; larger models use bounded tiles.
    uint64_t benignGeneration;
    float benignInput[256];
    sv_infer_out_t benignVerdict;
    double logProtoProb[64], logMLPProb[64];
} sv_infer_scratch_t;

void sv_nn_init_cpu(void);

void sv_predict_fused(
    const sv_infer_ctx_t* ctx,
    const float* rawIn,      // [D]
    float* outProtoSim,      // [numC]
    int32_t* outBestProto,   // [numC]
    float* outProtoProb,     // [numC]
    float* outMLPProb,       // [mlpOut] (only written if headMode >= 2)
    sv_infer_out_t* outMeta
);

void sv_predict_fused_scratch(
    const sv_infer_ctx_t* ctx,
    sv_infer_scratch_t* sc
);

// Return exhaustive head outputs for the caller's fusion and allowlist policy.
void sv_predict_heads_scratch(const sv_infer_ctx_t* ctx, sv_infer_scratch_t* sc, int logarithmic);

void sv_predict_verdict_scratch(const sv_infer_ctx_t* ctx, sv_infer_scratch_t* sc,
                                const uint8_t* payload, size_t length);

void sv_predict_2x_batch(const sv_infer_ctx_t* ctx, sv_infer_scratch_t* sc,
                         const float* vecs, size_t count, sv_infer_out_t* results,
                         const sv_infer_ctx_t* vectorCtx, const uint8_t* bytes, const size_t* ends);

// A nonzero result asks the caller to resolve a numerical tie on the
// reference heads. For nonempty payloads dots[0:64] then holds the original
// (ungated) lexical projection, valid until the next use of this scratch.
int sv_predict_checked(const sv_infer_ctx_t* ctx, sv_infer_scratch_t* sc,
                       const uint8_t* payload, size_t length);
// Optional caller-owned buffer receives numC unmodified fused scores only
// for a complete head. A negative first entry indicates no complete ranking.
int sv_predict_observed(const sv_infer_ctx_t* ctx, sv_infer_scratch_t* sc,
                        const uint8_t* payload, size_t length, double* observed);
// Process [first,count) through the first tie, returning its index or count.
size_t sv_predict_2x_checked(const sv_infer_ctx_t* ctx, sv_infer_scratch_t* sc,
                             const float* vecs, size_t first, size_t count, sv_infer_out_t* results,
                             const sv_infer_ctx_t* vectorCtx, const uint8_t* bytes, const size_t* ends);

// Forward-only batch logits for fast Teacher ensemble soft-target generation & calibration.
void sv_v3_forward_batch(
    int32_t N,
    int32_t D,
    int32_t R,
    int32_t H1,
    int32_t H2,
    int32_t C,
    int32_t SubK,
    float cosScale,
    float cosAlpha,
    float temperature,
    const float* X,         // [N * D]
    const float* crossV,    // [R * D]
    const float* crossU,    // [D * R]
    const float* crossB,    // [D]
    const float* W1,        // [H1 * D]
    const float* B1,        // [H1]
    const float* W2,        // [H2 * H1]
    const float* B2,        // [H2]
    const float* W3,        // [C * H2]
    const float* B3,        // [C]
    const float* subUnit,   // [C * SubK * H2]
    float* outProbs         // [N * C] (or logits if temperature <= 0)
);

// Training configuration & parameter/gradient pointers for C99 -O3 mini-batch V3 backprop.
typedef struct {
    int32_t D;
    int32_t R;
    int32_t H1;
    int32_t H2;
    int32_t C;
    int32_t SubK;
    float cosScale;
    float cosAlpha;
    float arcMargin;        // Sub-Center ArcFace additive angular margin (e.g. 0.16)
    float logitAdjTau;      // Logit adjustment tau (e.g. 0.30)
    float labelSmooth;
    float focalGamma;
    float hardNegBoost;
    float matWeight;        // Matryoshka prefix loss weight (0 disables)
    float distillAlpha;     // KD soft-target blend weight (0 disables)
    float distillTemp;      // KD temperature (e.g. 2.0)

    const float* sampleWeights; // [N] or NULL for unit weights
    const float* classW;        // [C]
    const float* logPrior;      // [C]
    const uint8_t* isAttack;    // [C]
    const float* confusePenalty; // [C * C] asymmetric confusion repulsion matrix or NULL

    // Parameters (read-only during batch gradient accumulation)
    const float* crossV;
    const float* crossU;
    const float* crossB;
    const float* W1;
    const float* B1;
    const float* W2;
    const float* B2;
    const float* W3;
    const float* B3;
    const float* subUnit;       // Unit-normalized [C * SubK * H2]

    // Gradient accumulators (caller zeroes before batch)
    float* gCrossV;
    float* gCrossU;
    float* gCrossB;
    float* gW1;
    float* gB1;
    float* gW2;
    float* gB2;
    float* gW3;
    float* gB3;
    float* gSub;
} sv_train_v3_ctx_t;

void sv_train_v3_chunk(
    const sv_train_v3_ctx_t* ctx,
    const int32_t* sampleIdxs,  // [count]
    int32_t count,
    const float* allX,          // [N * D]
    const int32_t* allTargets,  // [N]
    const uint8_t* allHardNeg,  // [N]
    const float* allSoftTargets // [N * C] or NULL if no distillation
);

#ifdef __cplusplus
}
#endif

#endif
