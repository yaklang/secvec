#include "nn_fast.h"
#include <math.h>
#include <string.h>

#if defined(__GNUC__) || defined(__clang__)
#define SV_ALWAYS_INLINE static inline __attribute__((always_inline))
#else
#define SV_ALWAYS_INLINE static inline
#endif

#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
#include <immintrin.h>
#define SV_HAVE_X86_RUNTIME_AVX2 1
#define SV_AVX2_INLINE static inline __attribute__((always_inline, target("avx2,fma")))
static int sv_g_has_avx2_fma = -1;
void sv_nn_init_cpu(void) {
    if (__atomic_load_n(&sv_g_has_avx2_fma, __ATOMIC_RELAXED) < 0) {
        __builtin_cpu_init();
        int ok = __builtin_cpu_supports("avx2") && __builtin_cpu_supports("fma");
        __atomic_store_n(&sv_g_has_avx2_fma, ok, __ATOMIC_RELAXED);
    }
}
static inline int sv_cpu_has_avx2_fma(void) {
    int ok = __atomic_load_n(&sv_g_has_avx2_fma, __ATOMIC_RELAXED);
    if (ok >= 0) return ok;
    sv_nn_init_cpu();
    return __atomic_load_n(&sv_g_has_avx2_fma, __ATOMIC_RELAXED);
}
#else
#define SV_HAVE_X86_RUNTIME_AVX2 0
void sv_nn_init_cpu(void) {}
#endif

#if defined(__aarch64__)
#include <arm_neon.h>
#endif

SV_ALWAYS_INLINE float sv_fast_expf(float x) {
    if (x < -80.0f) return 0.0f;
    if (x > 80.0f) x = 80.0f;
    const float inv_ln2 = 1.4426950408889634f;
    float t = x * inv_ln2;
    int32_t k = (int32_t)(t >= 0.0f ? (t + 0.5f) : (t - 0.5f));
    float kf = (float)k;
    float r = (x - kf * 0.693145751953125f) - kf * 1.428606765330187e-6f;
    float poly = 1.0f + r * (1.0f + r * (0.5f + r * (0.16666667f + r * (0.041666668f + 0.0083333338f * r))));
    union {
        float f;
        uint32_t u;
    } p2;
    p2.u = (uint32_t)(k + 127) << 23;
    return poly * p2.f;
}

SV_ALWAYS_INLINE float sv_fast_sigmoidf(float x) {
    if (x >= 0.0f) {
        float e = sv_fast_expf(-x);
        return 1.0f / (1.0f + e);
    }
    float e = sv_fast_expf(x);
    return e / (1.0f + e);
}

SV_ALWAYS_INLINE double sv_fast_logd(double x) {
    if (x <= 1e-30) return -69.07755278982137;
    union {
        double d;
        uint64_t u;
    } v = {x};
    int e = (int)((v.u >> 52) & 0x7ff) - 1023;
    v.u = (v.u & UINT64_C(0x000fffffffffffff)) | UINT64_C(0x3ff0000000000000);
    double m = v.d;
    if (m > 1.4142135623730951) {
        m *= 0.5;
        e++;
    }
    double t = (m - 1.0) / (m + 1.0);
    double t2 = t * t;
    double ln_m = 2.0 * t * (1.0 + t2 * (0.3333333333333333 + t2 * (0.2 + t2 * (0.14285714285714285 + t2 * 0.1111111111111111))));
    return (double)e * 0.6931471805599453 + ln_m;
}

SV_ALWAYS_INLINE double sv_fast_expd(double x) {
    if (x < -80.0) return 0.0;
    if (x > 80.0) x = 80.0;
    double t = x * 1.4426950408889634;
    int64_t k = (int64_t)(t >= 0.0 ? (t + 0.5) : (t - 0.5));
    double kf = (double)k;
    double r = (x - kf * 0.6931471803691238) - kf * 1.9082149292705877e-10;
    double p = 1.0 + r * (1.0 + r * (0.5 + r * (0.16666666666666666 + r * (0.041666666666666664 + r * (0.008333333333333333 + r * (0.001388888888888889 + r * 0.0001984126984126984))))));
    union {
        double d;
        uint64_t u;
    } p2;
    p2.u = (uint64_t)(k + 1023) << 52;
    return p * p2.d;
}

#if defined(__aarch64__)
SV_ALWAYS_INLINE float32x4_t sv_silu4(float32x4_t x) {
    const float32x4_t one = vdupq_n_f32(1);
    float32x4_t z = vmaxq_f32(vnegq_f32(vabsq_f32(x)),vdupq_n_f32(-80));
    int32x4_t k = vcvtaq_s32_f32(vmulq_n_f32(z,1.4426950408889634f));
    float32x4_t kf = vcvtq_f32_s32(k);
    float32x4_t r = vfmsq_n_f32(z,kf,0.693145751953125f);
    r = vfmsq_n_f32(r,kf,1.428606765330187e-6f);
    float32x4_t p = vfmaq_n_f32(vdupq_n_f32(0.041666668f),r,0.0083333338f);
    p = vfmaq_f32(vdupq_n_f32(0.16666667f),p,r);
    p = vfmaq_f32(vdupq_n_f32(0.5f),p,r);
    p = vfmaq_f32(one,p,r);
    p = vfmaq_f32(one,p,r);
    float32x4_t e = vmulq_f32(p,vreinterpretq_f32_s32(vshlq_n_s32(vaddq_s32(k,vdupq_n_s32(127)),23)));
    e = vbslq_f32(vcgtq_f32(vabsq_f32(x),vdupq_n_f32(80)),vdupq_n_f32(0),e);
    float32x4_t num = vbslq_f32(vcgeq_f32(x,vdupq_n_f32(0)),one,e);
    return vmulq_f32(x,vdivq_f32(num,vaddq_f32(one,e)));
}
#endif

SV_ALWAYS_INLINE float sv_dot_f32(const float* __restrict__ a, const float* __restrict__ b, int32_t n) {
#if defined(__aarch64__)
    float32x4_t acc0 = vdupq_n_f32(0.0f);
    float32x4_t acc1 = vdupq_n_f32(0.0f);
    int32_t i = 0;
    for (; i + 7 < n; i += 8) {
        acc0 = vfmaq_f32(acc0, vld1q_f32(a + i), vld1q_f32(b + i));
        acc1 = vfmaq_f32(acc1, vld1q_f32(a + i + 4), vld1q_f32(b + i + 4));
    }
    acc0 = vaddq_f32(acc0, acc1);
    for (; i + 3 < n; i += 4) {
        acc0 = vfmaq_f32(acc0, vld1q_f32(a + i), vld1q_f32(b + i));
    }
    float sum = vaddvq_f32(acc0);
    for (; i < n; i++) {
        sum += a[i] * b[i];
    }
    return sum;
#else
    float s0 = 0.0f, s1 = 0.0f, s2 = 0.0f, s3 = 0.0f;
    int32_t i = 0;
    for (; i + 3 < n; i += 4) {
        s0 += a[i] * b[i];
        s1 += a[i + 1] * b[i + 1];
        s2 += a[i + 2] * b[i + 2];
        s3 += a[i + 3] * b[i + 3];
    }
    float sum = (s0 + s1) + (s2 + s3);
    for (; i < n; i++) {
        sum += a[i] * b[i];
    }
    return sum;
#endif
}

SV_ALWAYS_INLINE void sv_axpy_f32(float* __restrict__ y, float a, const float* __restrict__ x, int32_t n) {
#if defined(__aarch64__)
    float32x4_t va = vdupq_n_f32(a);
    int32_t i = 0;
    for (; i + 7 < n; i += 8) {
        vst1q_f32(y + i, vfmaq_f32(vld1q_f32(y + i), va, vld1q_f32(x + i)));
        vst1q_f32(y + i + 4, vfmaq_f32(vld1q_f32(y + i + 4), va, vld1q_f32(x + i + 4)));
    }
    for (; i + 3 < n; i += 4) {
        vst1q_f32(y + i, vfmaq_f32(vld1q_f32(y + i), va, vld1q_f32(x + i)));
    }
    for (; i < n; i++) {
        y[i] += a * x[i];
    }
#else
    for (int32_t i = 0; i < n; i++) {
        y[i] += a * x[i];
    }
#endif
}

#if SV_HAVE_X86_RUNTIME_AVX2
SV_AVX2_INLINE float sv_hsum_avx2(__m256 v) {
    __m128 hi = _mm256_extractf128_ps(v, 1);
    __m128 lo = _mm256_castps256_ps128(v);
    __m128 s = _mm_add_ps(lo, hi);
    s = _mm_add_ps(s, _mm_movehl_ps(s, s));
    s = _mm_add_ss(s, _mm_shuffle_ps(s, s, 1));
    return _mm_cvtss_f32(s);
}

// Horizontal sum of 4 independent 8-float YMM vectors into a single 4-float XMM vector:
// out = [sum(a0), sum(a1), sum(a2), sum(a3)]
SV_AVX2_INLINE __m128 sv_hsum4_avx2(__m256 a0, __m256 a1, __m256 a2, __m256 a3) {
    __m256 t01 = _mm256_hadd_ps(a0, a1);
    __m256 t23 = _mm256_hadd_ps(a2, a3);
    __m256 t = _mm256_hadd_ps(t01, t23);
    __m128 lo = _mm256_castps256_ps128(t);
    __m128 hi = _mm256_extractf128_ps(t, 1);
    return _mm_add_ps(lo, hi);
}

SV_AVX2_INLINE __m256 sv_fast_exp_avx2(__m256 x) {
    const __m256 lo = _mm256_set1_ps(-80.0f);
    const __m256 hi = _mm256_set1_ps(80.0f);
    x = _mm256_max_ps(lo, _mm256_min_ps(hi, x));
    const __m256 inv_ln2 = _mm256_set1_ps(1.4426950408889634f);
    const __m256 ln2_hi  = _mm256_set1_ps(0.693145751953125f);
    const __m256 ln2_lo  = _mm256_set1_ps(1.428606765330187e-6f);
    __m256 kf = _mm256_round_ps(_mm256_mul_ps(x, inv_ln2), _MM_FROUND_TO_NEAREST_INT | _MM_FROUND_NO_EXC);
    __m256i k = _mm256_cvtps_epi32(kf);
    __m256 r = _mm256_fnmadd_ps(kf, ln2_lo, _mm256_fnmadd_ps(kf, ln2_hi, x));
    __m256 p = _mm256_set1_ps(0.0083333338f);
    p = _mm256_fmadd_ps(p, r, _mm256_set1_ps(0.041666668f));
    p = _mm256_fmadd_ps(p, r, _mm256_set1_ps(0.16666667f));
    p = _mm256_fmadd_ps(p, r, _mm256_set1_ps(0.5f));
    p = _mm256_fmadd_ps(p, r, _mm256_set1_ps(1.0f));
    p = _mm256_fmadd_ps(p, r, _mm256_set1_ps(1.0f));
    __m256i pow2 = _mm256_slli_epi32(_mm256_add_epi32(k, _mm256_set1_epi32(127)), 23);
    return _mm256_mul_ps(p, _mm256_castsi256_ps(pow2));
}

SV_AVX2_INLINE __m256 sv_fast_silu_avx2(__m256 x) {
    __m256 neg = _mm256_sub_ps(_mm256_setzero_ps(), x);
    __m256 e = sv_fast_exp_avx2(neg);
    return _mm256_div_ps(x, _mm256_add_ps(_mm256_set1_ps(1.0f), e));
}

#if defined(SV_ENABLE_AVX2_TILES)
#include "nn_tiles_amd64.h"
#endif

SV_AVX2_INLINE float sv_dot_f32_avx2(const float* __restrict__ a, const float* __restrict__ b, int32_t n) {
    __m256 acc0 = _mm256_setzero_ps();
    __m256 acc1 = _mm256_setzero_ps();
    int32_t i = 0;
    for (; i + 15 < n; i += 16) {
        acc0 = _mm256_fmadd_ps(_mm256_loadu_ps(a + i), _mm256_loadu_ps(b + i), acc0);
        acc1 = _mm256_fmadd_ps(_mm256_loadu_ps(a + i + 8), _mm256_loadu_ps(b + i + 8), acc1);
    }
    acc0 = _mm256_add_ps(acc0, acc1);
    for (; i + 7 < n; i += 8) {
        acc0 = _mm256_fmadd_ps(_mm256_loadu_ps(a + i), _mm256_loadu_ps(b + i), acc0);
    }
    float sum = sv_hsum_avx2(acc0);
    for (; i < n; i++) {
        sum += a[i] * b[i];
    }
    return sum;
}

SV_AVX2_INLINE void sv_axpy_f32_avx2(float* __restrict__ y, float a, const float* __restrict__ x, int32_t n) {
    __m256 va = _mm256_set1_ps(a);
    int32_t i = 0;
    for (; i + 15 < n; i += 16) {
        _mm256_storeu_ps(y + i, _mm256_fmadd_ps(va, _mm256_loadu_ps(x + i), _mm256_loadu_ps(y + i)));
        _mm256_storeu_ps(y + i + 8, _mm256_fmadd_ps(va, _mm256_loadu_ps(x + i + 8), _mm256_loadu_ps(y + i + 8)));
    }
    for (; i + 7 < n; i += 8) {
        _mm256_storeu_ps(y + i, _mm256_fmadd_ps(va, _mm256_loadu_ps(x + i), _mm256_loadu_ps(y + i)));
    }
    for (; i < n; i++) {
        y[i] += a * x[i];
    }
}
#endif

static uint64_t sv_lexical_hash(uint64_t x) {
    x = (x ^ (x >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    x = (x ^ (x >> 27)) * UINT64_C(0x94d049bb133111eb);
    return x ^ (x >> 31);
}

// Same byte folding as lexicalByte in Go. Keeping the full byte range
// avoids locale-dependent case conversion, including for non-ASCII data.
static const uint8_t sv_lexical_bytes[256] = {
      0,   1,   2,   3,   4,   5,   6,   7,   8,  32,  32,  11,  12,  32,  14,  15,
     16,  17,  18,  19,  20,  21,  22,  23,  24,  25,  26,  27,  28,  29,  30,  31,
     32,  33,  34,  35,  36,  37,  38,  39,  40,  41,  42,  43,  44,  45,  46,  47,
     48,  49,  50,  51,  52,  53,  54,  55,  56,  57,  58,  59,  60,  61,  62,  63,
     64,  97,  98,  99, 100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111,
    112, 113, 114, 115, 116, 117, 118, 119, 120, 121, 122,  91,  92,  93,  94,  95,
     96,  97,  98,  99, 100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111,
    112, 113, 114, 115, 116, 117, 118, 119, 120, 121, 122, 123, 124, 125, 126, 127,
    128, 129, 130, 131, 132, 133, 134, 135, 136, 137, 138, 139, 140, 141, 142, 143,
    144, 145, 146, 147, 148, 149, 150, 151, 152, 153, 154, 155, 156, 157, 158, 159,
    160, 161, 162, 163, 164, 165, 166, 167, 168, 169, 170, 171, 172, 173, 174, 175,
    176, 177, 178, 179, 180, 181, 182, 183, 184, 185, 186, 187, 188, 189, 190, 191,
    192, 193, 194, 195, 196, 197, 198, 199, 200, 201, 202, 203, 204, 205, 206, 207,
    208, 209, 210, 211, 212, 213, 214, 215, 216, 217, 218, 219, 220, 221, 222, 223,
    224, 225, 226, 227, 228, 229, 230, 231, 232, 233, 234, 235, 236, 237, 238, 239,
    240, 241, 242, 243, 244, 245, 246, 247, 248, 249, 250, 251, 252, 253, 254, 255,
};

SV_ALWAYS_INLINE uint16_t sv_lexical_key(uint64_t x) {
    uint64_t h = sv_lexical_hash(x);
    return (uint16_t)((h & 16383) | ((h >> 63) << 15));
}

SV_ALWAYS_INLINE void sv_lexical_pair(uint64_t gram, uint16_t* out) {
    out[0] = sv_lexical_key(gram + UINT64_C(0x9e3779b97f4a7c15));
    out[1] = sv_lexical_key(gram + UINT64_C(0xd6e8feb86659fd93));
}

// Slide a five-byte window over the dense prefix and retain the exact
// marker, byte order and signed hashes of the shorter grams.
SV_ALWAYS_INLINE uint64_t sv_lexical_prefix(const uint8_t* p) {
    return ((uint64_t)sv_lexical_bytes[p[0]] << 16) |
           ((uint64_t)sv_lexical_bytes[p[1]] << 8) | sv_lexical_bytes[p[2]];
}

SV_ALWAYS_INLINE void sv_lexical_window(uint64_t window, uint16_t* out) {
    uint64_t x = (UINT64_C(1) << 40) | (window & UINT64_C(0xffffffffff));
    sv_lexical_pair(x >> 16, out);
    sv_lexical_pair(x >> 8, out + 2);
    sv_lexical_pair(x, out + 4);
}

SV_ALWAYS_INLINE int sv_lexical_collect(const uint8_t* p, size_t length, uint16_t* features) {
    if (length < 3)
        return 0;
    uint64_t window = sv_lexical_prefix(p);
    uint16_t* out = features;
    if (length >= 99) {
        for (size_t i = 3; i < 67; i += 2) {
            window = (window << 16) | ((uint64_t)sv_lexical_bytes[p[i]] << 8) |
                     sv_lexical_bytes[p[i + 1]];
            sv_lexical_window(window, out);
            out += 6;
        }
        p += 64;
        length -= 64;
        size_t step = 1 + (length - 3) / 64;
        if (step > 1) {
            // step * 64 > length - 3, so there are at most 64 more samples.
            for (size_t i = 0; i <= length - 3; i += step) {
                if (i)
                    window = sv_lexical_prefix(p + i);
                if (length - i < 5) {
                    uint64_t gram = (UINT64_C(1) << 24) | (window & 0xffffff);
                    sv_lexical_pair(gram, out);
                    out += 2;
                    if (length - i == 4) {
                        sv_lexical_pair((gram << 8) | sv_lexical_bytes[p[i + 3]], out);
                        out += 2;
                    }
                    break;
                }
                sv_lexical_window((window << 16) | ((uint64_t)sv_lexical_bytes[p[i + 3]] << 8) |
                                  sv_lexical_bytes[p[i + 4]], out);
                out += 6;
            }
            return (int)(out - features);
        }
    }
    if (length > 3) {
        window = (window << 8) | sv_lexical_bytes[p[3]];
        for (size_t i = 4; i < length; ++i) {
            window = (window << 8) | sv_lexical_bytes[p[i]];
            sv_lexical_window(window, out);
            out += 6;
        }
        uint64_t gram = (UINT64_C(1) << 32) | (window & UINT64_C(0xffffffff));
        sv_lexical_pair(gram >> 8, out);
        sv_lexical_pair(gram, out + 2);
        out += 4;
    }
    sv_lexical_pair((UINT64_C(1) << 24) | (window & 0xffffff), out);
    return (int)(out - features) + 2;
}

static inline int sv_has_lexical(const sv_infer_ctx_t* ctx) {
#if SV_LEXICAL_HALF
    if (ctx->lexicalIndex) return 1;
#endif
    return ctx->lexicalWeights != NULL;
}

static void sv_lexical_project(const sv_infer_ctx_t* ctx, const uint8_t* bytes, size_t length,
                               float* residual) {
    if (length < 3 || !sv_has_lexical(ctx))
        return;
    uint16_t features[96 * 6];
    int count = sv_lexical_collect(bytes, length, features);
    float scale = ctx->lexicalScale / (float)sqrt((double)count);
    // Normalize with the full feature count. Empty buckets add zero to
    // every class. Compact in order, preserving signs and multiplicities.
#if SV_LEXICAL_HALF
    if (ctx->lexicalIndex) {
        int kept = 0;
        for (int i = 0; i < count; ++i) {
            uint16_t key = features[i], row = ctx->lexicalIndex[key & 16383];
            features[kept] = row | (key & 32768);
            kept += row != 0;
        }
        const __fp16* slots = (const __fp16*)ctx->lexicalPacked;
        float acc[32] = {0};
        for (int i = 0; i < kept; ++i) {
            uint16_t key = features[i];
            const __fp16* row = slots + ((key & 32767) - 1) * 32;
            float sign = (key & 32768) ? -scale : scale;
            for (int j = 0; j < 32; ++j)
                acc[j] += sign * (float)row[j];
        }
        memcpy(residual, acc, (size_t)ctx->lexicalClasses * sizeof(float));
        return;
    }
#endif
    if (ctx->lexicalUsed) {
        int kept = 0;
        for (int i = 0; i < count; i++) {
            uint16_t key = features[i];
            features[kept] = key;
            kept += ctx->lexicalUsed[key & 16383];
        }
        count = kept;
    }
    int cols = ctx->lexicalClasses < ctx->mlpOut ? ctx->lexicalClasses : ctx->mlpOut;
    // Two fixed-width blocks let the compiler keep the accumulators in
    // registers. Anchor the second at the end of the row so neither load
    // crosses it. Overlapping columns receive the same sequence of FP32
    // operations in both blocks. Store each result, never sum the overlap.
    if (cols > 16 && cols <= 32) {
#if SV_HAVE_X86_RUNTIME_AVX2 && defined(SV_ENABLE_AVX2_TILES)
        if (sv_cpu_has_avx2_fma()) {
            sv_lexical_tile(residual, ctx->lexicalWeights, ctx->lexicalClasses,
                            features, count, scale, cols);
            return;
        }
#endif
        float left[16] = {0}, right[16] = {0};
        const int tail = cols - 16;
        for (int i = 0; i < count; i++) {
            const int8_t* row = ctx->lexicalWeights + (features[i] & 16383) * ctx->lexicalClasses;
            float sign = (features[i] & 32768) ? -scale : scale;
            for (int c = 0; c < 16; c++)
                left[c] += sign * (float)row[c];
            for (int c = 0; c < 16; c++)
                right[c] += sign * (float)row[tail + c];
        }
        memcpy(residual, left, sizeof(left));
        memcpy(residual + tail, right, sizeof(right));
        return;
    }
    for (int i = 0; i < count; i++) {
        const int8_t* row = ctx->lexicalWeights + (features[i] & 16383) * ctx->lexicalClasses;
        float sign = (features[i] & 32768) ? -scale : scale;
        for (int c = 0; c < cols; c++)
            residual[c] += sign * (float)row[c];
    }
}

SV_ALWAYS_INLINE void sv_gate_features(const sv_infer_ctx_t* ctx, const float* raw, float* prim,
                                       float* supp, float* codeSupp) {
    *prim = *supp = *codeSupp = 0;
    for (int d = 0; d < ctx->D; d++) {
        if ((d >= 24 && d <= 39) || d == 61 || (d >= 64 && d <= 75) || (d >= 82 && d <= 87))
            *prim = fmaxf(*prim, raw[d]);
        if (d == 60 || d == 62 || (d >= 77 && d <= 79)) {
            *supp = fmaxf(*supp, raw[d]);
            *codeSupp = fmaxf(*codeSupp, raw[d]);
        } else if (d == 76 || d == 80 || d == 81) {
            *supp = fmaxf(*supp, raw[d]);
        }
    }
}

SV_ALWAYS_INLINE float sv_prefix_scale(const sv_infer_ctx_t* ctx, float prim) {
    if (!ctx->dampLexical || ctx->D != 64)
        return 1;
    return prim < .35f ? .08f : .18f;
}

SV_ALWAYS_INLINE float sv_positive_gain(const sv_infer_ctx_t* ctx, float prim, float codeSupp) {
    if (!ctx->dampLexical)
        return 1;
    float gain = 1 - fminf(1, fmaxf(0, (codeSupp - .45f) / .40f));
    return gain * sv_prefix_scale(ctx, prim);
}

typedef enum { SV_FULL_VERDICT, SV_FAST_VERDICT, SV_HEADS_ONLY } sv_infer_mode;
enum { SV_RETRY_FULL, SV_DECIDED, SV_NEAR_TIE };

// Two probabilities may each differ by the 1e-5 backend tolerance.
// Only compare the best benign classes if a payload veto can select them.
// Keep in sync with nearHeadTie and Model.preferBenign.
#define SV_HEAD_GAP 2e-5

SV_ALWAYS_INLINE int sv_finalize_verdict(const float* raw, const sv_infer_ctx_t* __restrict__ ctx,
                                         const float* __restrict__ outProtoSim,
                                         const float* __restrict__ outProtoProb,
                                         const float* __restrict__ outMLPProb, float maxSim,
                                         int32_t maxProtoClass, float metricMaxSim, int32_t activeMask,
                                         sv_infer_out_t* __restrict__ outMeta, const float* residual,
                                         uint64_t omitted, const float* highProb, sv_infer_mode mode, double* observed) {
    outMeta->lexicalAttack = 0;
    outMeta->maxSim = maxSim;
    outMeta->maxProtoClass = maxProtoClass;
    outMeta->metricMaxSim = metricMaxSim;
    outMeta->activeMask = activeMask;
    if (mode == SV_HEADS_ONLY)
        return SV_DECIDED;

    const int32_t numC = ctx->numC;
    const int32_t mlpOut = (ctx->headMode >= 2 && ctx->mlpOut > 0) ? ctx->mlpOut : 0;
    const uint8_t* __restrict__ clsTr = ctx->classTrainedMLP;
    const uint8_t* __restrict__ clsAtk = ctx->classIsAttack;
    double finalScore[64], growth[64], uncertainty = 0;

    if (ctx->logitFusion && mlpOut > 0) {
        float prim, supp, codeSupp;
        sv_gate_features(ctx, raw, &prim, &supp, &codeSupp);
        double gate = 0.5 + 0.45 / (1.0 + sv_fast_expd(-2.0 * (double)(prim + supp - maxSim)));
        double high = -INFINITY, total = 0;
        for (int c = 0; c < numC; c++) {
            double v = sv_fast_logd((double)outProtoProb[c]);
            if (c < mlpOut && clsTr[c]) {
                float delta = residual ? residual[c] : 0;
                if (delta > 0 && clsAtk[c]) {
                    delta *= sv_positive_gain(ctx, prim, codeSupp);
                    outMeta->lexicalAttack = fmaxf(outMeta->lexicalAttack, delta);
                } else {
                    delta *= sv_prefix_scale(ctx, prim);
                }
                v = (1.0 - gate) * v + gate * (sv_fast_logd((double)outMLPProb[c]) + (double)delta);
            }
            if ((omitted >> c) & 1) {
                double pRatio = ((double)highProb[c] * (double)outProtoProb[maxProtoClass]) /
                                fmax(1e-30, (double)outProtoProb[c] * (double)highProb[maxProtoClass]);
                growth[c] = sv_fast_expd((1.0 - gate) * fmax(0.0, sv_fast_logd(fmax(1.0, pRatio))) + 3e-7) - 1.0;
            }
            finalScore[c] = v;
            high = fmax(high, v);
        }
        for (int c = 0; c < numC; c++) {
            finalScore[c] = sv_fast_expd(finalScore[c] - high);
            total += finalScore[c];
            if ((omitted >> c) & 1)
                uncertainty += finalScore[c] * fmax(0.0, growth[c]);
        }
        uncertainty = uncertainty / total + 2e-7;
        for (int c = 0; c < numC; c++)
            finalScore[c] /= total;
        if (maxProtoClass >= 0 && maxProtoClass < numC && !(maxProtoClass < mlpOut && clsTr != NULL && clsTr[maxProtoClass]) && outProtoSim[maxProtoClass] >= 0.78f) {
            double inc = (double)outProtoSim[maxProtoClass];
            if (inc > finalScore[maxProtoClass]) {
                double tot = 1.0 + (inc - finalScore[maxProtoClass]);
                finalScore[maxProtoClass] = inc;
                for (int c = 0; c < numC; c++)
                    finalScore[c] /= tot;
            }
        }
    } else if (mlpOut > 0 && clsTr != NULL) {
        double nw = (double)ctx->neuralWeight;
        double pw = 1.0 - nw;
        double total = 0.0;
        double pDenomRatio = omitted
            ? (double)outProtoProb[maxProtoClass] / fmax(1e-30, (double)highProb[maxProtoClass])
            : 1.0;
        for (int32_t c = 0; c < numC; c++) {
            double sc;
            if (c < mlpOut && clsTr[c]) {
                sc = nw * (double)outMLPProb[c] + pw * (double)outProtoProb[c];
                if ((omitted >> c) & 1)
                    uncertainty += pw * fmax(0.0, (double)highProb[c] * pDenomRatio - (double)outProtoProb[c]);
            } else {
                sc = (double)outProtoProb[c];
                if (c == maxProtoClass && outProtoSim[c] >= 0.78f) {
                    double ps = (double)outProtoSim[c];
                    if (ps > sc) sc = ps;
                }
            }
            finalScore[c] = sc;
            total += sc;
        }
        if (total > 0.0) {
            double invTot = 1.0 / total;
            if (omitted)
                uncertainty = (uncertainty + pw * fmax(0.0, pDenomRatio - 1.0)) * invTot + 2e-7;
            for (int32_t c = 0; c < numC; c++) {
                finalScore[c] *= invTot;
            }
        }
    } else {
        for (int32_t c = 0; c < numC; c++) {
            finalScore[c] = (double)outProtoProb[c];
        }
    }

    int32_t winIdx = 0;
    double winScore = -1.0, runner = -2.0;
    int32_t bestBenignIdx = -1;
    double bestBenignScore = -1.0, benignRunner = -2.0;
    double atkMass = 0.0;
    for (int32_t c = 0; c < numC; c++) {
        double sc = finalScore[c];
        if (sc > winScore) {
            runner = winScore;
            winScore = sc;
            winIdx = c;
        } else if (sc > runner) {
            runner = sc;
        }
        if (clsAtk != NULL && clsAtk[c]) {
            atkMass += sc;
        } else {
            if (sc > bestBenignScore) {
                benignRunner = bestBenignScore;
                bestBenignScore = sc;
                bestBenignIdx = c;
            } else if (sc > benignRunner) {
                benignRunner = sc;
            }
        }
    }
    outMeta->winIdx = winIdx;
    outMeta->winScore = (float)winScore;
    outMeta->winSim = outProtoSim[winIdx];
    outMeta->bestBenignIdx = bestBenignIdx;
    outMeta->bestBenignScore = bestBenignIdx >= 0 ? (float)bestBenignScore : 0.0f;
    outMeta->bestBenignSim = bestBenignIdx >= 0 ? outProtoSim[bestBenignIdx] : 0.0f;
    outMeta->atkMass = (float)atkMass;
    if (omitted && uncertainty > 0) {
        // Bound omitted tail uncertainty below the 1e-5 parity contract
        // and certify the winning indices and attack-mass comparison.
        double e = uncertainty + 1e-12;
        if (e > 7.5e-6)
            return SV_RETRY_FULL;
        double atkLo = atkMass / (1.0 + e) - e;
        double atkHi = (atkMass + e) / fmax(1e-9, 1.0 - e) + e;
        if ((atkLo < 0.5 && atkHi >= 0.5) || (atkLo <= 0.5 && atkHi > 0.5))
            return SV_RETRY_FULL;
        for (int c = 0; c < numC; c++) {
            double pad = ((omitted >> c) & 1) ? e : 1e-12;
            if ((c != winIdx && finalScore[c] + pad >= winScore - e) ||
                (clsAtk != NULL && !clsAtk[c] && c != bestBenignIdx && finalScore[c] + pad >= bestBenignScore - e))
                return SV_RETRY_FULL;
        }
    }
    if (winScore - runner <= SV_HEAD_GAP ||
        (ctx->spaceKind == 1 && winIdx != bestBenignIdx && atkMass <= 0.78 + SV_HEAD_GAP &&
         bestBenignScore - benignRunner <= SV_HEAD_GAP))
        return SV_NEAR_TIE;
    // Tail pruning certifies the winner, not the order of lower ranks.
    if (observed != NULL && !omitted)
        memcpy(observed, finalScore, (size_t)numC * sizeof(*observed));
    return SV_DECIDED;
}

SV_ALWAYS_INLINE void sv_tier_unit(
    float* __restrict__ dst,
    const float* __restrict__ src,
    const float* __restrict__ intraW,
    int32_t D
) {
    for (int32_t base = 0; base + 64 <= D; base += 64) {
        double sq = 0.0;
        for (int32_t off = 0; off < 64; off++) {
            float val = src[base + off] * intraW[base + off];
            dst[base + off] = val;
            sq += (double)val * (double)val;
        }
        if (sq > 1e-12) {
            float inv = (float)(1.0 / sqrt(sq));
            for (int32_t off = 0; off < 64; off++) {
                dst[base + off] *= inv;
            }
        } else {
            for (int32_t off = 0; off < 64; off++) {
                dst[base + off] = 0.0f;
            }
        }
    }
}

SV_ALWAYS_INLINE void sv_prepare_mlp_input(
    float* __restrict__ dst,
    const float* __restrict__ raw,
    const float* __restrict__ unit,
    const uint8_t* __restrict__ dimKind,
    int32_t D,
    int32_t spaceKind
) {
    if (spaceKind == 2) { // SpaceFlow
        for (int32_t i = 0; i < D; i++) {
            if (i >= 88 && i <= 119) {
                dst[i] = raw[i] * 1.40f;
            } else if ((i >= 24 && i <= 39) || (i >= 60 && i <= 87)) {
                dst[i] = raw[i];
            } else if (i < 24) {
                dst[i] = raw[i] * 0.40f;
            } else {
                dst[i] = unit[i] * 0.15f;
            }
        }
    } else if (spaceKind == 3) { // SpaceWire
        for (int32_t i = 0; i < D; i++) {
            if (i >= 128 && i <= 183) {
                dst[i] = raw[i] * 1.35f;
            } else if (dimKind[i] == 0) {
                dst[i] = raw[i] * 0.80f;
            } else if (i >= 184 && i <= 191) {
                dst[i] = unit[i] * 0.85f;
            } else {
                dst[i] = unit[i] * 0.25f;
            }
        }
    } else { // SpacePayload
        int32_t lim = D < 88 ? D : 88;
        for (int32_t i = 0; i < lim; i++) {
            uint8_t k = dimKind[i];
            if (k == 0) {
                dst[i] = raw[i];
            } else if (k == 1) {
                dst[i] = unit[i] * 0.90f;
            } else {
                dst[i] = 0.0f;
            }
        }
        if (D > lim) {
            memset(dst + lim, 0, (size_t)(D - lim) * sizeof(float));
        }
    }
}

SV_ALWAYS_INLINE void sv_tree_v3_add_logits(
    const sv_infer_ctx_t* __restrict__ ctx,
    const float* __restrict__ x,
    int32_t usableD,
    int32_t mlpOut,
    float* __restrict__ logits
) {
    if (ctx->classBias != NULL) {
        const float* __restrict__ cb = ctx->classBias;
        for (int32_t c = 0; c < mlpOut; c++) {
            logits[c] += cb[c];
        }
    }
    int32_t numTrees = ctx->treeCount;
    int32_t depth = ctx->treeDepth;
    int32_t treeC = ctx->treeClasses;
    int32_t stride = ctx->treeClassStride > 0 ? ctx->treeClassStride : treeC;
    if (numTrees <= 0 || depth <= 0 || depth > 10 || treeC <= 0 ||
        ctx->treeFeatIdx == NULL || ctx->treeThresholds == NULL || ctx->treeLeafValues == NULL) {
        return;
    }
    int32_t outC = mlpOut < treeC ? mlpOut : treeC;
    uint32_t numLeaves = 1u << (uint32_t)depth;
    const uint16_t* __restrict__ featBase = ctx->treeFeatIdx;
    const float* __restrict__ thrBase = ctx->treeThresholds;
    const float* __restrict__ leafBase = ctx->treeLeafValues;

#if defined(__aarch64__)
    if (outC > 24 && outC <= 32 && stride >= outC && depth == 5 && numTrees % 4 == 0 &&
        usableD > 0 && usableD <= UINT16_MAX) {
        // Two possibly overlapping blocks stay entirely within outC. In
        // particular, a narrower tree must not clobber the extra MLP logits.
        int tail = outC - 16;
        float32x4_t lo[4], hi[4];
        for (int j = 0; j < 4; ++j) {
            lo[j] = vld1q_f32(logits + 4*j);
            hi[j] = vld1q_f32(logits + tail + 4*j);
        }
        for (int t = 0; t < numTrees; t += 4) {
            uint32x4_t leaf = vdupq_n_u32(0);
            for (int l = 0; l < 5; ++l) {
                size_t k = (size_t)t * 5 + 4*l;
                uint16x4_t f = vld1_u16(featBase + k);
                uint16x4_t valid = vclt_u16(f, vdup_n_u16((uint16_t)usableD));
                // Missing features must go left even for negative thresholds.
                uint16x4_t safe = vand_u16(f, valid);
                float32x4_t values = {x[vget_lane_u16(safe, 0)], x[vget_lane_u16(safe, 1)],
                                      x[vget_lane_u16(safe, 2)], x[vget_lane_u16(safe, 3)]};
                uint32x4_t mask = vreinterpretq_u32_s32(vmovl_s16(vreinterpret_s16_u16(valid)));
                uint32x4_t gt = vandq_u32(mask, vcgtq_f32(values, vld1q_f32(thrBase + k)));
                // True comparison lanes are all ones, so subtract to append a one.
                leaf = vsubq_u32(vshlq_n_u32(leaf, 1), gt);
            }
            uint32_t route[4];
            vst1q_u32(route, leaf);
            // Keep additions in tree order, including for overlapping lanes.
            for (int lane = 0; lane < 4; ++lane) {
                const float* r = leafBase + ((size_t)(t + lane) * 32 + route[lane]) * stride;
                for (int j = 0; j < 4; ++j) {
                    lo[j] = vaddq_f32(lo[j], vld1q_f32(r + 4*j));
                    hi[j] = vaddq_f32(hi[j], vld1q_f32(r + tail + 4*j));
                }
            }
        }
        for (int j = 0; j < 4; ++j) {
            vst1q_f32(logits + 4*j, lo[j]);
            vst1q_f32(logits + tail + 4*j, hi[j]);
        }
        return;
    }
#endif

    int32_t t = 0;
    for (; t + 3 < numTrees; t += 4) {
        uint32_t leaf[4] = {0};
        for (int32_t l = 0; l < depth; l++) {
            size_t off = (size_t)t * depth + l * 4;
            for (int lane = 0; lane < 4; lane++) {
                uint32_t f = featBase[off + lane];
                leaf[lane] = (leaf[lane] << 1) | (f < (uint32_t)usableD && x[f] > thrBase[off + lane]);
            }
        }
        const float* rows[4];
        for (int lane = 0; lane < 4; lane++) {
            rows[lane] = leafBase + ((size_t)(t + lane) * numLeaves + leaf[lane]) * stride;
        }
        for (int c = 0; c < outC; c++) {
            logits[c] = (((logits[c] + rows[0][c]) + rows[1][c]) + rows[2][c]) + rows[3][c];
        }
    }
    for (; t < numTrees; t++) {
        uint32_t leaf = 0u;
        const uint16_t* __restrict__ fPtr = featBase + (size_t)t * (size_t)depth;
        const float* __restrict__ thPtr = thrBase + (size_t)t * (size_t)depth;
        for (int32_t l = 0; l < depth; l++) {
            uint32_t f = (uint32_t)fPtr[l];
            uint32_t bit = (f < (uint32_t)usableD) ? (uint32_t)(x[f] > thPtr[l]) : 0u;
            leaf = (leaf << 1u) | bit;
        }
        const float* __restrict__ lv = leafBase + ((size_t)t * (size_t)numLeaves + (size_t)leaf) * (size_t)stride;
        sv_axpy_f32(logits, 1.0f, lv, outC);
    }
}

// Specialize common ARM64 widths at the call sites. Constant loop
// bounds keep the sparse accumulators in registers and let the dot
// products unroll without changing the sequence of additions.
SV_ALWAYS_INLINE void sv_v3_cross_columns(
    float* __restrict__ zc, const float* __restrict__ crossVT, int32_t R, int32_t RPad,
    const int32_t* nzIdx, const float* nzVal, int32_t nz
) {
    memset(zc, 0, (size_t)R * sizeof(float));
    for (int32_t k = 0; k < nz; k++) {
        float xk = nzVal[k];
        const float* __restrict__ col = crossVT + (size_t)nzIdx[k] * (size_t)RPad;
        for (int32_t r = 0; r < R; r++) {
            zc[r] += xk * col[r];
        }
    }
}

SV_ALWAYS_INLINE float sv_v3_logits(
    int32_t H2, int32_t H2Pad, int32_t C, int32_t SubK, float cosAlpha,
    float linW, float cosW, const float* W3, const float* B3, const float* subUnit,
    const float* h2, const float* ehat, float* outLogits
) {
    float bestMetricSim = -1.0f;

    for (int32_t c = 0; c < C; c++) {
        const float* __restrict__ wRow = W3 + (size_t)c * (size_t)H2Pad;
        float lin = B3[c] + sv_dot_f32(wRow, h2, H2);
        float bestCos = -1.0f;
        if (SubK > 0 && subUnit != NULL && cosAlpha > 0.0f) {
            const float* __restrict__ subBase = subUnit + (size_t)c * (size_t)SubK * (size_t)H2Pad;
            for (int32_t k = 0; k < SubK; k++) {
                const float* __restrict__ sk = subBase + (size_t)k * (size_t)H2Pad;
                float dot = sv_dot_f32(sk, ehat, H2);
                if (dot > bestCos) {
                    bestCos = dot;
                }
            }
            if (bestCos > bestMetricSim) {
                bestMetricSim = bestCos;
            }
            outLogits[c] = linW * lin + cosW * bestCos;
        } else {
            outLogits[c] = lin;
        }
    }
    return bestMetricSim;
}

SV_ALWAYS_INLINE float sv_v3_forward_single(
    const float* __restrict__ x,
    int32_t D,
    int32_t usableD,
    int32_t R,
    int32_t RPad,
    int32_t H1,
    int32_t H1Pad,
    int32_t H2,
    int32_t H2Pad,
    int32_t C,
    int32_t SubK,
    float cosScale,
    float cosAlpha,
    const float* __restrict__ crossV,
    const float* __restrict__ crossVT,
    const float* __restrict__ crossU,
    const float* __restrict__ crossB,
    const float* __restrict__ W1,
    const float* __restrict__ W1T,
    const float* __restrict__ B1,
    const float* __restrict__ W2,
    const float* __restrict__ W2T,
    const float* __restrict__ B2,
    const float* __restrict__ W3,
    const float* __restrict__ B3,
    const float* __restrict__ subUnit,
    float* __restrict__ outLogits
) {
    int32_t nzIdx[256];
    float nzVal[256];
    int32_t nz = 0;
    for (int32_t d = 0; d < usableD; d++) {
        float v = x[d];
        if (v != 0.0f) {
            nzIdx[nz] = d;
            nzVal[nz] = v;
            nz++;
        }
    }

    // 1. Low-Rank DCN-v2 Cross Layer (sparse over non-zero coordinates)
    float xcNZ[256];
    if (R > 0 && crossU != NULL && crossB != NULL && (crossVT != NULL || crossV != NULL)) {
        float zc[32];
        if (crossVT != NULL) {
#if defined(__aarch64__)
            if (R == 16 && RPad == 16) {
                sv_v3_cross_columns(zc, crossVT, 16, 16, nzIdx, nzVal, nz);
            } else
#endif
            {
                sv_v3_cross_columns(zc, crossVT, R, RPad, nzIdx, nzVal, nz);
            }
        } else {
            for (int32_t r = 0; r < R; r++) {
                const float* __restrict__ vr = crossV + (size_t)r * (size_t)D;
                float acc = 0.0f;
                for (int32_t k = 0; k < nz; k++) {
                    acc += vr[nzIdx[k]] * nzVal[k];
                }
                zc[r] = acc;
            }
        }
        for (int32_t k = 0; k < nz; k++) {
            int32_t d = nzIdx[k];
            const float* __restrict__ ud = crossU + (size_t)d * (size_t)RPad;
#if defined(__aarch64__)
            float u = crossB[d] + (R == 16 ? sv_dot_f32(ud, zc, 16) : sv_dot_f32(ud, zc, R));
#else
            float u = crossB[d] + sv_dot_f32(ud, zc, R);
#endif
            xcNZ[k] = nzVal[k] * (1.0f + u);
        }
    } else {
        for (int32_t k = 0; k < nz; k++) {
            xcNZ[k] = nzVal[k];
        }
    }

    // 2. Layer 1: SiLU(W1 * x_cross + B1)
    float h1[192];
    if (W1T != NULL) {
#if defined(__aarch64__)
        // Two 48-output tiles keep the partial sums live across sparse
        // input rows. Use the same FMA order as sv_axpy_f32.
        if (H1 == 96 && H1Pad == 96) {
            for (int tile = 0; tile < 96; tile += 48) {
                float32x4_t acc[12];
                for (int v = 0; v < 12; v++) acc[v] = vld1q_f32(B1 + tile + 4*v);
                for (int k = 0; k < nz; k++) {
                    const float* row = W1T + nzIdx[k] * 96 + tile;
                    for (int v = 0; v < 12; v++) acc[v] = vfmaq_n_f32(acc[v], vld1q_f32(row + 4*v), xcNZ[k]);
                }
                for (int v = 0; v < 12; v++) vst1q_f32(h1 + tile + 4*v, acc[v]);
            }
        } else
#endif
        {
            memcpy(h1, B1, (size_t)H1 * sizeof(float));
            for (int32_t k = 0; k < nz; k++) {
                sv_axpy_f32(h1, xcNZ[k], W1T + (size_t)nzIdx[k] * (size_t)H1Pad, H1);
            }
        }
        int32_t h = 0;
#if defined(__aarch64__)
        for (; h + 3 < H1; h += 4) vst1q_f32(h1+h,sv_silu4(vld1q_f32(h1+h)));
#endif
        for (; h < H1; h++) {
            float acc = h1[h];
            h1[h] = acc * sv_fast_sigmoidf(acc);
        }
    } else {
        for (int32_t h = 0; h < H1; h++) {
            const float* __restrict__ row = W1 + (size_t)h * (size_t)D;
            float acc = B1[h];
            for (int32_t k = 0; k < nz; k++) {
                acc += row[nzIdx[k]] * xcNZ[k];
            }
            h1[h] = acc * sv_fast_sigmoidf(acc);
        }
    }

    // 3. Layer 2: SiLU(W2 * h1 + B2) + Residual Skip from h1[0..H2)
    float h2[128];
    float normSq = 1e-8f;
    if (W2T != NULL) {
        // Keep the dense 64-output projection in registers through the input loop.
#if defined(__aarch64__)
        if (H2 == 64 && H2Pad == 64) {
            float32x4_t acc[16];
            for (int v = 0; v < 16; v++) acc[v] = vld1q_f32(B2 + 4*v);
            for (int h = 0; h < H1; h++) {
                const float* row = W2T + h * 64;
                for (int v = 0; v < 16; v++) acc[v] = vfmaq_n_f32(acc[v], vld1q_f32(row + 4*v), h1[h]);
            }
            for (int v = 0; v < 16; v++) vst1q_f32(h2 + 4*v, acc[v]);
        } else
#endif
        {
            memcpy(h2, B2, (size_t)H2 * sizeof(float));
            for (int32_t h = 0; h < H1; h++) {
                sv_axpy_f32(h2, h1[h], W2T + (size_t)h * (size_t)H2Pad, H2);
            }
        }
        int32_t j = 0;
#if defined(__aarch64__)
        for (; j + 3 < H2 && j + 3 < H1; j += 4) {
            float32x4_t v = vaddq_f32(sv_silu4(vld1q_f32(h2+j)),vld1q_f32(h1+j));
            vst1q_f32(h2+j,v);
            normSq += vaddvq_f32(vmulq_f32(v,v));
        }
#endif
        for (; j < H2; j++) {
            float acc = h2[j];
            float v = acc * sv_fast_sigmoidf(acc);
            if (j < H1) {
                v += h1[j];
            }
            h2[j] = v;
            normSq += v * v;
        }
    } else {
        for (int32_t j = 0; j < H2; j++) {
            const float* __restrict__ row = W2 + (size_t)j * (size_t)H1;
            float acc = B2[j] + sv_dot_f32(row, h1, H1);
            float v = acc * sv_fast_sigmoidf(acc);
            if (j < H1) {
                v += h1[j];
            }
            h2[j] = v;
            normSq += v * v;
        }
    }

    // 4. Dual Linear + Sub-Center Cosine Metric Head
    float invNorm = 1.0f / sqrtf(normSq);
    float ehat[128];
    for (int32_t j = 0; j < H2; j++) {
        ehat[j] = h2[j] * invNorm;
    }

    float linW = 1.0f - cosAlpha;
    float cosW = cosAlpha * cosScale;
#if defined(__aarch64__)
    if (H2 == 64 && H2Pad == 64 && SubK == 3) {
        return sv_v3_logits(64, 64, C, 3, cosAlpha, linW, cosW, W3, B3, subUnit, h2, ehat, outLogits);
    }
#endif
    return sv_v3_logits(H2, H2Pad, C, SubK, cosAlpha, linW, cosW, W3, B3, subUnit, h2, ehat, outLogits);
}

// All dimensions are multiples of 64. Accumulate signed products in int32
// (even 256 * 127^2 fits). Widen before summing to avoid int16 saturation.
#if SV_HAVE_X86_RUNTIME_AVX2
static __attribute__((target("avx2,fma"))) int sv_dot_sq8_avx2(const int8_t* a, const int8_t* b, int n) {
    __m256i acc = _mm256_setzero_si256();
    for (int i = 0; i < n; i += 16) {
        __m256i x = _mm256_cvtepi8_epi16(_mm_loadu_si128((const __m128i*)(a+i)));
        __m256i y = _mm256_cvtepi8_epi16(_mm_loadu_si128((const __m128i*)(b+i)));
        acc = _mm256_add_epi32(acc, _mm256_madd_epi16(x,y));
    }
    __m128i s = _mm_add_epi32(_mm256_castsi256_si128(acc), _mm256_extracti128_si256(acc,1));
    s = _mm_hadd_epi32(s,s);
    return _mm_cvtsi128_si32(_mm_hadd_epi32(s,s));
}
#endif

SV_ALWAYS_INLINE int sv_dot_sq8(const int8_t* a, const int8_t* b, int n) {
#if defined(__aarch64__)
    int32x4_t acc = vdupq_n_s32(0);
    for (int i = 0; i < n; i += 16) {
        int8x16_t x = vld1q_s8(a+i), y = vld1q_s8(b+i);
#if defined(__ARM_FEATURE_DOTPROD)
        acc = vdotq_s32(acc, x, y);
#else
        acc = vpadalq_s16(acc, vmull_s8(vget_low_s8(x),vget_low_s8(y)));
        acc = vpadalq_s16(acc, vmull_high_s8(x,y));
#endif
    }
    return vaddvq_s32(acc);
#else
#if SV_HAVE_X86_RUNTIME_AVX2
    if (sv_cpu_has_avx2_fma()) return sv_dot_sq8_avx2(a,b,n);
#endif
    int acc = 0;
    for (int i = 0; i < n; i++) acc += (int)a[i] * b[i];
    return acc;
#endif
}

static double sv_quantize_query(const int* idx, const float* val, int nz, int8_t* q, double* bound) {
    double peak = 0, sum = 0, residual = 0;
    for (int k = 0; k < nz; k++) {
        double a = fabs((double)val[k]);
        peak = fmax(peak, a);
        sum += a;
    }
    double step = peak / 127.0;
    if (step > 0 && isfinite(step)) {
        for (int k = 0; k < nz; k++) {
            int v = (int)round(val[k] / step);
            q[idx[k]] = (int8_t)v;
            residual += fabs(val[k] - v * step);
        }
    }
    *bound = sum * 0.504 + residual * 127;
    return step;
}

SV_ALWAYS_INLINE float sv_cap_upper(float s, float radiusCos, float radiusSin) {
    if (radiusCos < -1)
        return INFINITY;
    s = fminf(1.0f, fmaxf(-1.0f, s + 4e-5f));
    if (s >= radiusCos)
        return 1.00005f;
    return s * radiusCos + sqrtf(fmaxf(0, 1 - s * s)) * radiusSin + 5e-5f;
}

SV_ALWAYS_INLINE void sv_sphere_leaf(const sv_infer_ctx_t* ctx, int group, int n, int base, const int* idx,
                                     const float* val, int nz, float invDA, const float* norms, const int8_t* q,
                                     double step, double bound, float* best, int32_t* winner) {
    const int TILE = 16;
    size_t pitch = (size_t)ctx->routeGroups * TILE;
    const float* block = ctx->routeFine + (size_t)group * TILE;
    const int32_t* ids = ctx->routeIDs + (size_t)group * TILE;
    float dots[16] = {0};
    if (!q) {
        for (int k = 0; k < nz; k++)
            sv_axpy_f32(dots, val[k], block + (size_t)idx[k] * pitch, 16);
    }
    for (int j = 0; j < n; j++) {
        int p = ids[j];
        if (q) {
            double scale = ctx->protoScale[p];
            if (scale >= 1e-36 && isfinite(step)) {
                int dot = sv_dot_sq8(q, ctx->protoQ8 + (size_t)p * ctx->D, ctx->D);
                double upper = (dot * step + bound) * scale * invDA * norms[j];
                if (upper < *best)
                    continue;
            }
            for (int k = 0; k < nz; k++)
                dots[j] = fmaf(val[k], block[(size_t)idx[k] * pitch + j], dots[j]);
        }
        float sim = dots[j] * invDA * norms[j];
        if (sim > *best || (sim == *best && p - base < *winner)) {
            *best = sim;
            *winner = p - base;
        }
    }
}

typedef struct {
    int group, cls, n;
} sv_route_leaf;

#if SV_HAVE_X86_RUNTIME_AVX2
static __attribute__((target("avx2,fma"))) int sv_score_four_avx2(const sv_infer_ctx_t* ctx,
                                                                  const sv_route_leaf* leaves, int count,
                                                                  const int* idx, const float* val, int nz,
                                                                  float invDA, const float* norms,
                                                                  float* sims, int32_t* protoIdx) {
    size_t pitch = (size_t)ctx->routeGroups * 16;
    __m256 scale = _mm256_set1_ps(invDA);
    int j = 0;
    for (; j + 3 < count; j += 4) {
        __m256 lo[4], hi[4];
        const float* src[4];
        for (int t = 0; t < 4; t++) {
            lo[t] = hi[t] = _mm256_setzero_ps();
            src[t] = ctx->routeFine + (size_t)leaves[j + t].group * 16;
        }
        for (int k = 0; k < nz; k++) {
            size_t row = (size_t)idx[k] * pitch;
            __m256 w = _mm256_set1_ps(val[k]);
            for (int t = 0; t < 4; t++) {
                lo[t] = _mm256_fmadd_ps(w, _mm256_loadu_ps(src[t] + row), lo[t]);
                hi[t] = _mm256_fmadd_ps(w, _mm256_loadu_ps(src[t] + row + 8), hi[t]);
            }
        }
        for (int t = 0; t < 4; t++) {
            sv_route_leaf leaf = leaves[j + t];
            int c = leaf.cls, off = leaf.group * 16;
            const int32_t* ids = ctx->routeIDs + off;
            __m256 r0 = _mm256_mul_ps(_mm256_mul_ps(lo[t], scale), _mm256_loadu_ps(norms + off));
            __m256 r1 = _mm256_mul_ps(_mm256_mul_ps(hi[t], scale), _mm256_loadu_ps(norms + off + 8));
            __m256 vBest = _mm256_set1_ps(sims[c]);
            int m16 = _mm256_movemask_ps(_mm256_cmp_ps(r0, vBest, _CMP_NLT_UQ)) |
                      (_mm256_movemask_ps(_mm256_cmp_ps(r1, vBest, _CMP_NLT_UQ)) << 8);
            m16 &= (1 << leaf.n) - 1;
            if (!m16)
                continue;
            float values[16];
            _mm256_storeu_ps(values, r0);
            _mm256_storeu_ps(values + 8, r1);
            for (int l = 0; l < leaf.n; l++) {
                int id = ids[l] - ctx->classProtoOff[c];
                if (values[l] > sims[c] || (values[l] == sims[c] && id < protoIdx[c])) {
                    sims[c] = values[l];
                    protoIdx[c] = id;
                }
            }
        }
    }
    for (; j < count; j++) {
        sv_route_leaf leaf = leaves[j];
        __m256 lo = _mm256_setzero_ps(), hi = _mm256_setzero_ps();
        const float* src = ctx->routeFine + (size_t)leaf.group * 16;
        for (int k = 0; k < nz; k++) {
            size_t row = (size_t)idx[k] * pitch;
            __m256 w = _mm256_set1_ps(val[k]);
            lo = _mm256_fmadd_ps(w, _mm256_loadu_ps(src + row), lo);
            hi = _mm256_fmadd_ps(w, _mm256_loadu_ps(src + row + 8), hi);
        }
        int c = leaf.cls, off = leaf.group * 16;
        const int32_t* ids = ctx->routeIDs + off;
        __m256 r0 = _mm256_mul_ps(_mm256_mul_ps(lo, scale), _mm256_loadu_ps(norms + off));
        __m256 r1 = _mm256_mul_ps(_mm256_mul_ps(hi, scale), _mm256_loadu_ps(norms + off + 8));
        __m256 vBest = _mm256_set1_ps(sims[c]);
        int m16 = _mm256_movemask_ps(_mm256_cmp_ps(r0, vBest, _CMP_NLT_UQ)) |
                  (_mm256_movemask_ps(_mm256_cmp_ps(r1, vBest, _CMP_NLT_UQ)) << 8);
        m16 &= (1 << leaf.n) - 1;
        if (!m16)
            continue;
        float values[16];
        _mm256_storeu_ps(values, r0);
        _mm256_storeu_ps(values + 8, r1);
        for (int l = 0; l < leaf.n; l++) {
            int id = ids[l] - ctx->classProtoOff[c];
            if (values[l] > sims[c] || (values[l] == sims[c] && id < protoIdx[c])) {
                sims[c] = values[l];
                protoIdx[c] = id;
            }
        }
    }
    return j;
}

static __attribute__((target("avx2,fma"))) void sv_cap_uppers_avx2(float* anchors, const float* radius,
                                                                   const float* sine, int count) {
    int h = 0;
    const __m256 one = _mm256_set1_ps(1.0f);
    const __m256 negOne = _mm256_set1_ps(-1.0f);
    const __m256 zero = _mm256_setzero_ps();
    const __m256 padIn = _mm256_set1_ps(4e-5f);
    const __m256 padOut = _mm256_set1_ps(5e-5f);
    const __m256 inf = _mm256_set1_ps(INFINITY);
    for (; h + 8 <= count; h += 8) {
        __m256 dot = _mm256_min_ps(one, _mm256_max_ps(negOne, _mm256_add_ps(_mm256_loadu_ps(anchors + h), padIn)));
        __m256 cosR = _mm256_loadu_ps(radius + h);
        __m256 sinR = _mm256_loadu_ps(sine + h);
        __m256 orth = _mm256_sqrt_ps(_mm256_max_ps(zero, _mm256_fnmadd_ps(dot, dot, one)));
        __m256 up = _mm256_fmadd_ps(orth, sinR, _mm256_mul_ps(dot, cosR));
        __m256 geMask = _mm256_cmp_ps(dot, cosR, _CMP_GE_OQ);
        up = _mm256_blendv_ps(up, one, geMask);
        __m256 invMask = _mm256_cmp_ps(cosR, negOne, _CMP_LT_OQ);
        up = _mm256_blendv_ps(_mm256_add_ps(up, padOut), inf, invMask);
        _mm256_storeu_ps(anchors + h, up);
    }
    for (; h < count; h++)
        anchors[h] = sv_cap_upper(anchors[h], radius[h], sine[h]);
}

static __attribute__((target("avx2,fma"))) void sv_gemv_blocks16_avx2(float* dst, const float* mat, int stride,
                                                                      int totalCols, const uint8_t* eligible,
                                                                      const int* idx, const float* val, int nz,
                                                                      float invDA) {
    __m256 vScale = _mm256_set1_ps(invDA);
    int h = 0;
    if (!eligible) {
        for (; h + 64 <= totalCols; h += 64) {
            __m256 a0 = _mm256_setzero_ps(), a1 = _mm256_setzero_ps();
            __m256 a2 = _mm256_setzero_ps(), a3 = _mm256_setzero_ps();
            __m256 a4 = _mm256_setzero_ps(), a5 = _mm256_setzero_ps();
            __m256 a6 = _mm256_setzero_ps(), a7 = _mm256_setzero_ps();
            for (int k = 0; k < nz; k++) {
                __m256 w = _mm256_set1_ps(val[k]);
                const float* row = mat + (size_t)idx[k] * stride + h;
                a0 = _mm256_fmadd_ps(w, _mm256_loadu_ps(row + 0), a0);
                a1 = _mm256_fmadd_ps(w, _mm256_loadu_ps(row + 8), a1);
                a2 = _mm256_fmadd_ps(w, _mm256_loadu_ps(row + 16), a2);
                a3 = _mm256_fmadd_ps(w, _mm256_loadu_ps(row + 24), a3);
                a4 = _mm256_fmadd_ps(w, _mm256_loadu_ps(row + 32), a4);
                a5 = _mm256_fmadd_ps(w, _mm256_loadu_ps(row + 40), a5);
                a6 = _mm256_fmadd_ps(w, _mm256_loadu_ps(row + 48), a6);
                a7 = _mm256_fmadd_ps(w, _mm256_loadu_ps(row + 56), a7);
            }
            _mm256_storeu_ps(dst + h + 0, _mm256_mul_ps(a0, vScale));
            _mm256_storeu_ps(dst + h + 8, _mm256_mul_ps(a1, vScale));
            _mm256_storeu_ps(dst + h + 16, _mm256_mul_ps(a2, vScale));
            _mm256_storeu_ps(dst + h + 24, _mm256_mul_ps(a3, vScale));
            _mm256_storeu_ps(dst + h + 32, _mm256_mul_ps(a4, vScale));
            _mm256_storeu_ps(dst + h + 40, _mm256_mul_ps(a5, vScale));
            _mm256_storeu_ps(dst + h + 48, _mm256_mul_ps(a6, vScale));
            _mm256_storeu_ps(dst + h + 56, _mm256_mul_ps(a7, vScale));
        }
    }
    for (; h < totalCols; h += 16) {
        int n = totalCols - h < 16 ? totalCols - h : 16;
        if (eligible) {
            if (n == 16) {
                uint64_t a, b;
                memcpy(&a, eligible + h, 8);
                memcpy(&b, eligible + h + 8, 8);
                if (!(a | b)) {
                    memset(dst + h, 0, 16 * sizeof(float));
                    continue;
                }
            } else {
                int any = 0;
                for (int j = 0; j < n; j++)
                    any |= eligible[h + j];
                if (!any) {
                    memset(dst + h, 0, (size_t)n * sizeof(float));
                    continue;
                }
            }
        }
        __m256 a0 = _mm256_setzero_ps(), a1 = _mm256_setzero_ps();
        for (int k = 0; k < nz; k++) {
            __m256 w = _mm256_set1_ps(val[k]);
            const float* row = mat + (size_t)idx[k] * stride + h;
            a0 = _mm256_fmadd_ps(w, _mm256_loadu_ps(row + 0), a0);
            a1 = _mm256_fmadd_ps(w, _mm256_loadu_ps(row + 8), a1);
        }
        if (n == 16) {
            _mm256_storeu_ps(dst + h + 0, _mm256_mul_ps(a0, vScale));
            _mm256_storeu_ps(dst + h + 8, _mm256_mul_ps(a1, vScale));
        } else {
            float tmp[16];
            _mm256_storeu_ps(tmp + 0, _mm256_mul_ps(a0, vScale));
            _mm256_storeu_ps(tmp + 8, _mm256_mul_ps(a1, vScale));
            memcpy(dst + h, tmp, (size_t)n * sizeof(float));
        }
    }
}
#endif

static void sv_score_leaves(const sv_infer_ctx_t* ctx, const sv_route_leaf* leaves, int count, const int* idx,
                            const float* val, int nz, float invDA, const float* norms, const int8_t* q,
                            double step, double bound, float* sims, int32_t* protoIdx) {
    int j = 0;
#if defined(__aarch64__)
    if (!q)
        for (; j + 3 < count; j += 4) {
            float32x4_t acc[4][4] = {0};
            const float* src[4];
            for (int t = 0; t < 4; t++)
                src[t] = ctx->routeFine + (size_t)leaves[j + t].group * 16;
            for (int k = 0; k < nz; k++) {
                size_t row = (size_t)idx[k] * (size_t)ctx->routeGroups * 16;
                float w = val[k];
                for (int t = 0; t < 4; t++)
                    for (int l = 0; l < 4; l++)
                        acc[t][l] = vfmaq_n_f32(acc[t][l], vld1q_f32(src[t] + row + 4 * l), w);
            }
            for (int t = 0; t < 4; t++) {
                sv_route_leaf leaf = leaves[j + t];
                int cls = leaf.cls, base = ctx->classProtoOff[cls];
                const int32_t* ids = ctx->routeIDs + leaf.group * 16;
                float32x4_t found = vdupq_n_f32(-INFINITY);
                for (int l = 0; l < 4; l++) {
                    acc[t][l] =
                        vmulq_f32(vmulq_n_f32(acc[t][l], invDA), vld1q_f32(norms + leaf.group * 16 + l * 4));
                    found = vmaxq_f32(found, acc[t][l]);
                }
                float best = vmaxvq_f32(found);
                if (best < sims[cls])
                    continue;
                if (leaf.n == 16) {
                    int32x4_t winner = vdupq_n_s32(INT32_MAX);
                    for (int l = 0; l < 4; l++) {
                        int32x4_t id = vld1q_s32(ids + l * 4);
                        winner = vminq_s32(winner, vbslq_s32(vceqq_f32(acc[t][l], vdupq_n_f32(best)), id,
                                                             vdupq_n_s32(INT32_MAX)));
                    }
                    int id = vminvq_s32(winner) - base;
                    if (best > sims[cls] || id < protoIdx[cls]) {
                        sims[cls] = best;
                        protoIdx[cls] = id;
                    }
                } else {
                    float values[16];
                    for (int l = 0; l < 4; l++)
                        vst1q_f32(values + 4 * l, acc[t][l]);
                    for (int l = 0; l < leaf.n; l++)
                        if (values[l] > sims[cls] ||
                            (values[l] == sims[cls] && ids[l] - base < protoIdx[cls])) {
                            sims[cls] = values[l];
                            protoIdx[cls] = ids[l] - base;
                        }
                }
            }
        }
#elif SV_HAVE_X86_RUNTIME_AVX2
    if (!q && sv_cpu_has_avx2_fma())
        j = sv_score_four_avx2(ctx, leaves, count, idx, val, nz, invDA, norms, sims, protoIdx);
#endif
    for (; j < count; j++) {
        sv_route_leaf v = leaves[j];
        sv_sphere_leaf(ctx, v.group, v.n, ctx->classProtoOff[v.cls], idx, val, nz, invDA, norms + v.group * 16,
                       q, step, bound, &sims[v.cls], &protoIdx[v.cls]);
    }
}

SV_ALWAYS_INLINE void sv_cap_uppers(float* anchors, const float* radius, const float* sine, int count) {
#if SV_HAVE_X86_RUNTIME_AVX2
    if (sv_cpu_has_avx2_fma()) {
        sv_cap_uppers_avx2(anchors, radius, sine, count);
        return;
    }
#endif
    int h = 0;
#if defined(__aarch64__)
    for (; h + 4 <= count; h += 4) {
        float32x4_t one = vdupq_n_f32(1);
        float32x4_t dot =
            vminq_f32(one, vmaxq_f32(vnegq_f32(one), vaddq_f32(vld1q_f32(anchors + h), vdupq_n_f32(4e-5f))));
        float32x4_t cosR = vld1q_f32(radius + h), sinR = vld1q_f32(sine + h);
        float32x4_t orth = vsqrtq_f32(vmaxq_f32(vdupq_n_f32(0), vfmsq_f32(one, dot, dot)));
        float32x4_t up = vfmaq_f32(vmulq_f32(dot, cosR), orth, sinR);
        up = vbslq_f32(vcgeq_f32(dot, cosR), one, up);
        up = vbslq_f32(vcltq_f32(cosR, vnegq_f32(one)), vdupq_n_f32(INFINITY), up);
        vst1q_f32(anchors + h, vaddq_f32(up, vdupq_n_f32(5e-5f)));
    }
#endif
    for (; h < count; h++)
        anchors[h] = sv_cap_upper(anchors[h], radius[h], sine[h]);
}

static void sv_gemv_blocks16(float* dst, const float* mat, int stride, int totalCols, const uint8_t* eligible,
                             const int* idx, const float* val, int nz, float invDA) {
#if SV_HAVE_X86_RUNTIME_AVX2
    if (sv_cpu_has_avx2_fma()) {
        sv_gemv_blocks16_avx2(dst, mat, stride, totalCols, eligible, idx, val, nz, invDA);
        return;
    }
#endif
    for (int h = 0; h < totalCols; h += 16) {
        int n = totalCols - h < 16 ? totalCols - h : 16;
        if (eligible) {
            if (n == 16) {
                uint64_t a, b;
                memcpy(&a, eligible + h, 8);
                memcpy(&b, eligible + h + 8, 8);
                if (!(a | b)) {
                    memset(dst + h, 0, 16 * sizeof(float));
                    continue;
                }
            } else {
                int any = 0;
                for (int j = 0; j < n; j++)
                    any |= eligible[h + j];
                if (!any) {
                    memset(dst + h, 0, (size_t)n * sizeof(float));
                    continue;
                }
            }
        }
#if defined(__aarch64__)
        float32x4_t a0 = vdupq_n_f32(0), a1 = vdupq_n_f32(0), a2 = vdupq_n_f32(0), a3 = vdupq_n_f32(0);
        for (int k = 0; k < nz; k++) {
            float w = val[k];
            const float* row = mat + (size_t)idx[k] * stride + h;
            a0 = vfmaq_n_f32(a0, vld1q_f32(row + 0), w);
            a1 = vfmaq_n_f32(a1, vld1q_f32(row + 4), w);
            a2 = vfmaq_n_f32(a2, vld1q_f32(row + 8), w);
            a3 = vfmaq_n_f32(a3, vld1q_f32(row + 12), w);
        }
        a0 = vmulq_n_f32(a0, invDA);
        a1 = vmulq_n_f32(a1, invDA);
        a2 = vmulq_n_f32(a2, invDA);
        a3 = vmulq_n_f32(a3, invDA);
        if (n == 16) {
            vst1q_f32(dst + h + 0, a0);
            vst1q_f32(dst + h + 4, a1);
            vst1q_f32(dst + h + 8, a2);
            vst1q_f32(dst + h + 12, a3);
        } else {
            float tmp[16];
            vst1q_f32(tmp + 0, a0);
            vst1q_f32(tmp + 4, a1);
            vst1q_f32(tmp + 8, a2);
            vst1q_f32(tmp + 12, a3);
            memcpy(dst + h, tmp, (size_t)n * sizeof(float));
        }
#else
        float dots[16] = {0};
        for (int k = 0; k < nz; k++)
            sv_axpy_f32(dots, val[k], mat + (size_t)idx[k] * stride + h, 16);
        for (int j = 0; j < n; j++)
            dst[h + j] = dots[j] * invDA;
#endif
    }
}

static uint64_t sv_tail_classes(const sv_infer_ctx_t* ctx, const float* neural, const float* neuralLog,
                                const float* sims, const float* lower, const float* upper,
                                float prim, float supp) {
    if (ctx->mlpOut != ctx->numC || ctx->numC < 2)
        return 0;
    float maxLo = -1.0f, maxHi = -1.0f;
    for (int c = 0; c < ctx->numC; c++) {
        if (!ctx->classTrainedMLP[c] || !isfinite(upper[c]))
            return 0;
        maxLo = fmaxf(maxLo, lower[c]);
        maxHi = fmaxf(maxHi, upper[c]);
    }
    float temp = ctx->protoTemp > .01f ? ctx->protoTemp : .11f;
    float invT = 1.0f / temp;
    if (!ctx->logitFusion) {
        if (ctx->neuralWeight <= 0.05f || ctx->neuralWeight >= 0.999f)
            return 0;
        double nw = (double)ctx->neuralWeight, pw = 1.0 - nw;
        double bestLo = 0, benignLo = 0, hiSc[64], pDelta[64];
        float logN = logf((float)ctx->numC);
        for (int c = 0; c < ctx->numC; c++) {
            double pLo = sv_fast_expf(fmaxf(-60.0f, (lower[c] - maxHi) * invT - logN - .002f));
            double pHi = fmin(1.0, (double)sv_fast_expf(fmaxf(-60.0f, (upper[c] - maxLo) * invT + .002f)));
            float curSim = (sims && sims[c] > -1.0f) ? sims[c] : -1.001f;
            double pCur = sv_fast_expf(fmaxf(-60.0f, (curSim - maxLo) * invT - .002f));
            double lo = nw * (double)neural[c] + pw * pLo;
            hiSc[c] = nw * (double)neural[c] + pw * pHi;
            pDelta[c] = fmax(0.0, pHi - pCur);
            bestLo = fmax(bestLo, lo);
            if (!ctx->classIsAttack[c])
                benignLo = fmax(benignLo, lo);
        }
        const double bands[4] = {1e-7, 5e-7, 2e-6, 4.5e-6};
        double mass = 0;
        uint64_t skip = 0;
        for (int b = 0; b < 4; b++) {
            for (int c = 0; c < ctx->numC; c++) {
                uint64_t bit = UINT64_C(1) << c;
                if ((skip & bit) || upper[c] >= maxLo || hiSc[c] >= bestLo - 1e-3 ||
                    (!ctx->classIsAttack[c] && hiSc[c] >= benignLo - 1e-3))
                    continue;
                double errC = pw * pDelta[c];
                if (errC <= bands[b] && mass + errC < 4.5e-6) {
                    mass += errC;
                    skip |= bit;
                }
            }
        }
        return skip;
    }

    if (temp < 0.04f)
        return 0;
    double gateLo = 0.5 + 0.45 / (1.0 + sv_fast_expd(-2.0 * (double)(prim + supp - maxHi))) - 2e-5;
    double gateHi = 0.5 + 0.45 / (1.0 + sv_fast_expd(-2.0 * (double)(prim + supp - maxLo))) + 2e-5;
    double best = -INFINITY, benign = -INFINITY, uLo[64], uHi[64], growthFactor[64];
    for (int c = 0; c < ctx->numC; c++) {
        double n = (double)neuralLog[c];
        double sLo = (double)(lower[c] - maxLo) * (double)invT - 2e-3;
        double sHi = (double)(upper[c] - maxLo) * (double)invT + 2e-3;
        uLo[c] = fmin((1.0 - gateLo) * sLo + gateLo * n, (1.0 - gateHi) * sLo + gateHi * n);
        uHi[c] = fmax((1.0 - gateLo) * sHi + gateLo * n, (1.0 - gateHi) * sHi + gateHi * n);
        best = fmax(best, uLo[c]);
        if (!ctx->classIsAttack[c])
            benign = fmax(benign, uLo[c]);
        if (sims && sims[c] > -1.0f) {
            float simGap = fmaxf(0.0f, upper[c] - sims[c] + .003f * temp);
            growthFactor[c] = 1.0 - (double)sv_fast_expf(-(float)(1.0 - gateLo) * simGap * invT);
        } else {
            growthFactor[c] = 1.0;
        }
    }
    double zULo = 0.0;
    for (int c = 0; c < ctx->numC; c++)
        zULo += (double)sv_fast_expf(fmaxf(-60.0f, (float)(uLo[c] - best)));
    double denomLog = best + sv_fast_logd(fmax(1.0, zULo));
    double errArr[64];
    uint64_t cand = 0;
    for (int c = 0; c < ctx->numC; c++) {
        double gap = uHi[c] - denomLog;
        if (upper[c] >= maxLo || uHi[c] - best >= -2.5 || (!ctx->classIsAttack[c] && uHi[c] >= benign - 2.5))
            continue;
        cand |= UINT64_C(1) << c;
        errArr[c] = (double)sv_fast_expf(fmaxf(-60.0f, (float)gap)) * growthFactor[c] * 1.02;
    }
    const double bands[4] = {1e-7, 5e-7, 2e-6, 4.8e-6};
    double mass = 0;
    uint64_t skip = 0;
    for (int b = 0; b < 4; b++) {
        double cap = bands[b];
        for (int c = 0; c < ctx->numC; c++) {
            uint64_t bit = UINT64_C(1) << c;
            if (!(cand & bit) || (skip & bit) || errArr[c] > cap)
                continue;
            if (mass + errArr[c] < 4.8e-6) {
                mass += errArr[c];
                skip |= bit;
            }
        }
    }
    return skip;
}

static void sv_route_hierarchy(const sv_infer_ctx_t* ctx, const int* idx, const float* val, int nz, int slot,
                               float invDA, const float* norms, const int8_t* q, double step, double bound,
                               const float* raw, const float* neural, const float* residual, float* sims,
                               int32_t* protoIdx, uint64_t* omitted, float* tailUpper) {
    int groups = ctx->routeGroups, stride = ctx->routeStride;
    const float* centers = ctx->routeCoarse + (size_t)slot * ctx->D * stride;
    const float* radius = ctx->routeRadius + (size_t)slot * groups;
    const float* sine = ctx->routeSin + (size_t)slot * groups;
    const float* lBandRad = ctx->routeBandRad + (size_t)slot * 16 * stride;
    float lower[64], upper[64], topDot[64];
    int first[64], last[64], tail[64], top[64];
    float leafUp[groups], subSlack[groups];
    uint8_t eligible[groups], scored[groups];
    memset(eligible, 1, (size_t)groups);
    memset(scored, 0, (size_t)groups);

    // Compute query L1 norm and 16-band subspace L2 query norms once per query!
    float l1 = 0, bandSq[16] = {0};
    int bw = ctx->D >> 4;
    for (int k = 0; k < nz; k++) {
        float v = val[k];
        l1 += fabsf(v);
        bandSq[(unsigned)idx[k] / (unsigned)bw] += v * v;
    }
    l1 = l1 * invDA * 1.00005f;
    int bIdx[16], nb = 0;
    float bVal[16];
    for (int b = 0; b < 16; b++) {
        if (bandSq[b] > 0.0f) {
            bIdx[nb] = b;
            bVal[nb++] = sqrtf(bandSq[b]) * invDA * 1.00005f;
        }
    }

    int g = 0;
    for (int c = 0; c < ctx->numC; c++) {
        int n = ctx->classProtoOff[c + 1] - ctx->classProtoOff[c];
        first[c] = g;
        g += (n + 15) / 16;
        last[c] = g;
        tail[c] = n % 16 ? n % 16 : 16;
        lower[c] = upper[c] = -1;
        topDot[c] = -INFINITY;
        top[c] = -1;
    }

    float neuralLog[64];
    float prim = 0, supp = 0, codeSupp = 0;
    int nAtk = -1, nBen = -1;
    if (neural) {
        float bestAtkP = -1.0f, bestBenP = -1.0f;
        if (ctx->logitFusion)
            sv_gate_features(ctx, raw, &prim, &supp, &codeSupp);
        for (int c = 0; c < ctx->numC; c++) {
            if (ctx->classIsAttack[c]) {
                if (neural[c] > bestAtkP) {
                    bestAtkP = neural[c];
                    nAtk = c;
                }
            } else {
                if (neural[c] > bestBenP) {
                    bestBenP = neural[c];
                    nBen = c;
                }
            }
            if (ctx->logitFusion) {
                float delta = residual ? residual[c] : 0;
                if (ctx->classIsAttack[c] && delta > 0)
                    delta *= sv_positive_gain(ctx, prim, codeSupp);
                else
                    delta *= sv_prefix_scale(ctx, prim);
                neuralLog[c] = (float)sv_fast_logd((double)neural[c]) + delta;
            }
        }
    }

    sv_route_leaf batch[64];
    int n = 0;

    if (ctx->superCount > 0) {
        int sStride = ctx->superStride;
        float parentDots[256], parentUp[256], parentSub[256];
        const float* sc = ctx->superCenters + (size_t)slot * ctx->D * sStride;
        const float* sCos = ctx->superCos + (size_t)slot * sStride;
        const float* sSin = ctx->superSin + (size_t)slot * sStride;
        const float* sMean = ctx->superMean + (size_t)slot * sStride;
        const float* sDev = ctx->superDeviation + (size_t)slot * sStride;
        const float* sBand = ctx->superBandRad + (size_t)slot * 16 * sStride;

        sv_gemv_blocks16(parentDots, sc, sStride, sStride, NULL, idx, val, nz, invDA);
        sv_gemv_blocks16(parentSub, sBand, sStride, sStride, NULL, bIdx, bVal, nb, 1.0f);
        memcpy(parentUp, parentDots, (size_t)ctx->superCount * sizeof(float));
        sv_cap_uppers(parentUp, sCos, sSin, ctx->superCount);

        int topSuper[64], globalSuper[2] = {-1, -1};
        float topSuperDot[64], globalSuperDot[2] = {-INFINITY, -INFINITY};
        for (int c = 0; c < ctx->numC; c++) {
            topSuper[c] = -1;
            topSuperDot[c] = -INFINITY;
        }
        for (int s = 0; s < ctx->superCount; s++) {
            if (sCos[s] >= -1.0f) {
                float box = fminf(parentDots[s] + l1 * sDev[s] + 8e-5f, parentDots[s] + parentSub[s] + 8e-5f);
                parentUp[s] = fminf(parentUp[s], box);
            }
            int c = ctx->superRanges[s * 3];
            float d = parentDots[s];
            if (sCos[s] >= -1.0f)
                lower[c] = fmaxf(lower[c], d * sMean[s] - 8e-5f);
            upper[c] = fmaxf(upper[c], parentUp[s]);
            if (d > topSuperDot[c]) {
                topSuperDot[c] = d;
                topSuper[c] = s;
            }
            if (neural && d > globalSuperDot[1]) {
                int pos = d > globalSuperDot[0] ? 0 : 1;
                if (!pos) {
                    globalSuperDot[1] = globalSuperDot[0];
                    globalSuper[1] = globalSuper[0];
                }
                globalSuperDot[pos] = d;
                globalSuper[pos] = s;
            }
        }

        if (neural) {
            int candS[4] = {
                globalSuper[0],
                globalSuper[1],
                nAtk >= 0 ? topSuper[nAtk] : -1,
                nBen >= 0 ? topSuper[nBen] : -1,
            };
            n = 0;
            for (int i = 0; i < 4; i++) {
                int s = candS[i];
                if (s < 0)
                    continue;
                int c = ctx->superRanges[s * 3];
                int h = ctx->superRanges[s * 3 + 1];
                if (!scored[h]) {
                    scored[h] = 1;
                    batch[n++] = (sv_route_leaf){h, c, h + 1 == last[c] ? tail[c] : 16};
                }
            }
            sv_score_leaves(ctx, batch, n, idx, val, nz, invDA, norms, q, step, bound, sims, protoIdx);
            for (int c = 0; c < ctx->numC; c++)
                lower[c] = fmaxf(lower[c], sims[c]);
            *omitted = sv_tail_classes(ctx, neural, neuralLog, NULL, lower, upper, prim, supp);
            for (int c = 0; c < ctx->numC; c++) {
                if ((*omitted >> c) & 1) {
                    tailUpper[c] = upper[c];
                    sims[c] = -1.001f;
                }
            }
        }

        n = 0;
        for (int c = 0; c < ctx->numC; c++) {
            if (((*omitted >> c) & 1) || topSuper[c] < 0)
                continue;
            int h = ctx->superRanges[topSuper[c] * 3 + 1];
            if (!scored[h]) {
                scored[h] = 1;
                batch[n++] = (sv_route_leaf){h, c, h + 1 == last[c] ? tail[c] : 16};
            }
        }
        if (n > 0) {
            sv_score_leaves(ctx, batch, n, idx, val, nz, invDA, norms, q, step, bound, sims, protoIdx);
            for (int c = 0; c < ctx->numC; c++)
                if (!((*omitted >> c) & 1))
                    lower[c] = fmaxf(lower[c], sims[c]);
        }

        if (neural) {
            for (int c = 0; c < ctx->numC; c++)
                if (!((*omitted >> c) & 1))
                    upper[c] = sims[c];
            for (int s = 0; s < ctx->superCount; s++) {
                const int32_t* p = ctx->superRanges + s * 3;
                int c = p[0];
                if ((*omitted >> c) & 1)
                    continue;
                if (p[2] - p[1] == 1 && scored[p[1]])
                    continue;
                if (parentUp[s] > upper[c])
                    upper[c] = parentUp[s];
            }
            uint64_t frozen = sv_tail_classes(ctx, neural, neuralLog, sims, lower, upper, prim, supp);
            *omitted = frozen;
            for (int c = 0; c < ctx->numC; c++) {
                if ((frozen >> c) & 1) {
                    tailUpper[c] = upper[c];
                    if (sims[c] <= -1.0f)
                        sims[c] = -1.001f;
                }
            }
        }

        for (int s = 0; s < ctx->superCount; s++) {
            const int32_t* p = ctx->superRanges + s * 3;
            int c = p[0];
            if (((*omitted >> c) & 1) || parentUp[s] < fmaxf(sims[c], lower[c]))
                memset(eligible + p[1], 0, (size_t)(p[2] - p[1]));
        }
        for (int h = 0; h < groups; h++)
            if (scored[h])
                eligible[h] = 0;

        sv_gemv_blocks16(leafUp, centers, stride, groups, eligible, idx, val, nz, invDA);
        sv_gemv_blocks16(subSlack, lBandRad, stride, groups, eligible, bIdx, bVal, nb, 1.0f);
        for (int c = 0; c < ctx->numC; c++) {
            if ((*omitted >> c) & 1)
                continue;
            for (int h = first[c]; h < last[c]; h++) {
                if (eligible[h] && leafUp[h] > topDot[c]) {
                    topDot[c] = leafUp[h];
                    top[c] = h;
                }
            }
        }
        for (int h = 0; h < groups; h += 16) {
            int cnt = groups - h < 16 ? groups - h : 16;
            if (cnt == 16) {
                uint64_t a, b;
                memcpy(&a, eligible + h, 8);
                memcpy(&b, eligible + h + 8, 8);
                if (!(a | b))
                    continue;
            } else {
                int any = 0;
                for (int j = 0; j < cnt; j++)
                    any |= eligible[h + j];
                if (!any)
                    continue;
            }
            float box[16];
            for (int j = 0; j < cnt; j++) {
                float b1 = leafUp[h + j] + l1 * ctx->routeDeviation[slot * groups + h + j] + 8e-5f;
                float b2 = leafUp[h + j] + subSlack[h + j] + 8e-5f;
                box[j] = fminf(b1, b2);
            }
            sv_cap_uppers(leafUp + h, radius + h, sine + h, cnt);
            for (int j = 0; j < cnt; j++)
                if (radius[h + j] >= -1.0f)
                    leafUp[h + j] = fminf(leafUp[h + j], box[j]);
        }

        n = 0;
        for (int c = 0; c < ctx->numC; c++) {
            if ((*omitted >> c) & 1)
                continue;
            int h = top[c];
            if (h >= 0 && leafUp[h] >= fmaxf(sims[c], lower[c])) {
                eligible[h] = 0;
                batch[n++] = (sv_route_leaf){h, c, h + 1 == last[c] ? tail[c] : 16};
            }
        }
        if (n > 0) {
            sv_score_leaves(ctx, batch, n, idx, val, nz, invDA, norms, q, step, bound, sims, protoIdx);
            for (int c = 0; c < ctx->numC; c++)
                if (!((*omitted >> c) & 1))
                    lower[c] = fmaxf(lower[c], sims[c]);
        }

        if (neural) {
            for (int c = 0; c < ctx->numC; c++) {
                if ((*omitted >> c) & 1)
                    continue;
                float u = sims[c];
                for (int h = first[c]; h < last[c]; h++)
                    if (eligible[h] && leafUp[h] > u)
                        u = leafUp[h];
                upper[c] = u;
            }
            uint64_t frozen = sv_tail_classes(ctx, neural, neuralLog, sims, lower, upper, prim, supp);
            *omitted = frozen;
            for (int c = 0; c < ctx->numC; c++) {
                if ((frozen >> c) & 1) {
                    tailUpper[c] = upper[c];
                    if (sims[c] <= -1.0f)
                        sims[c] = -1.001f;
                }
            }
        }

        n = 0;
        for (int c = 0; c < ctx->numC; c++) {
            if ((*omitted >> c) & 1)
                continue;
            float thresh = fmaxf(sims[c], lower[c]);
            for (int h = first[c]; h < last[c]; h++) {
                if (!eligible[h] || leafUp[h] < thresh)
                    continue;
                batch[n++] = (sv_route_leaf){h, c, h + 1 == last[c] ? tail[c] : 16};
                if (n == 64) {
                    sv_score_leaves(ctx, batch, n, idx, val, nz, invDA, norms, q, step, bound, sims, protoIdx);
                    n = 0;
                    thresh = fmaxf(sims[c], lower[c]);
                }
            }
        }
        if (n > 0)
            sv_score_leaves(ctx, batch, n, idx, val, nz, invDA, norms, q, step, bound, sims, protoIdx);
        return;
    }

    // Fast single-level routed path for medium capacities (groups < 192, e.g., 1,856 prototypes).
    int globalGroup[2] = {-1, -1};
    float globalDot[2] = {-INFINITY, -INFINITY};
    float centerDot[groups];
    sv_gemv_blocks16(leafUp, centers, stride, groups, NULL, idx, val, nz, invDA);
    memcpy(centerDot, leafUp, (size_t)groups * sizeof(float));
    if (!neural)
        sv_gemv_blocks16(subSlack, lBandRad, stride, groups, NULL, bIdx, bVal, nb, 1.0f);
    for (int c = 0; c < ctx->numC; c++) {
        for (int h = first[c]; h < last[c]; h++) {
            float dot = leafUp[h];
            if (dot > topDot[c]) {
                topDot[c] = dot;
                top[c] = h;
            }
            if (neural && dot > globalDot[1]) {
                int pos = dot > globalDot[0] ? 0 : 1;
                if (!pos) {
                    globalDot[1] = globalDot[0];
                    globalGroup[1] = globalGroup[0];
                }
                globalDot[pos] = dot;
                globalGroup[pos] = h;
            }
        }
    }
    for (int h = 0; h < groups; h += 16) {
        int cnt = groups - h < 16 ? groups - h : 16;
        float box[16];
        for (int j = 0; j < cnt; j++) {
            float b1 = centerDot[h + j] + l1 * ctx->routeDeviation[slot * groups + h + j] + 8e-5f;
            box[j] = neural ? b1 : fminf(b1, centerDot[h + j] + subSlack[h + j] + 8e-5f);
        }
        sv_cap_uppers(leafUp + h, radius + h, sine + h, cnt);
        for (int j = 0; j < cnt; j++)
            if (radius[h + j] >= -1.0f)
                leafUp[h + j] = fminf(leafUp[h + j], box[j]);
    }
    if (neural) {
        for (int c = 0; c < ctx->numC; c++)
            for (int h = first[c]; h < last[c]; h++)
                upper[c] = fmaxf(upper[c], leafUp[h]);
        int seedH[4] = {
            globalGroup[0],
            globalGroup[1],
            nAtk >= 0 ? top[nAtk] : -1,
            nBen >= 0 ? top[nBen] : -1,
        };
        n = 0;
        for (int i = 0; i < 4; i++) {
            int h = seedH[i];
            if (h < 0 || scored[h])
                continue;
            for (int c = 0; c < ctx->numC; c++) {
                if (h >= first[c] && h < last[c]) {
                    scored[h] = 1;
                    batch[n++] = (sv_route_leaf){h, c, h + 1 == last[c] ? tail[c] : 16};
                    break;
                }
            }
        }
        sv_score_leaves(ctx, batch, n, idx, val, nz, invDA, norms, q, step, bound, sims, protoIdx);
        for (int c = 0; c < ctx->numC; c++)
            lower[c] = fmaxf(lower[c], sims[c]);
        *omitted = sv_tail_classes(ctx, neural, neuralLog, NULL, lower, upper, prim, supp);
        for (int c = 0; c < ctx->numC; c++) {
            if ((*omitted >> c) & 1) {
                tailUpper[c] = upper[c];
                memset(eligible + first[c], 0, (size_t)(last[c] - first[c]));
            }
        }
        sv_gemv_blocks16(subSlack, lBandRad, stride, groups, eligible, bIdx, bVal, nb, 1.0f);
        for (int c = 0; c < ctx->numC; c++) {
            if ((*omitted >> c) & 1)
                continue;
            for (int h = first[c]; h < last[c]; h++)
                if (radius[h] >= -1.0f)
                    leafUp[h] = fminf(leafUp[h], centerDot[h] + subSlack[h] + 8e-5f);
        }
    }
    n = 0;
    for (int c = 0; c < ctx->numC; c++) {
        int h = top[c];
        if (h >= 0 && !scored[h] && !((*omitted >> c) & 1)) {
            scored[h] = 1;
            batch[n++] = (sv_route_leaf){h, c, h + 1 == last[c] ? tail[c] : 16};
        }
    }
    if (n > 0)
        sv_score_leaves(ctx, batch, n, idx, val, nz, invDA, norms, q, step, bound, sims, protoIdx);
    if (neural) {
        for (int c = 0; c < ctx->numC; c++) {
            if ((*omitted >> c) & 1)
                continue;
            lower[c] = fmaxf(lower[c], sims[c]);
            float u = sims[c];
            for (int h = first[c]; h < last[c]; h++)
                if (!scored[h] && leafUp[h] > u)
                    u = leafUp[h];
            upper[c] = u;
        }
        uint64_t frozen = sv_tail_classes(ctx, neural, neuralLog, sims, lower, upper, prim, supp);
        *omitted = frozen;
        for (int c = 0; c < ctx->numC; c++)
            if ((frozen >> c) & 1)
                tailUpper[c] = upper[c];
    }
    n = 0;
    for (int c = 0; c < ctx->numC; c++) {
        if ((*omitted >> c) & 1) {
            if (sims[c] <= -1.0f)
                sims[c] = -1.001f;
            continue;
        }
        float thresh = fmaxf(sims[c], lower[c]);
        for (int h = first[c]; h < last[c]; h++) {
            if (scored[h] || leafUp[h] < thresh)
                continue;
            batch[n++] = (sv_route_leaf){h, c, h + 1 == last[c] ? tail[c] : 16};
            if (n == 64) {
                sv_score_leaves(ctx, batch, n, idx, val, nz, invDA, norms, q, step, bound, sims, protoIdx);
                n = 0;
                thresh = fmaxf(sims[c], lower[c]);
            }
        }
    }
    if (n > 0)
        sv_score_leaves(ctx, batch, n, idx, val, nz, invDA, norms, q, step, bound, sims, protoIdx);
}

static void sv_proto_routed(const sv_infer_ctx_t* ctx, const int* idx, const float* val, int nz, int mask,
                            float invDA, float* sims, int32_t* protoIdx, float* maxSim, int32_t* maxClass,
                            const float* raw, const float* neural, const float* residual, uint64_t* omitted,
                            float* tailUpper) {
    enum { BLOCK = 256, TILE = 16 };
    int groups = ctx->routeGroups, stride = ctx->routeStride, slot = mask / 2;
    const float* centers = ctx->routeCoarse + (size_t)slot * ctx->D * stride;
    const float* radius = ctx->routeRadius + (size_t)slot * groups;
    const float* sine = ctx->routeSin + (size_t)slot * groups;
    const float* norms = ctx->routeFineNorm + (size_t)slot * groups * TILE;
    int8_t quant[256] = {0};
    const int8_t* q = NULL;
    double bound = 0, step = 0;
    if (nz >= ctx->D / 2) {
        step = sv_quantize_query(idx, val, nz, quant, &bound);
        q = quant;
    }
    for (int c = 0; c < ctx->numC; c++) {
        sims[c] = -1;
        protoIdx[c] = 0;
    }
    if (groups <= 4096 && (ctx->superCount || neural)) {
        sv_route_hierarchy(ctx, idx, val, nz, slot, invDA, norms, q, step, bound, raw, neural, residual, sims,
                           protoIdx, omitted, tailUpper);
    } else {
        int cls = 0, firstGroup = 0;
        for (int start = 0; start < groups; start += BLOCK) {
            int count = groups - start < BLOCK ? groups - start : BLOCK;
            float anchors[BLOCK] = {0};
            for (int j = 0; j < count; j += 16) {
                float partial[16] = {0};
                for (int k = 0; k < nz; k++)
                    sv_axpy_f32(partial, val[k], centers + (size_t)idx[k] * stride + start + j, 16);
                for (int l = 0; l < 16; l++)
                    anchors[j + l] = partial[l] * invDA;
            }
            sv_route_leaf first[64], rest[BLOCK];
            int firstCount = 0, alive = 0;
            int prevCls = cls, prevGroup = firstGroup;
            for (int g = start; g < start + count;) {
                int base = ctx->classProtoOff[cls], end = ctx->classProtoOff[cls + 1];
                int next = firstGroup + (end - base + TILE - 1) / TILE;
                int until = next < start + count ? next : start + count;
                if (g < until) {
                    int top = g;
                    for (int h = g + 1; h < until; h++)
                        if (anchors[h - start] > anchors[top - start])
                            top = h;
                    int n = end - base - (top - firstGroup) * TILE;
                    first[firstCount++] = (sv_route_leaf){top, cls, n < TILE ? n : TILE};
                }
                g = until;
                if (g == next) {
                    cls++;
                    firstGroup = next;
                }
            }
            sv_score_leaves(ctx, first, firstCount, idx, val, nz, invDA, norms, q, step, bound, sims,
                            protoIdx);
            sv_cap_uppers(anchors, radius + start, sine + start, count);
            int fi = 0;
            for (int g = start; g < start + count;) {
                int base = ctx->classProtoOff[prevCls], end = ctx->classProtoOff[prevCls + 1];
                int next = prevGroup + (end - base + TILE - 1) / TILE;
                int until = next < start + count ? next : start + count;
                if (g < until) {
                    int top = first[fi++].group;
                    for (int j = g; j < until; j++) {
                        if (j == top || anchors[j - start] < sims[prevCls])
                            continue;
                        int n = end - base - (j - prevGroup) * TILE;
                        rest[alive++] = (sv_route_leaf){j, prevCls, n < TILE ? n : TILE};
                    }
                }
                g = until;
                if (g == next) {
                    prevCls++;
                    prevGroup = next;
                }
            }
            sv_score_leaves(ctx, rest, alive, idx, val, nz, invDA, norms, q, step, bound, sims, protoIdx);
        }
    }
    for (int c = 0; c < ctx->numC; c++)
        if (sims[c] > *maxSim) {
            *maxSim = sims[c];
            *maxClass = c;
        }
}

SV_ALWAYS_INLINE void sv_softmax_proto_scalar(const float* scores, float maxSim, float invPTemp, int numC,
                                              float* out) {
    if (numC == 1) {
        float v = (maxSim - 0.55f) / 0.45f;
        out[0] = v > 0.0f ? v : 0.0f;
    } else {
        float sumProto = 0.0f;
        for (int32_t c = 0; c < numC; c++) {
            float e = sv_fast_expf((scores[c] - maxSim) * invPTemp);
            out[c] = e;
            sumProto += e;
        }
        if (sumProto > 0.0f) {
            float invSum = 1.0f / sumProto;
            for (int32_t c = 0; c < numC; c++) {
                out[c] *= invSum;
            }
        }
    }
}

static inline void sv_proto_columns(float* dst, const float* mat, int stride, int count,
                                    const int32_t* idx, const float* val, int nz) {
    int end = 0;
#if defined(__aarch64__)
    // Accumulate one group of prototypes in registers in original feature
    // order. Anchor the last group to the last full vector, recomputing
    // overlapping columns from zero. Leave the scalar tail to sv_axpy_f32.
    enum { columns = 48 };
    if (count >= columns) {
        end = count & ~3;
        for (int i = 0; i < end; i += columns) {
            int off = end - i < columns ? end - columns : i;
            float32x4_t acc[columns / 4];
            for (int j = 0; j < columns / 4; ++j) acc[j] = vdupq_n_f32(0);
            for (int k = 0; k < nz; ++k) {
                const float* row = mat + (size_t)idx[k] * stride + off;
                for (int j = 0; j < columns / 4; ++j)
                    acc[j] = vfmaq_f32(acc[j], vdupq_n_f32(val[k]), vld1q_f32(row + 4*j));
            }
            for (int j = 0; j < columns / 4; ++j) vst1q_f32(dst + off + 4*j, acc[j]);
        }
    }
#endif
    if (end < count) {
        memset(dst + end, 0, (size_t)(count - end) * sizeof(float));
        for (int k = 0; k < nz; ++k)
            sv_axpy_f32(dst + end, val[k], mat + (size_t)idx[k] * stride + end, count - end);
    }
}

SV_ALWAYS_INLINE int sv_predict_fused_impl(const sv_infer_ctx_t* __restrict__ ctx,
                                            const float* __restrict__ rawIn, float* __restrict__ outProtoSim,
                                            int32_t* __restrict__ outBestProto,
                                            float* __restrict__ outProtoProb, float* __restrict__ outMLPProb,
                                            sv_infer_out_t* __restrict__ outMeta, const float* residual,
                                            sv_infer_mode mode, double* observed) {
    const int32_t D = ctx->D;
    const int32_t numC = ctx->numC;
    const int32_t totalP = ctx->totalProtos;
    const int32_t pStride = ctx->protoStride > 0 ? ctx->protoStride : totalP;

    float u[256];
    sv_tier_unit(u, rawIn, ctx->intraWeights, D);

    // 1. Active-block weighted query vector & L2^2 norm
    int nzIdx[256], nz = 0;
    float nzVal[256];
    int32_t activeMask = 0;
    int32_t numBlocks = D / 64;
    double da = 0.0;
    const float* __restrict__ fw = ctx->featureWeights;
    float metricMaxSim = -1.0f;
    if (ctx->headMode >= 2 && ctx->mlpOut > 0) {
        float x[256];
        sv_prepare_mlp_input(x, rawIn, u, ctx->dimKind, D, ctx->spaceKind);
        int32_t mlpOut = ctx->mlpOut;
        int32_t usableD = D < ctx->mlpInDim ? D : ctx->mlpInDim;
        float logits[64];

        if (ctx->headMode == 2) {
            int32_t H = ctx->v2H;
            float hidden[192];
            memcpy(hidden, ctx->v2B1, (size_t)H * sizeof(float));
            const float* __restrict__ w1t = ctx->v2W1T;
            for (int32_t d = 0; d < usableD; d++) {
                float xd = x[d];
                if (xd == 0.0f) continue;
                sv_axpy_f32(hidden, xd, w1t + (size_t)d * (size_t)H, H);
            }
            memcpy(logits, ctx->v2B2, (size_t)mlpOut * sizeof(float));
            const float* __restrict__ w2t = ctx->v2W2T;
            for (int32_t h = 0; h < H; h++) {
                float hh = hidden[h];
                if (hh <= 0.0f) continue;
                sv_axpy_f32(logits, hh, w2t + (size_t)h * (size_t)mlpOut, mlpOut);
            }
        } else {
            metricMaxSim = sv_v3_forward_single(
                x, ctx->mlpInDim, usableD,
                ctx->v3Rank, ctx->v3RankPad > 0 ? ctx->v3RankPad : ctx->v3Rank,
                ctx->v3H1, ctx->v3H1Pad > 0 ? ctx->v3H1Pad : ctx->v3H1,
                ctx->v3H2, ctx->v3H2Pad > 0 ? ctx->v3H2Pad : ctx->v3H2,
                mlpOut, ctx->v3SubK,
                ctx->v3CosScale, ctx->v3CosAlpha,
                ctx->v3CrossV, ctx->v3CrossVT, ctx->v3CrossU, ctx->v3CrossB,
                ctx->v3W1, ctx->v3W1T, ctx->v3B1, ctx->v3W2, ctx->v3W2T, ctx->v3B2,
                ctx->v3W3, ctx->v3B3, ctx->v3SubUnit,
                logits
            );
        }

        sv_tree_v3_add_logits(ctx, x, usableD, mlpOut, logits);

        float invMTemp = ctx->mlpTemp > 0.05f ? (1.0f / ctx->mlpTemp) : 1.0f;
        float maxL = -1e30f;
        for (int32_t c = 0; c < mlpOut; c++) {
            logits[c] *= invMTemp;
            if (logits[c] > maxL) maxL = logits[c];
        }
        float sumExp = 0.0f;
        for (int32_t c = 0; c < mlpOut; c++) {
            float e = sv_fast_expf(logits[c] - maxL);
            outMLPProb[c] = e;
            sumExp += e;
        }
        if (sumExp > 0.0f) {
            float invSum = 1.0f / sumExp;
            for (int32_t c = 0; c < mlpOut; c++) {
                outMLPProb[c] *= invSum;
            }
        }
    }

    for (int32_t b = 0; b < numBlocks && b < 4; b++) {
        int32_t base = b * 64;
        if (b > 0) {
            float qEnergy = sv_dot_f32(u + base, u + base, 64);
            if (qEnergy < 1e-10f) {
                continue;
            }
        }
        activeMask |= (1 << b);
        for (int32_t off = 0; off < 64; off++) {
            float a = u[base + off];
            float wa = fw[base + off] * a;
            if (wa != 0) {
                nzIdx[nz] = base + off;
                nzVal[nz++] = wa;
            }
            da += (double)wa * (double)a;
        }
    }

    // 2. Sparse-accelerated column-major prototype dot products
    float dots[1024];
    float tailUpper[64], highProb[64];
    uint64_t omitted;
retry_route:
    omitted = 0;
    float maxSim = -1.0f;
    int32_t maxProtoClass = 0;
    if (ctx->routeRadius && activeMask > 0 && da >= 1e-12) {
        sv_proto_routed(ctx, nzIdx, nzVal, nz, activeMask, (float)(1.0 / sqrt(da)), outProtoSim, outBestProto,
                        &maxSim, &maxProtoClass, rawIn, mode == SV_FAST_VERDICT && ctx->mlpOut == ctx->numC ? outMLPProb : NULL,
                        residual, &omitted, tailUpper);
    } else if (totalP > 0 && totalP <= 1024 && activeMask > 0 && da >= 1e-12) {
        sv_proto_columns(dots, ctx->protoColT, pStride, totalP, nzIdx, nzVal, nz);
        float invDA = (float)(1.0 / sqrt(da));
        const float* __restrict__ invNorms = ctx->protoInvNorm + (size_t)activeMask * (size_t)totalP;
        const int32_t* __restrict__ cOff = ctx->classProtoOff;
        for (int32_t c = 0; c < numC; c++) {
            int32_t pStart = cOff[c];
            int32_t pEnd = cOff[c + 1];
            float best = -1.0f;
            int32_t bIdx = 0;
            for (int32_t pFlat = pStart; pFlat < pEnd; pFlat++) {
                float sim = dots[pFlat] * invDA * invNorms[pFlat];
                if (sim > best) {
                    best = sim;
                    bIdx = pFlat - pStart;
                }
            }
            outProtoSim[c] = best;
            outBestProto[c] = bIdx;
            if (best > maxSim) {
                maxSim = best;
                maxProtoClass = c;
            }
        }
    } else {
        maxSim = 0.0f;
        for (int32_t c = 0; c < numC; c++) {
            outProtoSim[c] = 0.0f;
            outBestProto[c] = 0;
        }
    }

    // 3. Prototype softmax
    float pTemp = ctx->protoTemp > 0.01f ? ctx->protoTemp : 0.11f;
    float invPTemp = 1.0f / pTemp;
    sv_softmax_proto_scalar(outProtoSim, maxSim, invPTemp, numC, outProtoProb);
    if (omitted) {
        for (int c = 0; c < numC; c++) {
            // Pad both ends beyond the polynomial exp approximation error,
            // including either side of its range-reduction boundaries.
            if ((omitted >> c) & 1)
                tailUpper[c] += .001f * pTemp;
            else
                tailUpper[c] = outProtoSim[c];
        }
        sv_softmax_proto_scalar(tailUpper, maxSim, invPTemp, numC, highProb);
        // The maximal class has unnormalized exp(0)==1. Equal reciprocals
        // certify identical rounded probabilities for every retained class.
        if (highProb[maxProtoClass] <= 0.0f) {
            mode = SV_FULL_VERDICT;
            goto retry_route;
        }
    }
    int verdict = sv_finalize_verdict(rawIn, ctx, outProtoSim, outProtoProb, outMLPProb, maxSim, maxProtoClass,
                                      metricMaxSim, activeMask, outMeta, residual, omitted,
                                      omitted ? highProb : NULL, mode, observed);
    if (verdict == SV_RETRY_FULL) {
        mode = SV_FULL_VERDICT;
        goto retry_route;
    }
    return verdict;
}

static int sv_predict_fused_scalar(const sv_infer_ctx_t* __restrict__ ctx, const float* __restrict__ rawIn,
                                    float* __restrict__ outProtoSim, int32_t* __restrict__ outBestProto,
                                    float* __restrict__ outProtoProb, float* __restrict__ outMLPProb,
                                    sv_infer_out_t* __restrict__ outMeta, const float* residual,
                                    sv_infer_mode mode, double* observed) {
    return sv_predict_fused_impl(ctx, rawIn, outProtoSim, outBestProto, outProtoProb, outMLPProb, outMeta,
                                 residual, mode, observed);
}

#if SV_HAVE_X86_RUNTIME_AVX2
// Pipelined groups use the same depth-interleaved split layout as the scalar
// kernel. A partial final group is packed tree-major.
SV_AVX2_INLINE int sv_tree_rows4(const sv_infer_ctx_t* ctx, const float* x, int usableD, int tree,
                                 const float** rows) {
    int count = ctx->treeCount - tree < 4 ? ctx->treeCount - tree : 4;
    unsigned leaf[4] = {0};
    for (int depth = 0; depth < ctx->treeDepth; depth++) {
        for (int i = 0; i < count; i++) {
            int off = count == 4 ? tree * ctx->treeDepth + 4 * depth + i : (tree + i) * ctx->treeDepth + depth;
            unsigned f = ctx->treeFeatIdx[off];
            leaf[i] = (leaf[i] << 1) | (f < (unsigned)usableD && x[f] > ctx->treeThresholds[off]);
        }
    }
    for (int i = 0; i < count; i++) {
        size_t row = ((size_t)(tree + i) << ctx->treeDepth) + leaf[i];
        rows[i] = ctx->treeLeafValues + row * ctx->treeClassStride;
        _mm_prefetch((const char*)rows[i], _MM_HINT_T0);
        _mm_prefetch((const char*)(rows[i] + 16), _MM_HINT_T0);
    }
    return count;
}

SV_AVX2_INLINE void sv_tree_v3_add_logits_avx2(const sv_infer_ctx_t* ctx, const float* x, int usableD,
                                               int mlpOut, float* logits) {
    if (ctx->treeClassStride != 32 || mlpOut != ctx->treeClasses || ctx->treeCount == 0) {
        sv_tree_v3_add_logits(ctx, x, usableD, mlpOut, logits);
        return;
    }
    // The logit buffer has 64 lanes. Explicitly initialize the unused part of
    // the fourth vector before its first read.
    for (int i = mlpOut; i < 32; i++)
        logits[i] = 0;
    __m256 l0 = _mm256_loadu_ps(logits), l1 = _mm256_loadu_ps(logits + 8);
    __m256 l2 = _mm256_loadu_ps(logits + 16), l3 = _mm256_loadu_ps(logits + 24);
    if (ctx->classBias) {
        l0 = _mm256_add_ps(l0, _mm256_load_ps(ctx->classBias));
        l1 = _mm256_add_ps(l1, _mm256_load_ps(ctx->classBias + 8));
        l2 = _mm256_add_ps(l2, _mm256_load_ps(ctx->classBias + 16));
        l3 = _mm256_add_ps(l3, _mm256_load_ps(ctx->classBias + 24));
    }
    const float* rows[2][4];
    int current = 0, count = sv_tree_rows4(ctx, x, usableD, 0, rows[0]);
    for (int tree = 0; tree < ctx->treeCount; tree += 4) {
        int next = tree + 4 < ctx->treeCount ? sv_tree_rows4(ctx, x, usableD, tree + 4, rows[current ^ 1]) : 0;
        for (int i = 0; i < count; i++) {
            const float* row = rows[current][i];
            l0 = _mm256_add_ps(l0, _mm256_load_ps(row));
            l1 = _mm256_add_ps(l1, _mm256_load_ps(row + 8));
            l2 = _mm256_add_ps(l2, _mm256_load_ps(row + 16));
            l3 = _mm256_add_ps(l3, _mm256_load_ps(row + 24));
        }
        current ^= 1;
        count = next;
    }
    _mm256_storeu_ps(logits, l0);
    _mm256_storeu_ps(logits + 8, l1);
    _mm256_storeu_ps(logits + 16, l2);
    _mm256_storeu_ps(logits + 24, l3);
}

SV_AVX2_INLINE float sv_sqrtf_avx2(float x) {
    return _mm_cvtss_f32(_mm_sqrt_ss(_mm_set_ss(x)));
}

SV_AVX2_INLINE double sv_sqrtd_avx2(double x) {
    return _mm_cvtsd_f64(_mm_sqrt_sd(_mm_setzero_pd(), _mm_set_sd(x)));
}

SV_AVX2_INLINE void sv_tier_unit_avx2(
    float* __restrict__ dst,
    const float* __restrict__ src,
    const float* __restrict__ intraW,
    int32_t D
) {
    for (int32_t base = 0; base + 64 <= D; base += 64) {
        __m256d sq0 = _mm256_setzero_pd();
        __m256d sq1 = _mm256_setzero_pd();
        for (int32_t off = 0; off < 64; off += 8) {
            __m256 v = _mm256_mul_ps(_mm256_loadu_ps(src + base + off), _mm256_loadu_ps(intraW + base + off));
            _mm256_storeu_ps(dst + base + off, v);
            __m256d d0 = _mm256_cvtps_pd(_mm256_castps256_ps128(v));
            __m256d d1 = _mm256_cvtps_pd(_mm256_extractf128_ps(v, 1));
            sq0 = _mm256_fmadd_pd(d0, d0, sq0);
            sq1 = _mm256_fmadd_pd(d1, d1, sq1);
        }
        __m256d s = _mm256_add_pd(sq0, sq1);
        __m128d lo = _mm256_castpd256_pd128(s);
        __m128d hi = _mm256_extractf128_pd(s, 1);
        __m128d sum2 = _mm_add_pd(lo, hi);
        double sq = _mm_cvtsd_f64(_mm_add_sd(sum2, _mm_unpackhi_pd(sum2, sum2)));
        if (sq > 1e-12) {
            __m256 vinv = _mm256_set1_ps((float)(1.0 / sv_sqrtd_avx2(sq)));
            for (int32_t off = 0; off < 64; off += 8) {
                _mm256_storeu_ps(dst + base + off, _mm256_mul_ps(_mm256_loadu_ps(dst + base + off), vinv));
            }
        } else {
            __m256 vz = _mm256_setzero_ps();
            for (int32_t off = 0; off < 64; off += 8) {
                _mm256_storeu_ps(dst + base + off, vz);
            }
        }
    }
}

SV_AVX2_INLINE void sv_prepare_mlp_input_avx2(
    float* __restrict__ dst,
    const float* __restrict__ raw,
    const float* __restrict__ unit,
    const uint8_t* __restrict__ dimKind,
    int32_t D,
    int32_t spaceKind
) {
    if (spaceKind == 1) { // SpacePayload
        int32_t lim = D < 88 ? D : 88;
        for (int32_t i = 0; i < lim; i++) {
            uint8_t k = dimKind[i];
            if (k == 0) {
                dst[i] = raw[i];
            } else if (k == 1) {
                dst[i] = unit[i] * 0.90f;
            } else {
                dst[i] = 0.0f;
            }
        }
        __m256 vz = _mm256_setzero_ps();
        int32_t i = lim;
        for (; i + 7 < D; i += 8) {
            _mm256_storeu_ps(dst + i, vz);
        }
        for (; i < D; i++) {
            dst[i] = 0.0f;
        }
    } else if (spaceKind == 2) { // SpaceFlow
        for (int32_t i = 0; i < D; i++) {
            if (i >= 88 && i <= 119) {
                dst[i] = raw[i] * 1.40f;
            } else if ((i >= 24 && i <= 39) || (i >= 60 && i <= 87)) {
                dst[i] = raw[i];
            } else if (i < 24) {
                dst[i] = raw[i] * 0.40f;
            } else {
                dst[i] = unit[i] * 0.15f;
            }
        }
    } else { // SpaceWire
        for (int32_t i = 0; i < D; i++) {
            if (i >= 128 && i <= 183) {
                dst[i] = raw[i] * 1.35f;
            } else if (dimKind[i] == 0) {
                dst[i] = raw[i] * 0.80f;
            } else if (i >= 184 && i <= 191) {
                dst[i] = unit[i] * 0.85f;
            } else {
                dst[i] = unit[i] * 0.25f;
            }
        }
    }
}

SV_AVX2_INLINE void sv_softmax_avx2(const float* __restrict__ scores, float maxV, float invT, int32_t n, float* __restrict__ out) {
    __m256 vmax = _mm256_set1_ps(maxV);
    __m256 vinv = _mm256_set1_ps(invT);
    __m256 vsum = _mm256_setzero_ps();
    int32_t c = 0;
    for (; c + 7 < n; c += 8) {
        __m256 v = _mm256_mul_ps(_mm256_sub_ps(_mm256_loadu_ps(scores + c), vmax), vinv);
        __m256 e = sv_fast_exp_avx2(v);
        _mm256_storeu_ps(out + c, e);
        vsum = _mm256_add_ps(vsum, e);
    }
    float sum = sv_hsum_avx2(vsum);
    for (; c < n; c++) {
        float e = sv_fast_expf((scores[c] - maxV) * invT);
        out[c] = e;
        sum += e;
    }
    if (sum > 0.0f) {
        float invSum = 1.0f / sum;
        __m256 vs = _mm256_set1_ps(invSum);
        c = 0;
        for (; c + 7 < n; c += 8) {
            _mm256_storeu_ps(out + c, _mm256_mul_ps(_mm256_loadu_ps(out + c), vs));
        }
        for (; c < n; c++) {
            out[c] *= invSum;
        }
    }
}

SV_AVX2_INLINE float sv_v3_forward_single_avx2(
    const float* __restrict__ x,
    int32_t D,
    int32_t usableD,
    int32_t R,
    int32_t RPad,
    int32_t H1,
    int32_t H1Pad,
    int32_t H2,
    int32_t H2Pad,
    int32_t C,
    int32_t SubK,
    float cosScale,
    float cosAlpha,
    const float* __restrict__ crossV,
    const float* __restrict__ crossVT,
    const float* __restrict__ crossU,
    const float* __restrict__ crossB,
    const float* __restrict__ W1,
    const float* __restrict__ W1T,
    const float* __restrict__ B1,
    const float* __restrict__ W2,
    const float* __restrict__ W2T,
    const float* __restrict__ B2,
    const float* __restrict__ W3,
    const float* __restrict__ B3,
    const float* __restrict__ subUnit,
    int32_t* __restrict__ nzIdx,
    float* __restrict__ nzVal,
    float* __restrict__ outLogits
) {
    int32_t nz = 0;
    for (int32_t d = 0; d < usableD; d++) {
        float v = x[d];
        if (v != 0.0f) {
            nzIdx[nz] = d;
            nzVal[nz] = v;
            nz++;
        }
    }

    // 1. Low-Rank DCN-v2 Cross Layer (register-resident YMM zc for R <= 16!)
    float xcNZ[256];
    if (R > 0 && crossU != NULL && crossB != NULL && crossVT != NULL && RPad == 16) {
        __m256 z0 = _mm256_setzero_ps();
        __m256 z1 = _mm256_setzero_ps();
        for (int32_t k = 0; k < nz; k++) {
            __m256 vx = _mm256_set1_ps(nzVal[k]);
            const float* __restrict__ col = crossVT + (size_t)nzIdx[k] * 16;
            z0 = _mm256_fmadd_ps(vx, _mm256_loadu_ps(col + 0), z0);
            z1 = _mm256_fmadd_ps(vx, _mm256_loadu_ps(col + 8), z1);
        }
        int32_t k = 0;
        for (; k + 3 < nz; k += 4) {
            int32_t d0 = nzIdx[k], d1 = nzIdx[k + 1], d2 = nzIdx[k + 2], d3 = nzIdx[k + 3];
            const float* __restrict__ u0 = crossU + (size_t)d0 * 16;
            const float* __restrict__ u1 = crossU + (size_t)d1 * 16;
            const float* __restrict__ u2 = crossU + (size_t)d2 * 16;
            const float* __restrict__ u3 = crossU + (size_t)d3 * 16;
            __m256 a0 = _mm256_fmadd_ps(_mm256_loadu_ps(u0 + 8), z1, _mm256_mul_ps(_mm256_loadu_ps(u0 + 0), z0));
            __m256 a1 = _mm256_fmadd_ps(_mm256_loadu_ps(u1 + 8), z1, _mm256_mul_ps(_mm256_loadu_ps(u1 + 0), z0));
            __m256 a2 = _mm256_fmadd_ps(_mm256_loadu_ps(u2 + 8), z1, _mm256_mul_ps(_mm256_loadu_ps(u2 + 0), z0));
            __m256 a3 = _mm256_fmadd_ps(_mm256_loadu_ps(u3 + 8), z1, _mm256_mul_ps(_mm256_loadu_ps(u3 + 0), z0));
            __m128 dots4 = sv_hsum4_avx2(a0, a1, a2, a3);
            float dv[4];
            _mm_storeu_ps(dv, dots4);
            xcNZ[k + 0] = nzVal[k + 0] * (1.0f + crossB[d0] + dv[0]);
            xcNZ[k + 1] = nzVal[k + 1] * (1.0f + crossB[d1] + dv[1]);
            xcNZ[k + 2] = nzVal[k + 2] * (1.0f + crossB[d2] + dv[2]);
            xcNZ[k + 3] = nzVal[k + 3] * (1.0f + crossB[d3] + dv[3]);
        }
        for (; k < nz; k++) {
            int32_t d = nzIdx[k];
            const float* __restrict__ ud = crossU + (size_t)d * 16;
            __m256 a = _mm256_fmadd_ps(_mm256_loadu_ps(ud + 8), z1, _mm256_mul_ps(_mm256_loadu_ps(ud + 0), z0));
            xcNZ[k] = nzVal[k] * (1.0f + crossB[d] + sv_hsum_avx2(a));
        }
    } else if (R > 0 && crossU != NULL && crossB != NULL && (crossVT != NULL || crossV != NULL)) {
        float zc[32];
        if (crossVT != NULL) {
            for (int32_t r = 0; r < RPad; r++) zc[r] = 0.0f;
            for (int32_t k = 0; k < nz; k++) {
                sv_axpy_f32_avx2(zc, nzVal[k], crossVT + (size_t)nzIdx[k] * (size_t)RPad, RPad);
            }
        } else {
            for (int32_t r = 0; r < R; r++) {
                const float* __restrict__ vr = crossV + (size_t)r * (size_t)D;
                float acc = 0.0f;
                for (int32_t k = 0; k < nz; k++) {
                    acc += vr[nzIdx[k]] * nzVal[k];
                }
                zc[r] = acc;
            }
        }
        for (int32_t k = 0; k < nz; k++) {
            int32_t d = nzIdx[k];
            float u = crossB[d] + sv_dot_f32_avx2(crossU + (size_t)d * (size_t)RPad, zc, R);
            xcNZ[k] = nzVal[k] * (1.0f + u);
        }
    } else {
        for (int32_t k = 0; k < nz; k++) {
            xcNZ[k] = nzVal[k];
        }
    }

    // 2. Layer 1: SiLU(W1 * x_cross + B1) — register-blocked 64/32/8-float tiles + AVX2 SiLU!
    float h1[192];
    if (W1T != NULL) {
        int32_t h0 = 0;
#if defined(SV_ENABLE_AVX2_TILES)
        if (H1Pad == 96 || H1Pad == 192)
            h0 = sv_wide_prefix(h1, W1T, H1Pad, B1, nzIdx, xcNZ, nz);
#endif
        for (; h0 + 63 < H1Pad; h0 += 64) {
            __m256 a0 = _mm256_loadu_ps(B1 + h0 + 0);
            __m256 a1 = _mm256_loadu_ps(B1 + h0 + 8);
            __m256 a2 = _mm256_loadu_ps(B1 + h0 + 16);
            __m256 a3 = _mm256_loadu_ps(B1 + h0 + 24);
            __m256 a4 = _mm256_loadu_ps(B1 + h0 + 32);
            __m256 a5 = _mm256_loadu_ps(B1 + h0 + 40);
            __m256 a6 = _mm256_loadu_ps(B1 + h0 + 48);
            __m256 a7 = _mm256_loadu_ps(B1 + h0 + 56);
            for (int32_t k = 0; k < nz; k++) {
                __m256 vx = _mm256_set1_ps(xcNZ[k]);
                const float* __restrict__ col = W1T + (size_t)nzIdx[k] * (size_t)H1Pad + h0;
                a0 = _mm256_fmadd_ps(vx, _mm256_loadu_ps(col + 0), a0);
                a1 = _mm256_fmadd_ps(vx, _mm256_loadu_ps(col + 8), a1);
                a2 = _mm256_fmadd_ps(vx, _mm256_loadu_ps(col + 16), a2);
                a3 = _mm256_fmadd_ps(vx, _mm256_loadu_ps(col + 24), a3);
                a4 = _mm256_fmadd_ps(vx, _mm256_loadu_ps(col + 32), a4);
                a5 = _mm256_fmadd_ps(vx, _mm256_loadu_ps(col + 40), a5);
                a6 = _mm256_fmadd_ps(vx, _mm256_loadu_ps(col + 48), a6);
                a7 = _mm256_fmadd_ps(vx, _mm256_loadu_ps(col + 56), a7);
            }
            _mm256_storeu_ps(h1 + h0 + 0,  sv_fast_silu_avx2(a0));
            _mm256_storeu_ps(h1 + h0 + 8,  sv_fast_silu_avx2(a1));
            _mm256_storeu_ps(h1 + h0 + 16, sv_fast_silu_avx2(a2));
            _mm256_storeu_ps(h1 + h0 + 24, sv_fast_silu_avx2(a3));
            _mm256_storeu_ps(h1 + h0 + 32, sv_fast_silu_avx2(a4));
            _mm256_storeu_ps(h1 + h0 + 40, sv_fast_silu_avx2(a5));
            _mm256_storeu_ps(h1 + h0 + 48, sv_fast_silu_avx2(a6));
            _mm256_storeu_ps(h1 + h0 + 56, sv_fast_silu_avx2(a7));
        }
        for (; h0 + 31 < H1Pad; h0 += 32) {
            __m256 a0 = _mm256_loadu_ps(B1 + h0 + 0);
            __m256 a1 = _mm256_loadu_ps(B1 + h0 + 8);
            __m256 a2 = _mm256_loadu_ps(B1 + h0 + 16);
            __m256 a3 = _mm256_loadu_ps(B1 + h0 + 24);
            for (int32_t k = 0; k < nz; k++) {
                __m256 vx = _mm256_set1_ps(xcNZ[k]);
                const float* __restrict__ col = W1T + (size_t)nzIdx[k] * (size_t)H1Pad + h0;
                a0 = _mm256_fmadd_ps(vx, _mm256_loadu_ps(col + 0), a0);
                a1 = _mm256_fmadd_ps(vx, _mm256_loadu_ps(col + 8), a1);
                a2 = _mm256_fmadd_ps(vx, _mm256_loadu_ps(col + 16), a2);
                a3 = _mm256_fmadd_ps(vx, _mm256_loadu_ps(col + 24), a3);
            }
            _mm256_storeu_ps(h1 + h0 + 0,  sv_fast_silu_avx2(a0));
            _mm256_storeu_ps(h1 + h0 + 8,  sv_fast_silu_avx2(a1));
            _mm256_storeu_ps(h1 + h0 + 16, sv_fast_silu_avx2(a2));
            _mm256_storeu_ps(h1 + h0 + 24, sv_fast_silu_avx2(a3));
        }
        for (; h0 < H1Pad; h0 += 8) {
            __m256 a0 = _mm256_loadu_ps(B1 + h0);
            for (int32_t k = 0; k < nz; k++) {
                __m256 vx = _mm256_set1_ps(xcNZ[k]);
                const float* __restrict__ col = W1T + (size_t)nzIdx[k] * (size_t)H1Pad + h0;
                a0 = _mm256_fmadd_ps(vx, _mm256_loadu_ps(col), a0);
            }
            _mm256_storeu_ps(h1 + h0, sv_fast_silu_avx2(a0));
        }
    } else {
        for (int32_t h = 0; h < H1; h++) {
            const float* __restrict__ row = W1 + (size_t)h * (size_t)D;
            float acc = B1[h];
            for (int32_t k = 0; k < nz; k++) {
                acc += row[nzIdx[k]] * xcNZ[k];
            }
            h1[h] = acc * sv_fast_sigmoidf(acc);
        }
    }

    // 3. Layer 2: SiLU(W2 * h1 + B2) + Residual Skip + L2 Norm (ALL 64 floats in 8 YMMs!)
    float h2[128];
    float ehat[128];
    float normSq = 1e-8f;
    if (W2T != NULL && H2 == 64 && H2Pad == 64 && H1 >= 64) {
        __m256 a0 = _mm256_loadu_ps(B2 + 0);
        __m256 a1 = _mm256_loadu_ps(B2 + 8);
        __m256 a2 = _mm256_loadu_ps(B2 + 16);
        __m256 a3 = _mm256_loadu_ps(B2 + 24);
        __m256 a4 = _mm256_loadu_ps(B2 + 32);
        __m256 a5 = _mm256_loadu_ps(B2 + 40);
        __m256 a6 = _mm256_loadu_ps(B2 + 48);
        __m256 a7 = _mm256_loadu_ps(B2 + 56);
        for (int32_t h = 0; h < H1; h++) {
            __m256 vh = _mm256_set1_ps(h1[h]);
            const float* __restrict__ col = W2T + (size_t)h * 64;
            a0 = _mm256_fmadd_ps(vh, _mm256_loadu_ps(col + 0), a0);
            a1 = _mm256_fmadd_ps(vh, _mm256_loadu_ps(col + 8), a1);
            a2 = _mm256_fmadd_ps(vh, _mm256_loadu_ps(col + 16), a2);
            a3 = _mm256_fmadd_ps(vh, _mm256_loadu_ps(col + 24), a3);
            a4 = _mm256_fmadd_ps(vh, _mm256_loadu_ps(col + 32), a4);
            a5 = _mm256_fmadd_ps(vh, _mm256_loadu_ps(col + 40), a5);
            a6 = _mm256_fmadd_ps(vh, _mm256_loadu_ps(col + 48), a6);
            a7 = _mm256_fmadd_ps(vh, _mm256_loadu_ps(col + 56), a7);
        }
        a0 = _mm256_add_ps(sv_fast_silu_avx2(a0), _mm256_loadu_ps(h1 + 0));
        a1 = _mm256_add_ps(sv_fast_silu_avx2(a1), _mm256_loadu_ps(h1 + 8));
        a2 = _mm256_add_ps(sv_fast_silu_avx2(a2), _mm256_loadu_ps(h1 + 16));
        a3 = _mm256_add_ps(sv_fast_silu_avx2(a3), _mm256_loadu_ps(h1 + 24));
        a4 = _mm256_add_ps(sv_fast_silu_avx2(a4), _mm256_loadu_ps(h1 + 32));
        a5 = _mm256_add_ps(sv_fast_silu_avx2(a5), _mm256_loadu_ps(h1 + 40));
        a6 = _mm256_add_ps(sv_fast_silu_avx2(a6), _mm256_loadu_ps(h1 + 48));
        a7 = _mm256_add_ps(sv_fast_silu_avx2(a7), _mm256_loadu_ps(h1 + 56));

        _mm256_storeu_ps(h2 + 0, a0);
        _mm256_storeu_ps(h2 + 8, a1);
        _mm256_storeu_ps(h2 + 16, a2);
        _mm256_storeu_ps(h2 + 24, a3);
        _mm256_storeu_ps(h2 + 32, a4);
        _mm256_storeu_ps(h2 + 40, a5);
        _mm256_storeu_ps(h2 + 48, a6);
        _mm256_storeu_ps(h2 + 56, a7);

        __m256 sq0 = _mm256_fmadd_ps(a0, a0, _mm256_mul_ps(a1, a1));
        __m256 sq1 = _mm256_fmadd_ps(a2, a2, _mm256_mul_ps(a3, a3));
        __m256 sq2 = _mm256_fmadd_ps(a4, a4, _mm256_mul_ps(a5, a5));
        __m256 sq3 = _mm256_fmadd_ps(a6, a6, _mm256_mul_ps(a7, a7));
        normSq += sv_hsum_avx2(_mm256_add_ps(_mm256_add_ps(sq0, sq1), _mm256_add_ps(sq2, sq3)));

        __m256 vinv = _mm256_set1_ps(1.0f / sv_sqrtf_avx2(normSq));
        _mm256_storeu_ps(ehat + 0,  _mm256_mul_ps(a0, vinv));
        _mm256_storeu_ps(ehat + 8,  _mm256_mul_ps(a1, vinv));
        _mm256_storeu_ps(ehat + 16, _mm256_mul_ps(a2, vinv));
        _mm256_storeu_ps(ehat + 24, _mm256_mul_ps(a3, vinv));
        _mm256_storeu_ps(ehat + 32, _mm256_mul_ps(a4, vinv));
        _mm256_storeu_ps(ehat + 40, _mm256_mul_ps(a5, vinv));
        _mm256_storeu_ps(ehat + 48, _mm256_mul_ps(a6, vinv));
        _mm256_storeu_ps(ehat + 56, _mm256_mul_ps(a7, vinv));
    } else {
        if (W2T != NULL) {
            for (int32_t j = 0; j < H2; j++) h2[j] = B2[j];
            for (int32_t h = 0; h < H1; h++) {
                sv_axpy_f32_avx2(h2, h1[h], W2T + (size_t)h * (size_t)H2Pad, H2);
            }
            for (int32_t j = 0; j < H2; j++) {
                float acc = h2[j];
                float v = acc * sv_fast_sigmoidf(acc);
                if (j < H1) v += h1[j];
                h2[j] = v;
                normSq += v * v;
            }
        } else {
            for (int32_t j = 0; j < H2; j++) {
                float acc = B2[j] + sv_dot_f32_avx2(W2 + (size_t)j * (size_t)H1, h1, H1);
                float v = acc * sv_fast_sigmoidf(acc);
                if (j < H1) v += h1[j];
                h2[j] = v;
                normSq += v * v;
            }
        }
        float invNorm = 1.0f / sv_sqrtf_avx2(normSq);
        for (int32_t j = 0; j < H2; j++) {
            ehat[j] = h2[j] * invNorm;
        }
        for (int32_t j = H2; j < H2Pad; j++) {
            h2[j] = 0.0f;
            ehat[j] = 0.0f;
        }
    }

    // 4. Dual Linear + Sub-Center Cosine Metric Head (4-way fused FMA + hsum4 when SubK == 3!)
    float linW = 1.0f - cosAlpha;
    float cosW = cosAlpha * cosScale;
    float bestMetricSim = -1.0f;

    if (SubK == 3 && subUnit != NULL && cosAlpha > 0.0f && H2Pad == 64) {
        for (int32_t c = 0; c < C; c++) {
            const float* __restrict__ wRow = W3 + (size_t)c * 64;
            const float* __restrict__ s0 = subUnit + ((size_t)c * 3 + 0) * 64;
            const float* __restrict__ s1 = subUnit + ((size_t)c * 3 + 1) * 64;
            const float* __restrict__ s2 = subUnit + ((size_t)c * 3 + 2) * 64;
            __m256 aLin = _mm256_setzero_ps();
            __m256 aS0 = _mm256_setzero_ps();
            __m256 aS1 = _mm256_setzero_ps();
            __m256 aS2 = _mm256_setzero_ps();
            for (int32_t j = 0; j < 64; j += 8) {
                __m256 vh = _mm256_loadu_ps(h2 + j);
                __m256 ve = _mm256_loadu_ps(ehat + j);
                aLin = _mm256_fmadd_ps(_mm256_loadu_ps(wRow + j), vh, aLin);
                aS0 = _mm256_fmadd_ps(_mm256_loadu_ps(s0 + j), ve, aS0);
                aS1 = _mm256_fmadd_ps(_mm256_loadu_ps(s1 + j), ve, aS1);
                aS2 = _mm256_fmadd_ps(_mm256_loadu_ps(s2 + j), ve, aS2);
            }
            float res4[4];
            _mm_storeu_ps(res4, sv_hsum4_avx2(aLin, aS0, aS1, aS2));
            float lin = B3[c] + res4[0];
            float bestCos = res4[1];
            if (res4[2] > bestCos) bestCos = res4[2];
            if (res4[3] > bestCos) bestCos = res4[3];
            if (bestCos > bestMetricSim) bestMetricSim = bestCos;
            outLogits[c] = linW * lin + cosW * bestCos;
        }
    } else {
        for (int32_t c = 0; c < C; c++) {
            float lin = B3[c] + sv_dot_f32_avx2(W3 + (size_t)c * (size_t)H2Pad, h2, H2);
            float bestCos = -1.0f;
            if (SubK > 0 && subUnit != NULL && cosAlpha > 0.0f) {
                const float* __restrict__ subBase = subUnit + (size_t)c * (size_t)SubK * (size_t)H2Pad;
                for (int32_t k = 0; k < SubK; k++) {
                    float dot = sv_dot_f32_avx2(subBase + (size_t)k * (size_t)H2Pad, ehat, H2);
                    if (dot > bestCos) bestCos = dot;
                }
                if (bestCos > bestMetricSim) bestMetricSim = bestCos;
                outLogits[c] = linW * lin + cosW * bestCos;
            } else {
                outLogits[c] = lin;
            }
        }
    }
    return bestMetricSim;
}

static __attribute__((target("avx2,fma"))) int
sv_predict_fused_avx2_work(const sv_infer_ctx_t* __restrict__ ctx, const float* __restrict__ rawIn,
                           float* __restrict__ dots, float* __restrict__ outProtoSim,
                           int32_t* __restrict__ outBestProto, float* __restrict__ outProtoProb,
                           float* __restrict__ outMLPProb, sv_infer_out_t* __restrict__ outMeta,
                           const float* residual, sv_infer_mode mode, double* observed) {
    const int32_t D = ctx->D;
    const int32_t numC = ctx->numC;
    const int32_t totalP = ctx->totalProtos;
    const int32_t pStride = ctx->protoStride > 0 ? ctx->protoStride : totalP;

    float u[256];
    sv_tier_unit_avx2(u, rawIn, ctx->intraWeights, D);

    int32_t activeMask = 0;
    int32_t numBlocks = D / 64;
    double da = 0.0;
    const float* __restrict__ fw = ctx->featureWeights;
    int32_t nzIdx[256];
    float nzVal[256];
    int32_t nz = 0;

    float metricMaxSim = -1.0f;
    if (ctx->headMode >= 2 && ctx->mlpOut > 0) {
        float x[256];
        sv_prepare_mlp_input_avx2(x, rawIn, u, ctx->dimKind, D, ctx->spaceKind);
        int32_t mlpOut = ctx->mlpOut;
        int32_t usableD = D < ctx->mlpInDim ? D : ctx->mlpInDim;
        float logits[64];

        if (ctx->headMode == 2) {
            int32_t H = ctx->v2H;
            float hidden[192];
            for (int32_t h = 0; h < H; h++)
                hidden[h] = ctx->v2B1[h];
            const float* __restrict__ w1t = ctx->v2W1T;
            for (int32_t d = 0; d < usableD; d++) {
                float xd = x[d];
                if (xd == 0.0f)
                    continue;
                sv_axpy_f32_avx2(hidden, xd, w1t + (size_t)d * (size_t)H, H);
            }
            for (int32_t c = 0; c < mlpOut; c++)
                logits[c] = ctx->v2B2[c];
            const float* __restrict__ w2t = ctx->v2W2T;
            for (int32_t h = 0; h < H; h++) {
                float hh = hidden[h];
                if (hh <= 0.0f)
                    continue;
                sv_axpy_f32_avx2(logits, hh, w2t + (size_t)h * (size_t)mlpOut, mlpOut);
            }
        } else {
            metricMaxSim = sv_v3_forward_single_avx2(
                x, ctx->mlpInDim, usableD, ctx->v3Rank, ctx->v3RankPad > 0 ? ctx->v3RankPad : ctx->v3Rank,
                ctx->v3H1, ctx->v3H1Pad > 0 ? ctx->v3H1Pad : ctx->v3H1, ctx->v3H2,
                ctx->v3H2Pad > 0 ? ctx->v3H2Pad : ctx->v3H2, mlpOut, ctx->v3SubK, ctx->v3CosScale,
                ctx->v3CosAlpha, ctx->v3CrossV, ctx->v3CrossVT, ctx->v3CrossU, ctx->v3CrossB, ctx->v3W1,
                ctx->v3W1T, ctx->v3B1, ctx->v3W2, ctx->v3W2T, ctx->v3B2, ctx->v3W3, ctx->v3B3, ctx->v3SubUnit,
                nzIdx, nzVal, logits);
        }

        sv_tree_v3_add_logits_avx2(ctx, x, usableD, mlpOut, logits);

        float invMTemp = ctx->mlpTemp > 0.05f ? (1.0f / ctx->mlpTemp) : 1.0f;
        float maxL = -1e30f;
        for (int32_t c = 0; c < mlpOut; c++) {
            if (logits[c] > maxL)
                maxL = logits[c];
        }
        sv_softmax_avx2(logits, maxL, invMTemp, mlpOut, outMLPProb);
    }

    for (int32_t b = 0; b < numBlocks && b < 4; b++) {
        int32_t base = b * 64;
        if (b > 0) {
            float qEnergy = sv_dot_f32_avx2(u + base, u + base, 64);
            if (qEnergy < 1e-10f) {
                continue;
            }
        }
        activeMask |= (1 << b);
        for (int32_t off = 0; off < 64; off++) {
            float a = u[base + off];
            if (a != 0.0f) {
                float wa = fw[base + off] * a;
                da += (double)wa * (double)a;
                if (wa != 0.0f) {
                    nzIdx[nz] = base + off;
                    nzVal[nz] = wa;
                    nz++;
                }
            }
        }
    }

    // 2. Register-blocked 64-float (8 YMM) sparse prototype GEMV (zero dots reloads!)
    float tailUpper[64], highProb[64];
    uint64_t omitted;
retry_route:
    omitted = 0;
    float maxSim = -1.0f;
    int32_t maxProtoClass = 0;
    if (ctx->routeRadius && activeMask > 0 && da >= 1e-12) {
        sv_proto_routed(ctx, nzIdx, nzVal, nz, activeMask, (float)(1.0 / sqrt(da)), outProtoSim, outBestProto,
                        &maxSim, &maxProtoClass, rawIn, mode == SV_FAST_VERDICT && ctx->mlpOut == ctx->numC ? outMLPProb : NULL,
                        residual, &omitted, tailUpper);
    } else if (totalP > 0 && totalP <= 1024 && activeMask > 0 && da >= 1e-12) {
        const float* __restrict__ pColT = ctx->protoColT;
        int32_t p0 = 0;
#if defined(SV_ENABLE_AVX2_TILES)
        if (pStride >= totalP && pStride <= 1024)
            p0 = sv_wide_prefix(dots, pColT, pStride, NULL, nzIdx, nzVal, nz);
#endif
        for (; p0 + 63 < pStride; p0 += 64) {
            __m256 a0 = _mm256_setzero_ps();
            __m256 a1 = _mm256_setzero_ps();
            __m256 a2 = _mm256_setzero_ps();
            __m256 a3 = _mm256_setzero_ps();
            __m256 a4 = _mm256_setzero_ps();
            __m256 a5 = _mm256_setzero_ps();
            __m256 a6 = _mm256_setzero_ps();
            __m256 a7 = _mm256_setzero_ps();
            for (int32_t k = 0; k < nz; k++) {
                __m256 vw = _mm256_set1_ps(nzVal[k]);
                const float* __restrict__ col = pColT + (size_t)nzIdx[k] * (size_t)pStride + p0;
                a0 = _mm256_fmadd_ps(vw, _mm256_loadu_ps(col + 0), a0);
                a1 = _mm256_fmadd_ps(vw, _mm256_loadu_ps(col + 8), a1);
                a2 = _mm256_fmadd_ps(vw, _mm256_loadu_ps(col + 16), a2);
                a3 = _mm256_fmadd_ps(vw, _mm256_loadu_ps(col + 24), a3);
                a4 = _mm256_fmadd_ps(vw, _mm256_loadu_ps(col + 32), a4);
                a5 = _mm256_fmadd_ps(vw, _mm256_loadu_ps(col + 40), a5);
                a6 = _mm256_fmadd_ps(vw, _mm256_loadu_ps(col + 48), a6);
                a7 = _mm256_fmadd_ps(vw, _mm256_loadu_ps(col + 56), a7);
            }
            _mm256_storeu_ps(dots + p0 + 0, a0);
            _mm256_storeu_ps(dots + p0 + 8, a1);
            _mm256_storeu_ps(dots + p0 + 16, a2);
            _mm256_storeu_ps(dots + p0 + 24, a3);
            _mm256_storeu_ps(dots + p0 + 32, a4);
            _mm256_storeu_ps(dots + p0 + 40, a5);
            _mm256_storeu_ps(dots + p0 + 48, a6);
            _mm256_storeu_ps(dots + p0 + 56, a7);
        }
        for (; p0 + 31 < pStride; p0 += 32) {
            __m256 a0 = _mm256_setzero_ps();
            __m256 a1 = _mm256_setzero_ps();
            __m256 a2 = _mm256_setzero_ps();
            __m256 a3 = _mm256_setzero_ps();
            for (int32_t k = 0; k < nz; k++) {
                __m256 vw = _mm256_set1_ps(nzVal[k]);
                const float* __restrict__ col = pColT + (size_t)nzIdx[k] * (size_t)pStride + p0;
                a0 = _mm256_fmadd_ps(vw, _mm256_loadu_ps(col + 0), a0);
                a1 = _mm256_fmadd_ps(vw, _mm256_loadu_ps(col + 8), a1);
                a2 = _mm256_fmadd_ps(vw, _mm256_loadu_ps(col + 16), a2);
                a3 = _mm256_fmadd_ps(vw, _mm256_loadu_ps(col + 24), a3);
            }
            _mm256_storeu_ps(dots + p0 + 0, a0);
            _mm256_storeu_ps(dots + p0 + 8, a1);
            _mm256_storeu_ps(dots + p0 + 16, a2);
            _mm256_storeu_ps(dots + p0 + 24, a3);
        }
        for (; p0 + 7 < pStride; p0 += 8) {
            __m256 a0 = _mm256_setzero_ps();
            for (int32_t k = 0; k < nz; k++) {
                __m256 vw = _mm256_set1_ps(nzVal[k]);
                const float* __restrict__ col = pColT + (size_t)nzIdx[k] * (size_t)pStride + p0;
                a0 = _mm256_fmadd_ps(vw, _mm256_loadu_ps(col), a0);
            }
            _mm256_storeu_ps(dots + p0, a0);
        }
        for (; p0 < totalP; p0++) {
            float s = 0.0f;
            for (int32_t k = 0; k < nz; k++) {
                s += nzVal[k] * pColT[(size_t)nzIdx[k] * (size_t)pStride + p0];
            }
            dots[p0] = s;
        }

        float invDA = (float)(1.0 / sv_sqrtd_avx2(da));
        const float* __restrict__ invNorms = ctx->protoInvNorm + (size_t)activeMask * (size_t)totalP;
        const int32_t* __restrict__ cOff = ctx->classProtoOff;
        for (int32_t c = 0; c < numC; c++) {
            int32_t pStart = cOff[c];
            int32_t pEnd = cOff[c + 1];
            float best = -1.0f;
            int32_t bIdx = 0;
            for (int32_t pFlat = pStart; pFlat < pEnd; pFlat++) {
                float sim = dots[pFlat] * invDA * invNorms[pFlat];
                if (sim > best) {
                    best = sim;
                    bIdx = pFlat - pStart;
                }
            }
            outProtoSim[c] = best;
            outBestProto[c] = bIdx;
            if (best > maxSim) {
                maxSim = best;
                maxProtoClass = c;
            }
        }
    } else {
        maxSim = 0.0f;
        for (int32_t c = 0; c < numC; c++) {
            outProtoSim[c] = 0.0f;
            outBestProto[c] = 0;
        }
    }

    float pTemp = ctx->protoTemp > 0.01f ? ctx->protoTemp : 0.11f;
    float invPTemp = 1.0f / pTemp;
    if (numC == 1) {
        float v = (maxSim - 0.55f) / 0.45f;
        outProtoProb[0] = v > 0.0f ? v : 0.0f;
    } else {
        sv_softmax_avx2(outProtoSim, maxSim, invPTemp, numC, outProtoProb);
    }
    if (omitted) {
        for (int c = 0; c < numC; c++) {
            // Pad both ends beyond the polynomial exp approximation error,
            // including either side of its range-reduction boundaries.
            if ((omitted >> c) & 1)
                tailUpper[c] += .001f * pTemp;
            else
                tailUpper[c] = outProtoSim[c];
        }
        sv_softmax_avx2(tailUpper, maxSim, invPTemp, numC, highProb);
        // The maximal class has unnormalized exp(0)==1. Equal reciprocals
        // certify identical rounded probabilities for every retained class.
        if (highProb[maxProtoClass] <= 0.0f) {
            mode = SV_FULL_VERDICT;
            goto retry_route;
        }
    }
    int verdict = sv_finalize_verdict(rawIn, ctx, outProtoSim, outProtoProb, outMLPProb, maxSim, maxProtoClass,
                                      metricMaxSim, activeMask, outMeta, residual, omitted,
                                      omitted ? highProb : NULL, mode, observed);
    if (verdict == SV_RETRY_FULL) {
        mode = SV_FULL_VERDICT;
        goto retry_route;
    }
    return verdict;
}
#endif

void sv_predict_fused(
    const sv_infer_ctx_t* ctx,
    const float* rawIn,
    float* outProtoSim,
    int32_t* outBestProto,
    float* outProtoProb,
    float* outMLPProb,
    sv_infer_out_t* outMeta
) {
#if SV_HAVE_X86_RUNTIME_AVX2
    if (sv_cpu_has_avx2_fma()) {
        float dots[1024];
        sv_predict_fused_avx2_work(ctx, rawIn, dots, outProtoSim, outBestProto, outProtoProb, outMLPProb,
                                   outMeta, NULL, SV_FULL_VERDICT, NULL);
        return;
    }
#endif
    sv_predict_fused_scalar(ctx, rawIn, outProtoSim, outBestProto, outProtoProb, outMLPProb, outMeta, NULL,
                            SV_FULL_VERDICT, NULL);
}

static int sv_forward_scratch(const sv_infer_ctx_t* ctx, sv_infer_scratch_t* sc, const float* residual,
                              sv_infer_mode mode, double* observed) {
#if SV_HAVE_X86_RUNTIME_AVX2
    if (sv_cpu_has_avx2_fma()) {
        return sv_predict_fused_avx2_work(ctx, sc->rawIn, sc->dots, sc->outProtoSim, sc->outBestProto,
                                          sc->outProtoProb, sc->outMLPProb, &sc->outMeta, residual, mode, observed);
    }
#endif
    return sv_predict_fused_scalar(ctx, sc->rawIn, sc->outProtoSim, sc->outBestProto, sc->outProtoProb,
                                   sc->outMLPProb, &sc->outMeta, residual, mode, observed);
}

void sv_predict_fused_scratch(const sv_infer_ctx_t* ctx, sv_infer_scratch_t* sc) {
    sv_forward_scratch(ctx, sc, NULL, SV_FULL_VERDICT, NULL);
}

void sv_predict_heads_scratch(const sv_infer_ctx_t* ctx, sv_infer_scratch_t* sc, int logarithmic) {
    sv_forward_scratch(ctx, sc, NULL, SV_HEADS_ONLY, NULL);
    if (logarithmic) {
        // Full inference retains double precision for the caller's residuals and vetoes.
        for (int c = 0; c < ctx->numC; c++) {
            double p = sc->outProtoProb[c];
            sc->logProtoProb[c] = log(p < 1e-30 ? 1e-30 : p);
        }
        for (int c = 0; c < ctx->mlpOut; c++) {
            double p = sc->outMLPProb[c];
            sc->logMLPProb[c] = log(p < 1e-30 ? 1e-30 : p);
        }
    }
}

// A zero primitive score alone cannot certify a benign classification. Only
// reuse a complete verdict for an identical vector under the same model. A
// scratch is exclusively owned throughout inference, including an entire batch.
int sv_predict_checked(const sv_infer_ctx_t* ctx, sv_infer_scratch_t* sc, const uint8_t* payload,
                       size_t length) {
    return sv_predict_observed(ctx, sc, payload, length, NULL);
}

int sv_predict_observed(const sv_infer_ctx_t* ctx, sv_infer_scratch_t* sc, const uint8_t* payload,
                        size_t length, double* observed) {
    if (observed != NULL)
        observed[0] = -1; // A verdict cache hit has no underlying score rows.
    if (length && sv_has_lexical(ctx)) {
        float residual[64] = {0};
        sv_lexical_project(ctx, payload, length, residual);
        if (sv_forward_scratch(ctx, sc, residual, SV_FAST_VERDICT, observed) != SV_NEAR_TIE)
            return 0;
        // Prototype products are dead after the forward pass.
        memcpy(sc->dots, residual, sizeof(residual));
        return 1;
    }
    size_t bytes = (size_t)ctx->D * sizeof(float);
    if (ctx->generation && ctx->generation == sc->benignGeneration &&
        !memcmp(sc->rawIn, sc->benignInput, bytes)) {
        sc->outMeta = sc->benignVerdict;
        return 0;
    }
    if (sv_forward_scratch(ctx, sc, NULL, SV_FAST_VERDICT, observed) == SV_NEAR_TIE) {
        if (length)
            memset(sc->dots, 0, 64 * sizeof(float));
        return 1; // Never cache an unresolved tie.
    }
    int winner = sc->outMeta.winIdx;
    if (ctx->spaceKind != 1 || ctx->classIsAttack[winner])
        return 0;
    static const float zero[24] = {0};
    const float* x = sc->rawIn;
    if (x[7] || x[61] || x[63] || memcmp(x + 16, zero, 24 * sizeof(float)))
        return 0;
    if (ctx->D >= 128 && (memcmp(x + 64, zero, 12 * sizeof(float)) || memcmp(x + 82, zero, 6 * sizeof(float))))
        return 0;
    memcpy(sc->benignInput, x, bytes);
    sc->benignVerdict = sc->outMeta;
    sc->benignGeneration = ctx->generation;
    return 0;
}

void sv_predict_verdict_scratch(const sv_infer_ctx_t* ctx, sv_infer_scratch_t* sc, const uint8_t* payload,
                                size_t length) {
    (void)sv_predict_checked(ctx, sc, payload, length);
}

size_t sv_predict_2x_checked(const sv_infer_ctx_t* ctx, sv_infer_scratch_t* sc,
                             const float* vecs, size_t first, size_t count, sv_infer_out_t* results,
                             const sv_infer_ctx_t* vectorCtx, const uint8_t* bytes, const size_t* ends) {
    int width = ctx->D < 128 ? ctx->D : 128;
    if (ctx->D > width) {
        memset(sc->rawIn + width, 0, (ctx->D - width) * sizeof(float));
    }
    for (size_t i = first; i < count; i++) {
        memcpy(sc->rawIn, vecs + i * 128, width * sizeof(float));
        size_t start = i && ends ? ends[i - 1] : 0;
        size_t length = ends ? ends[i] - start : 0;
        int tie = sv_predict_checked(length ? ctx : vectorCtx, sc, length ? bytes + start : NULL, length);
        results[i] = sc->outMeta;
        if (tie)
            return i;
    }
    return count;
}

void sv_predict_2x_batch(const sv_infer_ctx_t* ctx, sv_infer_scratch_t* sc, const float* vecs, size_t count,
                         sv_infer_out_t* results, const sv_infer_ctx_t* vectorCtx, const uint8_t* bytes,
                         const size_t* ends) {
    size_t first = 0;
    while (first < count) {
        size_t tie = sv_predict_2x_checked(ctx, sc, vecs, first, count, results, vectorCtx, bytes, ends);
        if (tie == count)
            break;
        first = tie + 1;
    }
}

SV_ALWAYS_INLINE void sv_v3_forward_batch_impl(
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
    const float* __restrict__ X,
    const float* __restrict__ crossV,
    const float* __restrict__ crossU,
    const float* __restrict__ crossB,
    const float* __restrict__ W1,
    const float* __restrict__ B1,
    const float* __restrict__ W2,
    const float* __restrict__ B2,
    const float* __restrict__ W3,
    const float* __restrict__ B3,
    const float* __restrict__ subUnit,
    float* __restrict__ outProbs
) {
    float logits[64];
    for (int32_t i = 0; i < N; i++) {
        const float* __restrict__ xi = X + (size_t)i * (size_t)D;
        sv_v3_forward_single(
            xi, D, D, R, R, H1, H1, H2, H2, C, SubK, cosScale, cosAlpha,
            crossV, NULL, crossU, crossB, W1, NULL, B1, W2, NULL, B2, W3, B3, subUnit, logits
        );
        float* __restrict__ dst = outProbs + (size_t)i * (size_t)C;
        if (temperature <= 0.0f) {
            for (int32_t c = 0; c < C; c++) {
                dst[c] = logits[c];
            }
        } else {
            float invT = 1.0f / temperature;
            float maxL = -1e30f;
            for (int32_t c = 0; c < C; c++) {
                logits[c] *= invT;
                if (logits[c] > maxL) maxL = logits[c];
            }
            float sumE = 0.0f;
            for (int32_t c = 0; c < C; c++) {
                float e = sv_fast_expf(logits[c] - maxL);
                dst[c] = e;
                sumE += e;
            }
            float invS = sumE > 0.0f ? (1.0f / sumE) : 0.0f;
            for (int32_t c = 0; c < C; c++) {
                dst[c] *= invS;
            }
        }
    }
}

static void sv_v3_forward_batch_scalar(
    int32_t N, int32_t D, int32_t R, int32_t H1, int32_t H2, int32_t C, int32_t SubK,
    float cosScale, float cosAlpha, float temperature,
    const float* X, const float* crossV, const float* crossU, const float* crossB,
    const float* W1, const float* B1, const float* W2, const float* B2,
    const float* W3, const float* B3, const float* subUnit, float* outProbs
) {
    sv_v3_forward_batch_impl(N, D, R, H1, H2, C, SubK, cosScale, cosAlpha, temperature,
                             X, crossV, crossU, crossB, W1, B1, W2, B2, W3, B3, subUnit, outProbs);
}

#if SV_HAVE_X86_RUNTIME_AVX2
static __attribute__((target("avx2,fma"))) void sv_v3_forward_batch_avx2(
    int32_t N, int32_t D, int32_t R, int32_t H1, int32_t H2, int32_t C, int32_t SubK,
    float cosScale, float cosAlpha, float temperature,
    const float* X, const float* crossV, const float* crossU, const float* crossB,
    const float* W1, const float* B1, const float* W2, const float* B2,
    const float* W3, const float* B3, const float* subUnit, float* outProbs
) {
    sv_v3_forward_batch_impl(N, D, R, H1, H2, C, SubK, cosScale, cosAlpha, temperature,
                             X, crossV, crossU, crossB, W1, B1, W2, B2, W3, B3, subUnit, outProbs);
}
#endif

void sv_v3_forward_batch(
    int32_t N, int32_t D, int32_t R, int32_t H1, int32_t H2, int32_t C, int32_t SubK,
    float cosScale, float cosAlpha, float temperature,
    const float* X, const float* crossV, const float* crossU, const float* crossB,
    const float* W1, const float* B1, const float* W2, const float* B2,
    const float* W3, const float* B3, const float* subUnit, float* outProbs
) {
#if SV_HAVE_X86_RUNTIME_AVX2
    if (sv_cpu_has_avx2_fma()) {
        sv_v3_forward_batch_avx2(N, D, R, H1, H2, C, SubK, cosScale, cosAlpha, temperature,
                                 X, crossV, crossU, crossB, W1, B1, W2, B2, W3, B3, subUnit, outProbs);
        return;
    }
#endif
    sv_v3_forward_batch_scalar(N, D, R, H1, H2, C, SubK, cosScale, cosAlpha, temperature,
                               X, crossV, crossU, crossB, W1, B1, W2, B2, W3, B3, subUnit, outProbs);
}

SV_ALWAYS_INLINE void sv_train_v3_sample_pass(
    const sv_train_v3_ctx_t* __restrict__ ctx,
    const float* __restrict__ x,
    int32_t y,
    uint8_t isHardNeg,
    const float* __restrict__ softTgt,
    int32_t activeD,
    float lossScale,
    float cosM,
    float sinM,
    float thresh,
    float mm
) {
    const int32_t D = ctx->D;
    const int32_t R = ctx->R;
    const int32_t H1 = ctx->H1;
    const int32_t H2 = ctx->H2;
    const int32_t C = ctx->C;
    const int32_t SubK = ctx->SubK;

    // Bind restrict locals so GCC/Clang emit 8-wide AVX2+FMA instructions on all inner loops!
    const float* __restrict__ crossV = ctx->crossV;
    const float* __restrict__ crossU = ctx->crossU;
    const float* __restrict__ crossB = ctx->crossB;
    const float* __restrict__ W1 = ctx->W1;
    const float* __restrict__ B1 = ctx->B1;
    const float* __restrict__ W2 = ctx->W2;
    const float* __restrict__ B2 = ctx->B2;
    const float* __restrict__ W3 = ctx->W3;
    const float* __restrict__ B3 = ctx->B3;
    const float* __restrict__ subUnit = ctx->subUnit;

    float* __restrict__ gCrossV = ctx->gCrossV;
    float* __restrict__ gCrossU = ctx->gCrossU;
    float* __restrict__ gCrossB = ctx->gCrossB;
    float* __restrict__ gW1 = ctx->gW1;
    float* __restrict__ gB1 = ctx->gB1;
    float* __restrict__ gW2 = ctx->gW2;
    float* __restrict__ gB2 = ctx->gB2;
    float* __restrict__ gW3 = ctx->gW3;
    float* __restrict__ gB3 = ctx->gB3;
    float* __restrict__ gSub = ctx->gSub;

    int32_t nzIdx[256];
    float nzVal[256];
    int32_t nz = 0;
    for (int32_t d = 0; d < activeD; d++) {
        float v = x[d];
        if (v != 0.0f) {
            nzIdx[nz] = d;
            nzVal[nz] = v;
            nz++;
        }
    }
    if (nz == 0) return;

    // 1. Cross forward
    float zc[32];
    float xcNZ[256];
    if (R > 0) {
        for (int32_t r = 0; r < R; r++) {
            const float* __restrict__ vr = crossV + (size_t)r * (size_t)D;
            float acc = 0.0f;
            for (int32_t k = 0; k < nz; k++) {
                acc += vr[nzIdx[k]] * nzVal[k];
            }
            zc[r] = acc;
        }
        for (int32_t k = 0; k < nz; k++) {
            int32_t d = nzIdx[k];
            const float* __restrict__ ud = crossU + (size_t)d * (size_t)R;
            float u = crossB[d] + sv_dot_f32(ud, zc, R);
            xcNZ[k] = nzVal[k] * (1.0f + u);
        }
    } else {
        for (int32_t k = 0; k < nz; k++) {
            xcNZ[k] = nzVal[k];
        }
    }

    // 2. Layer 1 SiLU
    float sig1[192], h1[192];
    for (int32_t h = 0; h < H1; h++) {
        const float* __restrict__ row = W1 + (size_t)h * (size_t)D;
        float acc = B1[h];
        for (int32_t k = 0; k < nz; k++) {
            acc += row[nzIdx[k]] * xcNZ[k];
        }
        float sg = sv_fast_sigmoidf(acc);
        sig1[h] = sg;
        h1[h] = acc * sg;
    }

    // 3. Layer 2 ResSiLU
    float sig2[128], silu2[128], h2[128];
    float normSq = 1e-8f;
    for (int32_t j = 0; j < H2; j++) {
        const float* __restrict__ row = W2 + (size_t)j * (size_t)H1;
        float acc = B2[j] + sv_dot_f32(row, h1, H1);
        float sg = sv_fast_sigmoidf(acc);
        sig2[j] = sg;
        float sv = acc * sg;
        silu2[j] = sv;
        float v = sv + (j < H1 ? h1[j] : 0.0f);
        h2[j] = v;
        normSq += v * v;
    }

    float invNorm = 1.0f / sqrtf(normSq);
    float ehat[128];
    for (int32_t j = 0; j < H2; j++) {
        ehat[j] = h2[j] * invNorm;
    }

    // 4. Dual Linear + Sub-Center ArcFace / Cosine Head + Logit Adjustment
    float linW = 1.0f - ctx->cosAlpha;
    float cosW = ctx->cosAlpha * ctx->cosScale;
    float rawLogits[64];
    float adjLogits[64];
    int32_t bestSub[64];
    float dPhiDSy = 1.0f;

    float maxAdj = -1e30f;
    for (int32_t c = 0; c < C; c++) {
        const float* __restrict__ wRow = W3 + (size_t)c * (size_t)H2;
        float lin = B3[c] + sv_dot_f32(wRow, h2, H2);
        float bCos = -1.0f;
        int32_t bK = 0;
        if (SubK > 0 && ctx->cosAlpha > 0.0f) {
            const float* __restrict__ subBase = subUnit + (size_t)c * (size_t)SubK * (size_t)H2;
            for (int32_t k = 0; k < SubK; k++) {
                const float* __restrict__ sk = subBase + (size_t)k * (size_t)H2;
                float dot = sv_dot_f32(sk, ehat, H2);
                if (dot > bCos) {
                    bCos = dot;
                    bK = k;
                }
            }
        }
        bestSub[c] = bK;

        float effCos = bCos;
        if (c == y && SubK > 0 && ctx->cosAlpha > 0.0f && ctx->arcMargin > 0.0f) {
            float sy = bCos;
            if (sy > 0.9995f) sy = 0.9995f;
            if (sy < -0.9995f) sy = -0.9995f;
            if (sy > thresh) {
                float sinTh = sqrtf(1.0f - sy * sy);
                effCos = sy * cosM - sinTh * sinM;
                dPhiDSy = cosM + (sy / (sinTh + 1e-4f)) * sinM;
                if (dPhiDSy < 0.2f) dPhiDSy = 0.2f;
                if (dPhiDSy > 3.5f) dPhiDSy = 3.5f;
            } else {
                effCos = sy - mm;
                dPhiDSy = 1.0f;
            }
        }
        float baseL = (SubK > 0 && ctx->cosAlpha > 0.0f) ? (linW * lin + cosW * effCos) : lin;
        rawLogits[c] = (SubK > 0 && ctx->cosAlpha > 0.0f) ? (linW * lin + cosW * bCos) : lin;
        float aL = baseL + ctx->logitAdjTau * ctx->logPrior[c];
        adjLogits[c] = aL;
        if (aL > maxAdj) maxAdj = aL;
    }

    float probs[64];
    float sumExp = 0.0f;
    for (int32_t c = 0; c < C; c++) {
        float e = sv_fast_expf(adjLogits[c] - maxAdj);
        probs[c] = e;
        sumExp += e;
    }
    float invSum = sumExp > 0.0f ? (1.0f / sumExp) : 0.0f;
    float atkProb = 0.0f;
    for (int32_t c = 0; c < C; c++) {
        probs[c] *= invSum;
        if (ctx->isAttack[c]) {
            atkProb += probs[c];
        }
    }

    // 5. Hard-Negative Focal Loss + Direct WAF FP Barrier + Optional KD Distillation
    float py = probs[y];
    float focal = 1.0f;
    if (ctx->focalGamma > 0.0f) {
        float om = 1.0f - py;
        if (om < 0.02f) om = 0.02f;
        focal = (ctx->focalGamma == 1.5f) ? (om * sqrtf(om) * 1.55f) : (powf(om, ctx->focalGamma) * 1.55f);
    }
    float hnMult = 1.0f;
    if (!ctx->isAttack[y]) {
        if (isHardNeg) hnMult += 0.65f;
        if (atkProb > 0.10f) hnMult += ctx->hardNegBoost * atkProb;
    }
    float hardScale = (softTgt != NULL && ctx->distillAlpha > 0.0f) ? (1.0f - ctx->distillAlpha) : 1.0f;
    float sampleW = ctx->classW[y] * focal * hnMult * lossScale * hardScale;

    float offSmooth = ctx->labelSmooth / (float)C;
    float onSmooth = (1.0f - ctx->labelSmooth) + offSmooth;

    float dLogits[64];
    for (int32_t c = 0; c < C; c++) {
        float tgt = (c == y) ? onSmooth : offSmooth;
        dLogits[c] = (probs[c] - tgt) * sampleW;
    }

    if (!ctx->isAttack[y] && activeD >= 128 && atkProb > 0.03f && ctx->hardNegBoost > 0.0f) {
        float fpScale = ctx->hardNegBoost * 0.72f * ctx->classW[y] * lossScale;
        if (isHardNeg) fpScale *= 1.45f;
        for (int32_t c = 0; c < C; c++) {
            if (ctx->isAttack[c]) {
                dLogits[c] += probs[c] * (1.0f - atkProb) * fpScale;
            } else {
                dLogits[c] -= probs[c] * atkProb * fpScale;
            }
        }
    }

    if (ctx->confusePenalty != NULL && activeD >= 64) {
        const float* __restrict__ penRow = ctx->confusePenalty + (size_t)y * (size_t)C;
        float omY = (1.0f - py) + 0.20f;
        float repBase = ctx->classW[y] * lossScale * hardScale * omY;
        if (!ctx->isAttack[y] && isHardNeg) repBase *= 1.35f;
        float sumPush = 0.0f;
        for (int32_t c = 0; c < C; c++) {
            float pen = penRow[c];
            if (pen > 0.0f && probs[c] > 0.008f) {
                float push = pen * probs[c] * repBase;
                dLogits[c] += push;
                sumPush += push;
            }
        }
        dLogits[y] -= sumPush;
    }

    if (softTgt != NULL && ctx->distillAlpha > 0.0f && activeD == D) {
        float Td = ctx->distillTemp > 0.5f ? ctx->distillTemp : 2.0f;
        float invTd = 1.0f / Td;
        float maxR = -1e30f;
        for (int32_t c = 0; c < C; c++) {
            float v = rawLogits[c] * invTd;
            if (v > maxR) maxR = v;
        }
        float pStu[64];
        float sR = 0.0f;
        for (int32_t c = 0; c < C; c++) {
            float e = sv_fast_expf(rawLogits[c] * invTd - maxR);
            pStu[c] = e;
            sR += e;
        }
        float invSR = sR > 0.0f ? (1.0f / sR) : 0.0f;
        float kdW = ctx->distillAlpha * Td * ctx->classW[y] * lossScale;
        for (int32_t c = 0; c < C; c++) {
            dLogits[c] += (pStu[c] * invSR - softTgt[c]) * kdW;
        }
    }

    // 6. Backprop Dual Head -> dh2 & dehat
    float dh2[128];
    float dehat[128];
    memset(dh2, 0, (size_t)H2 * sizeof(float));
    memset(dehat, 0, (size_t)H2 * sizeof(float));

    for (int32_t c = 0; c < C; c++) {
        float dl = dLogits[c];
        float dlLin = (SubK > 0 && ctx->cosAlpha > 0.0f) ? (dl * linW) : dl;
        gB3[c] += dlLin;
        float* __restrict__ gw3Row = gW3 + (size_t)c * (size_t)H2;
        const float* __restrict__ w3Row = W3 + (size_t)c * (size_t)H2;
        for (int32_t j = 0; j < H2; j++) {
            gw3Row[j] += dlLin * h2[j];
            dh2[j] += dlLin * w3Row[j];
        }

        if (SubK > 0 && ctx->cosAlpha > 0.0f) {
            float dlCos = dl * cosW * (c == y ? dPhiDSy : 1.0f);
            size_t subOff = ((size_t)c * (size_t)SubK + (size_t)bestSub[c]) * (size_t)H2;
            const float* __restrict__ sRow = subUnit + subOff;
            float* __restrict__ gsRow = gSub + subOff;
            for (int32_t j = 0; j < H2; j++) {
                gsRow[j] += dlCos * ehat[j];
                dehat[j] += dlCos * sRow[j];
            }
        }
    }

    if (SubK > 0 && ctx->cosAlpha > 0.0f) {
        float dotED = sv_dot_f32(ehat, dehat, H2);
        for (int32_t j = 0; j < H2; j++) {
            dh2[j] += (dehat[j] - ehat[j] * dotED) * invNorm;
        }
    }

    // 7. Backprop Layer 2 ResSiLU -> dh1
    float dh1[192];
    memset(dh1, 0, (size_t)H1 * sizeof(float));
    for (int32_t j = 0; j < H2; j++) {
        if (j < H1) {
            dh1[j] += dh2[j];
        }
        float dsilu = sig2[j] + silu2[j] * (1.0f - sig2[j]);
        float da2 = dh2[j] * dsilu;
        gB2[j] += da2;
        float* __restrict__ gw2Row = gW2 + (size_t)j * (size_t)H1;
        const float* __restrict__ w2Row = W2 + (size_t)j * (size_t)H1;
        for (int32_t h = 0; h < H1; h++) {
            gw2Row[h] += da2 * h1[h];
            dh1[h] += da2 * w2Row[h];
        }
    }

    // 8. Backprop Layer 1 SiLU -> dxcNZ
    float dxcNZ[256];
    memset(dxcNZ, 0, (size_t)nz * sizeof(float));
    for (int32_t h = 0; h < H1; h++) {
        float dsilu = sig1[h] + h1[h] * (1.0f - sig1[h]);
        float da1 = dh1[h] * dsilu;
        gB1[h] += da1;
        float* __restrict__ gw1Row = gW1 + (size_t)h * (size_t)D;
        const float* __restrict__ w1Row = W1 + (size_t)h * (size_t)D;
        for (int32_t k = 0; k < nz; k++) {
            int32_t d = nzIdx[k];
            gw1Row[d] += da1 * xcNZ[k];
            dxcNZ[k] += da1 * w1Row[d];
        }
    }

    // 9. Backprop Low-Rank DCN-v2 Cross Layer
    if (R > 0) {
        float dzc[32];
        memset(dzc, 0, (size_t)R * sizeof(float));
        for (int32_t k = 0; k < nz; k++) {
            int32_t d = nzIdx[k];
            float du = dxcNZ[k] * nzVal[k];
            gCrossB[d] += du;
            float* __restrict__ guRow = gCrossU + (size_t)d * (size_t)R;
            const float* __restrict__ uRow = crossU + (size_t)d * (size_t)R;
            for (int32_t r = 0; r < R; r++) {
                guRow[r] += du * zc[r];
                dzc[r] += du * uRow[r];
            }
        }
        for (int32_t r = 0; r < R; r++) {
            float dr = dzc[r];
            if (dr == 0.0f) continue;
            float* __restrict__ gvRow = gCrossV + (size_t)r * (size_t)D;
            for (int32_t k = 0; k < nz; k++) {
                gvRow[nzIdx[k]] += dr * nzVal[k];
            }
        }
    }
}

SV_ALWAYS_INLINE void sv_train_v3_chunk_impl(
    const sv_train_v3_ctx_t* __restrict__ ctx,
    const int32_t* __restrict__ sampleIdxs,
    int32_t count,
    const float* __restrict__ allX,
    const int32_t* __restrict__ allTargets,
    const uint8_t* __restrict__ allHardNeg,
    const float* __restrict__ allSoftTargets
) {
    float cosM = cosf(ctx->arcMargin);
    float sinM = sinf(ctx->arcMargin);
    float thresh = cosf(3.14159265f - ctx->arcMargin);
    float mm = sinM * ctx->arcMargin;
    float matW = (ctx->D > 64) ? ctx->matWeight : 0.0f;

    for (int32_t i = 0; i < count; i++) {
        int32_t idx = sampleIdxs[i];
        const float* __restrict__ xi = allX + (size_t)idx * (size_t)ctx->D;
        int32_t y = allTargets[idx];
        float weight = ctx->sampleWeights ? ctx->sampleWeights[idx] : 1;
        uint8_t hn = allHardNeg[idx];
        const float* __restrict__ soft = (allSoftTargets != NULL) ? (allSoftTargets + (size_t)idx * (size_t)ctx->C) : NULL;

        if (matW > 0.0f) {
            sv_train_v3_sample_pass(ctx, xi, y, hn, soft, ctx->D, weight * (1.0f - matW * 0.25f), cosM, sinM, thresh, mm);
            // Subsample Matryoshka 64d prefix pass at 1-in-4 rate on large batches (keeps 64d retention sharp at ~40% less compute!)
            if ((i & 3) == 0) {
                int32_t subD = 64;
                if (ctx->D == 256 && ((i >> 2) & 1) == 1) {
                    subD = 128;
                }
                float subScale = (hn && subD == 64) ? (matW * 0.50f) : (matW * 2.0f);
                sv_train_v3_sample_pass(ctx, xi, y, 0, NULL, subD, weight * subScale, cosM, sinM, thresh, mm);
            }
        } else {
            sv_train_v3_sample_pass(ctx, xi, y, hn, soft, ctx->D, weight, cosM, sinM, thresh, mm);
        }
    }
}

static void sv_train_v3_chunk_scalar(
    const sv_train_v3_ctx_t* ctx, const int32_t* sampleIdxs, int32_t count,
    const float* allX, const int32_t* allTargets, const uint8_t* allHardNeg, const float* allSoftTargets
) {
    sv_train_v3_chunk_impl(ctx, sampleIdxs, count, allX, allTargets, allHardNeg, allSoftTargets);
}

#if SV_HAVE_X86_RUNTIME_AVX2
static __attribute__((target("avx2,fma"))) void sv_train_v3_chunk_avx2(
    const sv_train_v3_ctx_t* ctx, const int32_t* sampleIdxs, int32_t count,
    const float* allX, const int32_t* allTargets, const uint8_t* allHardNeg, const float* allSoftTargets
) {
    sv_train_v3_chunk_impl(ctx, sampleIdxs, count, allX, allTargets, allHardNeg, allSoftTargets);
}
#endif

void sv_train_v3_chunk(
    const sv_train_v3_ctx_t* ctx,
    const int32_t* sampleIdxs,
    int32_t count,
    const float* allX,
    const int32_t* allTargets,
    const uint8_t* allHardNeg,
    const float* allSoftTargets
) {
#if SV_HAVE_X86_RUNTIME_AVX2
    if (sv_cpu_has_avx2_fma()) {
        sv_train_v3_chunk_avx2(ctx, sampleIdxs, count, allX, allTargets, allHardNeg, allSoftTargets);
        return;
    }
#endif
    sv_train_v3_chunk_scalar(ctx, sampleIdxs, count, allX, allTargets, allHardNeg, allSoftTargets);
}
