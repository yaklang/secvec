#ifndef SECVEC_NN_TILES_AMD64_H
#define SECVEC_NN_TILES_AMD64_H

// Compile only inside an AVX2/FMA dispatch. Lanes is a call-site constant
// (6 or 12). Each accumulator follows the original sparse input order,
// including the fused multiply-add and the final SiLU in layer one.
SV_AVX2_INLINE void sv_sparse_tile(float *dst, const float *matrix, int stride,
                                   const float *bias, const int32_t *index,
                                   const float *value, int count, int lanes) {
    __m256 acc[12];
    for (int j = 0; j < lanes; ++j)
        acc[j] = bias ? _mm256_loadu_ps(bias + 8*j) : _mm256_setzero_ps();
    for (int k = 0; k < count; ++k) {
        const float *row = matrix + (size_t)index[k] * (size_t)stride;
        __m256 x = _mm256_set1_ps(value[k]);
        for (int j = 0; j < lanes; ++j)
            acc[j] = _mm256_fmadd_ps(x, _mm256_loadu_ps(row + 8*j), acc[j]);
    }
    for (int j = 0; j < lanes; ++j)
        _mm256_storeu_ps(dst + 8*j, bias ? sv_fast_silu_avx2(acc[j]) : acc[j]);
}

// Only consume whole tiles. The 64/32/8 and scalar tails in the calling
// kernels remain responsible for all other sizes, including odd strides.
SV_AVX2_INLINE int sv_wide_prefix(float *dst, const float *matrix, int stride,
                                  const float *bias, const int32_t *index,
                                  const float *value, int count) {
    int j = 0;
    for (; j + 96 <= stride; j += 96)
        sv_sparse_tile(dst + j, matrix + j, stride, bias ? bias + j : NULL,
                       index, value, count, 12);
    if (!bias && j + 48 <= stride) {
        sv_sparse_tile(dst + j, matrix + j, stride, NULL, index, value, count, 6);
        j += 48;
    }
    return j;
}

// The baseline x86 lexical projection rounds the product before adding.
// Use only eight signed bytes per load. The two 16-column blocks overlap
// for 17..31 columns, so write both results without adding the overlap.
static __attribute__((target("avx2,no-fma"))) void
sv_lexical_tile(float *dst, const int8_t *weights, int stride,
                const uint16_t *features, int count, float scale, int cols) {
    const int shift[4] = {0, 8, cols - 16, cols - 8};
    __m256 sum[4] = {_mm256_setzero_ps(), _mm256_setzero_ps(),
                     _mm256_setzero_ps(), _mm256_setzero_ps()};
    for (int i = 0; i < count; ++i) {
        uint16_t key = features[i];
        const int8_t *row = weights + (size_t)(key & 16383) * (size_t)stride;
        __m256 w = _mm256_set1_ps((key & 32768) ? -scale : scale);
        for (int j = 0; j < 4; ++j) {
            __m128i bytes = _mm_loadl_epi64((const __m128i *)(row + shift[j]));
            __m256 x = _mm256_cvtepi32_ps(_mm256_cvtepi8_epi32(bytes));
            sum[j] = _mm256_add_ps(sum[j], _mm256_mul_ps(w, x));
        }
    }
    for (int j = 0; j < 4; ++j)
        _mm256_storeu_ps(dst + shift[j], sum[j]);
}
#endif
