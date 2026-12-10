/*************************************************************************
* Copyright (C) 2025 Intel Corporation
*
* Licensed under the Apache License,  Version 2.0 (the "License");
* you may not use this file except in compliance with the License.
* You may obtain a copy of the License at
*
* 	http://www.apache.org/licenses/LICENSE-2.0
*
* Unless required by applicable law  or agreed  to  in  writing,  software
* distributed under  the License  is  distributed  on  an  "AS IS"  BASIS,
* WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
* See the License for the  specific  language  governing  permissions  and
* limitations under the License.
*************************************************************************/

#include "owncp.h"
#include "owndefs.h"
#include "stateless_pqc/ml_kem_internal/ml_kem.h"
#include "stateless_pqc/zetas.h"

#if defined(MLKEM_OPT_NTT)
#include "ml_kem/internal/k_pke/ntt_avx512.h"

/* AVX-512 versions, bit-exact with the scalar code below (ntt_avx512.h) */
IPP_OWN_DEFN(void, cp_NTT, (Ipp16sPoly * f)) { cp_NTT512(f->values); }
IPP_OWN_DEFN(void, cp_inverseNTT, (Ipp16sPoly * f)) { cp_inverseNTT512(f->values); }
IPP_OWN_DEFN(void, cp_multiplyNTT, (const Ipp16sPoly* f, const Ipp16sPoly* g, Ipp16sPoly* h))
{
    cp_multiplyNTT512(f->values, g->values, h->values);
}
IPP_OWN_DEFN(void, cp_vecToMont, (Ipp16sPoly * vec)) { cp_vecToMont512(vec->values); }
IPP_OWN_DEFN(void, cp_mlkemPolyBarrettReduce, (Ipp16sPoly * vec))
{
    cp_polyBarrett512(vec->values);
}
IPP_OWN_DEFN(void, cp_polyAdd, (const Ipp16sPoly* f, const Ipp16sPoly* g, Ipp16sPoly* h))
{
    cp_polyAdd512(f->values, g->values, h->values);
}
IPP_OWN_DEFN(void, cp_polySub, (const Ipp16sPoly* f, const Ipp16sPoly* g, Ipp16sPoly* h))
{
    cp_polySub512(f->values, g->values, h->values);
}
#if defined(MLKEM_OPT_MATVEC)
IPP_OWN_DEFN(void,
             cp_basemulAcc,
             (Ipp16sPoly * out, const Ipp16sPoly* a, const Ipp16sPoly* b, int k))
{
    cp_basemulAcc512(out->values, a->values, b->values, k);
}
#endif
#elif defined(MLKEM_OPT_AVX2)
#include "ml_kem/internal/k_pke/ntt_avx2.h"

/* AVX2 versions, bit-exact with the scalar code below (ntt_avx2.h) */
IPP_OWN_DEFN(void, cp_NTT, (Ipp16sPoly * f)) { cp_NTT256(f->values); }
IPP_OWN_DEFN(void, cp_inverseNTT, (Ipp16sPoly * f)) { cp_inverseNTT256(f->values); }
IPP_OWN_DEFN(void, cp_multiplyNTT, (const Ipp16sPoly* f, const Ipp16sPoly* g, Ipp16sPoly* h))
{
    cp_multiplyNTT256(f->values, g->values, h->values);
}
IPP_OWN_DEFN(void, cp_vecToMont, (Ipp16sPoly * vec)) { cp_vecToMont256(vec->values); }
IPP_OWN_DEFN(void, cp_mlkemPolyBarrettReduce, (Ipp16sPoly * vec))
{
    cp_polyBarrett256(vec->values);
}
IPP_OWN_DEFN(void, cp_polyAdd, (const Ipp16sPoly* f, const Ipp16sPoly* g, Ipp16sPoly* h))
{
    cp_polyAdd256(f->values, g->values, h->values);
}
IPP_OWN_DEFN(void, cp_polySub, (const Ipp16sPoly* f, const Ipp16sPoly* g, Ipp16sPoly* h))
{
    cp_polySub256(f->values, g->values, h->values);
}
#if defined(MLKEM_OPT_MATVEC)
IPP_OWN_DEFN(void,
             cp_basemulAcc,
             (Ipp16sPoly * out, const Ipp16sPoly* a, const Ipp16sPoly* b, int k))
{
    cp_basemulAcc256(out->values, a->values, b->values, k);
}
#endif
#elif defined(MLKEM_OPT_C)
#include "stateless_pqc/ml_kem_internal/ml_kem_c.h"

/* Portable C versions, same bits as the scalar code below (ml_kem_c.h): the same
 * butterflies per coefficient, with the reductions as 16-bit high products so the inner
 * loops vectorize. Bounds: as the AVX-512 path (ntt_avx512.h, ml_kem.h). */
IPP_OWN_DEFN(void, cp_NTT, (Ipp16sPoly * f))
{
    Ipp16s* v = f->values;
    int i     = 1;
    for (int len = 128; len >= 2; len /= 2) {
        for (int start = 0; start < 256; start += 2 * len) {
            Ipp16s z  = cp_mlkem_zetas_ntt[i++];
            Ipp16s zq = (Ipp16s)(z * CP_ML_KEM_QINV16);
            for (int j = start; j < start + len; j++) {
                Ipp16s t   = cp_mont16(v[j + len], z, zq);
                v[j + len] = (Ipp16s)(v[j] - t);
                v[j]       = (Ipp16s)(v[j] + t);
            }
        }
    }
}

IPP_OWN_DEFN(void, cp_inverseNTT, (Ipp16sPoly * f))
{
    Ipp16s* v = f->values;
    int i     = 127;
    for (int len = 2; len <= 128; len *= 2) {
        for (int start = 0; start < 256; start += 2 * len) {
            Ipp16s z  = cp_mlkem_zetas_ntt[i--];
            Ipp16s zq = (Ipp16s)(z * CP_ML_KEM_QINV16);
            for (int j = start; j < start + len; j++) {
                Ipp16s t   = v[j];
                v[j]       = cp_barrett16((Ipp16s)(t + v[j + len])); /* |t + b| <= 2q */
                v[j + len] = cp_mont16((Ipp16s)(v[j + len] - t), z, zq);
            }
        }
    }
    /* times 1441 = R^2 * 128^-1 mod q, as the scalar code */
    const Ipp16s c = 1441, cq = CP_ML_KEM_INTT_F_QINV16;
    for (int n = 0; n < 256; n++)
        v[n] = cp_mont16(v[n], c, cq);
}

IPP_OWN_DEFN(void, cp_multiplyNTT, (const Ipp16sPoly* f, const Ipp16sPoly* g, Ipp16sPoly* h))
{
    for (int i = 0; i < 128; i++) {
        Ipp16s a0 = f->values[2 * i], a1 = f->values[2 * i + 1];
        Ipp16s b0 = g->values[2 * i], b1 = g->values[2 * i + 1];
        Ipp16s b0q = (Ipp16s)(b0 * CP_ML_KEM_QINV16), b1q = (Ipp16s)(b1 * CP_ML_KEM_QINV16);
        Ipp16s gm = cp_mlkem_zetas_multiply_ntt[i], gq = (Ipp16s)(gm * CP_ML_KEM_QINV16);
        Ipp16s c0            = cp_mont16(cp_mont16(a1, b1, b1q), gm, gq);
        h->values[2 * i]     = (Ipp16s)(c0 + cp_mont16(a0, b0, b0q));
        h->values[2 * i + 1] = (Ipp16s)(cp_mont16(a0, b1, b1q) + cp_mont16(a1, b0, b0q));
    }
}
#if defined(MLKEM_OPT_MATVEC)
/* as cp_basemulAcc512 (ntt_avx512.h): int32 sums of the pair products, one reduction */
static Ipp16s cp_mont32C(Ipp32s x) /* as cp_MontReduce: unsigned product, no int32 overflow */
{
    Ipp16s m = (Ipp16s)((Ipp32u)x * (Ipp32u)CP_ML_KEM_MONT_QINV_MOD_R);
    return (Ipp16s)((x - (Ipp32s)m * CP_ML_KEM_Q) >> 16);
}
IPP_OWN_DEFN(void,
             cp_basemulAcc,
             (Ipp16sPoly * out, const Ipp16sPoly* a, const Ipp16sPoly* b, int k))
{
    /* blocks of 16 pairs, pair loop inside so that it vectorizes */
    for (int p0 = 0; p0 < 128; p0 += 16) {
        Ipp32s sumC0[16] = { 0 }, sumC1[16] = { 0 };
        for (int j = 0; j < k; j++) {
            const Ipp16s* aPair = a[j].values + 2 * p0;
            const Ipp16s* bPair = b[j].values + 2 * p0;
            for (int i = 0; i < 16; i++) {
                Ipp16s gamma     = cp_mlkem_zetas_multiply_ntt[p0 + i],
                       gammaQinv = (Ipp16s)(gamma * CP_ML_KEM_QINV16);
                Ipp32s bg        = cp_mont16(bPair[2 * i + 1], gamma, gammaQinv);
                sumC0[i] += (Ipp32s)aPair[2 * i] * bPair[2 * i] + (Ipp32s)aPair[2 * i + 1] * bg;
                sumC1[i] += (Ipp32s)aPair[2 * i] * bPair[2 * i + 1] +
                            (Ipp32s)aPair[2 * i + 1] * bPair[2 * i];
            }
        }
        for (int i = 0; i < 16; i++) {
            out->values[2 * (p0 + i)]     = cp_mont32C(sumC0[i]);
            out->values[2 * (p0 + i) + 1] = cp_mont32C(sumC1[i]);
        }
    }
}
#endif
#else
/*
 * Algorithm 9: NTT(f) - Computes the NTT representation f` of the given polynomial f in R_{q}.
 *
 * Input/Output: f - polynomial Z_{q}^{256}, which is transformed to
 *                   its NTT representation f` in T_{q} in Montgomery domain.
 */
IPP_OWN_DEFN(void, cp_NTT, (Ipp16sPoly * f))
{
    Ipp16u i = 1;
    for (Ipp16u len = 128; len >= 2; len /= 2) {
        for (Ipp16u start = 0; start < 256; start = (Ipp16u)(start + 2 * len)) {
            Ipp16s zeta = cp_mlkem_zetas_ntt[i];
            i++;
            for (Ipp16u j = start; j < start + len; j++) {
                // delay reduction, as the minimum possible value here will be in the function's range
                Ipp16s t           = cp_MontReduce((Ipp32s)zeta * f->values[j + len]);
                f->values[j + len] = (Ipp16s)(f->values[j] - t);
                f->values[j]       = (Ipp16s)(f->values[j] + t);
            }
        }
    }
}

/*
 * Algorithm 10: NTT{-1}(f`) - Computes the polynomial f in R_{q} that corresponds to the
 *                             given NTT representation f` in T_{q}.
 *
 * Input/Output: f - polynomial in T_{q}, which is transformed to
 *                   the normal representation Z_{q}^{256} in Montgomery domain.
 */
IPP_OWN_DEFN(void, cp_inverseNTT, (Ipp16sPoly * f))
{
    Ipp8u i = 127;
    for (Ipp16u len = 2; len <= 128; len = (Ipp16u)(len * 2)) {
        for (Ipp16u start = 0; start < 256; start = (Ipp16u)(start + 2 * len)) {
            Ipp16s zeta = cp_mlkem_zetas_ntt[i];
            i--;
            for (Ipp16u j = start; j < start + len; j++) {
                Ipp16s t     = f->values[j];
                f->values[j] = cp_mlkemBarrettReduce((Ipp32s)(t + f->values[j + len]));
                // delay reduction, as the minimum possible value here will be in the function's range
                f->values[j + len] = (Ipp16s)(f->values[j + len] - t);
                f->values[j + len] = cp_MontReduce((Ipp32s)zeta * f->values[j + len]);
            }
        }
    }

    // Multiply to a constant preserving Montgomery domain
    // 1441 = MONT_R^{2}*3303 mod q = MONT_R^{2}*128^{−1} mod q
    const Ipp16s montNTTConst = 1441;
    for (Ipp16u n = 0; n < 256; n++) {
        f->values[n] = cp_MontReduce((Ipp32s)f->values[n] * montNTTConst);
    }
}

/*
 * Algorithm 12: Computes the product of two degree-one polynomials with respect to
 *               a quadratic modulus.
 *
 * Input:  a0, a1         - coefficients of the first polynomial
 *         b0, b1         - coefficients of the second polynomial
 *         gamma          - zeta^((2*BitReverse_7(i) + 1)) mod q
 * Output: c0_ptr, c1_ptr - pointers to the resulting coefficients
 */
/* clang-format off */
IPPCP_INLINE void cp_baseCaseMultiply(Ipp16s a0, Ipp16s a1,
                                      Ipp16s b0, Ipp16s b1,
                                      Ipp16s gamma,
                                      Ipp16s* c0_ptr, Ipp16s* c1_ptr)
/* clang-format on */
{
    Ipp16s tmpC0 = cp_MontReduce((Ipp32s)a1 * b1);
    tmpC0        = cp_MontReduce((Ipp32s)gamma * tmpC0);
    *c0_ptr      = (Ipp16s)(tmpC0 + cp_MontReduce((Ipp32s)a0 * b0));

    Ipp16s tmpC1 = cp_MontReduce((Ipp32s)a0 * b1);
    *c1_ptr      = (Ipp16s)(tmpC1 + cp_MontReduce((Ipp32s)a1 * b0));
}

/*
 * Algorithm 11: Computes the product (in the ring T_{q}) of two NTT representations.
 *
 * Input:  f, g - polynomials  Z_{q}^{256} in NTT representation
 * Output: h    - polynomial Z_{q}^{256} in NTT representation
 */
IPP_OWN_DEFN(void, cp_multiplyNTT, (const Ipp16sPoly* f, const Ipp16sPoly* g, Ipp16sPoly* h))
{
    for (Ipp16u i = 0; i < 128; i++) {
        cp_baseCaseMultiply(f->values[2 * i],
                            f->values[2 * i + 1],
                            g->values[2 * i],
                            g->values[2 * i + 1],
                            cp_mlkem_zetas_multiply_ntt[i],
                            &h->values[2 * i],
                            &h->values[2 * i + 1]);
    }
}
#endif /* #if defined(MLKEM_OPT_NTT) */
