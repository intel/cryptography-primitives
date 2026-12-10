/*************************************************************************
* Copyright (C) 2026 Intel Corporation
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

/*
 * ML-KEM Keccak lane scheduler: 8 lanes (AVX-512) or 4 (AVX2). Independent sponges share
 * the permutations of one multi-lane kernel. Each lane runs its own job (own rate, input and
 * output); a lane that finishes takes the next job. Jobs:
 *   HASH  32-byte SHA3-256 / SHAKE256 of a message (H(ek), J(z||c))
 *   PRF   SHAKE256(sigma || N), 64*eta bytes, then SamplePolyCBD (+ NTT) into a polynomial
 *   A     SHAKE128(rho || x || y) with SampleNTT rejection into a polynomial of A / A^T
 * Outputs are the same bytes as cp_matrixAGen, cp_polyVecGen / cp_polyGen and
 * ippsHashMessage_rmf. Jobs start in the order HASH, PRF, A (long chains first). Branches
 * depend only on public lengths and on the rejection counts of A (public). The lane state
 * lives in the arena, which is purged on release. A PRF lane squeezes into the last 64*eta
 * bytes of its target polynomial and CBD expands it in place (see cp_cbd512 in pack_avx512.h).
 */
#include "owncp.h"
#include "owndefs.h"
#include "pcptool.h"
#include "stateless_pqc/ml_kem_internal/ml_kem.h"

#if defined(MLKEM_OPT_KECCAK)
/* Engine per ISA: K0+: 8 lanes in zmm (keccak_x8.h); L9: 4 lanes in ymm (keccak_x4_avx2.h).
 * KL_VEC is one state word for all lanes; the job logic below is the same. */
#if (_IPP32E >= _IPP32E_K0)
#include "ml_kem/internal/k_pke/keccak_x8.h"
#include "ml_kem/internal/k_pke/sample_ntt_avx512.h"
#define CP_KL_LANES (8)
typedef __m512i KL_VEC;
#define KL_ZERO()     _mm512_setzero_si512()
#define KL_PERMUTE(s) keccakf_x8(s)
#include "ml_kem/internal/k_pke/keccak1_avx512vl.h"
#define KL_PERMUTE1(s, l)          cp_keccak1_avx512vl((Ipp64u*)(s) + (l), 8) /* in place, lane l */
#define KL_REJ(out, ctr, buf, len) cp_rejUniform_avx512((out), (ctr), (buf), (len))
static __inline KL_VEC cp_kl_xorLaneWord(KL_VEC w, int l, Ipp64u v)
{
    return _mm512_mask_xor_epi64(w, (__mmask8)(1u << l), w, _mm512_set1_epi64((long long)v));
}
static __inline KL_VEC cp_kl_zeroLane(KL_VEC w, int l)
{
    return _mm512_mask_mov_epi64(w, (__mmask8)(1u << l), _mm512_setzero_si512());
}
#define KL_BLOCK_WORDS (8)
static __inline void cp_kl_transpose(const KL_VEC* s, KL_VEC* rows) { transpose8x8_qword(s, rows); }
/* one lane's row of the transposed block -> dst, first nWords words */
static __inline void cp_kl_storeRow(Ipp8u* dst, KL_VEC row, int nWords)
{
    _mm512_mask_storeu_epi64((void*)dst, (__mmask8)((1u << nWords) - 1), row);
}
#else /* L9 */
#include "ml_kem/internal/k_pke/keccak_x4_avx2.h"
#define CP_KL_LANES    (4)
typedef __m256i KL_VEC;
#define KL_ZERO()      _mm256_setzero_si256()
#define KL_PERMUTE(s)  keccakf_x4(s)
static __inline __m256i cp_kl_laneMask(int l)
{
    return _mm256_cmpeq_epi64(_mm256_set_epi64x(3, 2, 1, 0), _mm256_set1_epi64x(l));
}
static __inline KL_VEC cp_kl_xorLaneWord(KL_VEC w, int l, Ipp64u v)
{
    return _mm256_xor_si256(w,
                            _mm256_and_si256(cp_kl_laneMask(l), _mm256_set1_epi64x((long long)v)));
}
static __inline KL_VEC cp_kl_zeroLane(KL_VEC w, int l)
{
    return _mm256_andnot_si256(cp_kl_laneMask(l), w);
}
#define KL_BLOCK_WORDS (4)
/* 4x4 qword transpose: rows[l] = words w0..w0+3 of lane l */
static __inline void cp_kl_transpose(const KL_VEC* s, KL_VEC* rows)
{
    __m256i t0 = _mm256_unpacklo_epi64(s[0], s[1]), t1 = _mm256_unpackhi_epi64(s[0], s[1]);
    __m256i t2 = _mm256_unpacklo_epi64(s[2], s[3]), t3 = _mm256_unpackhi_epi64(s[2], s[3]);
    rows[0] = _mm256_permute2x128_si256(t0, t2, 0x20);
    rows[1] = _mm256_permute2x128_si256(t1, t3, 0x20);
    rows[2] = _mm256_permute2x128_si256(t0, t2, 0x31);
    rows[3] = _mm256_permute2x128_si256(t1, t3, 0x31);
}
static __inline void cp_kl_storeRow(Ipp8u* dst, KL_VEC row, int nWords)
{
    __m256i m = _mm256_cmpgt_epi64(_mm256_set1_epi64x(nWords), _mm256_set_epi64x(3, 2, 1, 0));
    _mm256_maskstore_epi64((long long*)dst, m, row);
}
#include "ml_kem/internal/k_pke/sample_ntt_avx2.h"
#define KL_REJ(out, ctr, buf, len) cp_rejUniform_avx2((out), (ctr), (buf), (len))
#endif
#define CP_KL_RATE_A    (168) /* SHAKE128 */
#define CP_KL_RATE_H    (136) /* SHA3-256, SHAKE256 */
#define CP_KL_PAD_SHAKE (0x1F)

typedef struct {
    /* A */
    Ipp16sPoly* matrixA;
    const Ipp8u* rho;
    matrixAGenType matrixType;
    int nA;
    /* HASH */
    const cp_mlkemLaneHash* hashes;
    int nH;
    /* PRF */
    Ipp16sPoly* const* prfPoly;
    const Ipp8u* prfEta;
    const nttTransformFlag* prfNtt;
    const Ipp8u* sigma;
    Ipp8u prfN0;
    int nP;
} cp_klJobs;

typedef struct {
    int job;     /* job index (HASH, then PRF, then A), -1: idle */
    int squeeze; /* the absorb is complete: the next permutation output is ready */
    Ipp32u off;  /* HASH: message bytes absorbed; PRF: output bytes written */
    int ctr;     /* A: coefficients sampled so far */
} cp_klLane;

static __inline void cp_kl_xorWord(KL_VEC* laneState, int w, int l, Ipp64u v)
{
    laneState[w] = cp_kl_xorLaneWord(laneState[w], l, v);
}

/* lane l ^= seed (32 bytes) || tail bytes || pad, a one-block absorb at the given rate */
static __inline void cp_kl_absorbSeed(KL_VEC* laneState,
                                      int l,
                                      const Ipp8u* seed,
                                      Ipp64u tailWord,
                                      int rate)
{
    for (int w = 0; w < 4; w++) {
        Ipp64u v;
        CopyBlock(seed + 8 * w, &v, 8);
        cp_kl_xorWord(laneState, w, l, v);
    }
    cp_kl_xorWord(laneState, 4, l, tailWord);
    cp_kl_xorWord(laneState, rate / 8 - 1, l, 0x8000000000000000ull);
}

/* next block of in0 || in1 (padded if it is the last one) into tmp; returns 1 if last.
 * A message that ends exactly at a block end gets one more, padding-only block. */
static __inline int cp_kl_hashBlock(const cp_mlkemLaneHash* h, Ipp32u off, Ipp8u tmp[CP_KL_RATE_H])
{
    Ipp32u total = h->len0 + h->len1;
    Ipp32u n     = total - off < CP_KL_RATE_H ? total - off : CP_KL_RATE_H;
    Ipp32u n0    = off < h->len0 ? (h->len0 - off < n ? h->len0 - off : n) : 0;
    if (n0)
        CopyBlock(h->in0 + off, tmp, (cpSize)n0);
    if (n > n0)
        CopyBlock(h->in1 + (off + n0 - h->len0), tmp + n0, (cpSize)(n - n0));
    int last = (off + CP_KL_RATE_H > total);
    if (last) {
        PadBlock(0, tmp + n, (cpSize)(CP_KL_RATE_H - n));
        tmp[n] ^= h->pad;
        tmp[CP_KL_RATE_H - 1] ^= 0x80;
    }
    return last;
}

static IppStatus cp_kl_run(const cp_klJobs* jobs, IppsMLKEMState* mlkemCtx)
{
    const int nJobs           = jobs->nH + jobs->nP + jobs->nA;
    _cpMLKEMStorage* pStorage = &mlkemCtx->storage;
    /* 64-byte aligned (CP_ML_KEM_ALIGNMENT is only 8). Lane l squeezes into buf + l * 168
     * (public data). x8: buf on the stack, since KeyGen fills the arena with polynomials;
     * x4: state + buf (1.6 KB) go in the arena, as the L9 stack budget is smaller. */
#if (CP_KL_LANES == 8)
    const Ipp32s arenaBytes = (Ipp32s)(25 * sizeof(KL_VEC)) + 64;
#else
    const Ipp32s arenaBytes =
        (Ipp32s)(25 * sizeof(KL_VEC) + CP_KL_LANES * CP_KL_RATE_A + CP_KL_RATE_H) + 64;
#endif
    Ipp8u* pMem = cp_mlStorageAllocate(pStorage, arenaBytes);
    if (pMem == NULL)
        return ippStsMemAllocErr;
    KL_VEC* laneState = (KL_VEC*)IPP_ALIGNED_PTR(pMem, 64);
#if (CP_KL_LANES == 8)
    __ALIGN64 Ipp8u buf[CP_KL_LANES * CP_KL_RATE_A];
    Ipp8u tmpStk[CP_KL_RATE_H];
    Ipp8u* tmp = tmpStk;
#else
    Ipp8u* buf = (Ipp8u*)(laneState + 25);
    Ipp8u* tmp =
        buf + CP_KL_LANES * CP_KL_RATE_A; /* hash block (can hold z): purged with the arena */
#endif
    cp_klLane lane[CP_KL_LANES];
    IppStatus sts = ippStsNoErr;
    int next = 0, active = 0;

    for (int w = 0; w < 25; w++)
        laneState[w] = KL_ZERO();
    for (int l = 0; l < CP_KL_LANES; l++) {
        lane[l].job     = next < nJobs ? next++ : -1;
        lane[l].squeeze = 0;
        lane[l].off     = 0;
        lane[l].ctr     = 0;
        active += lane[l].job >= 0;
    }

    while (active) {
        /* absorb: one block into every lane that is not squeezing yet */
        for (int l = 0; l < CP_KL_LANES; l++) {
            int j = lane[l].job;
            if (j < 0 || lane[l].squeeze)
                continue;
            if (j < jobs->nH) {
                lane[l].squeeze = cp_kl_hashBlock(&jobs->hashes[j], lane[l].off, tmp);
                for (int w = 0; w < CP_KL_RATE_H / 8; w++) {
                    Ipp64u v;
                    CopyBlock(tmp + 8 * w, &v, 8);
                    cp_kl_xorWord(laneState, w, l, v);
                }
                lane[l].off += CP_KL_RATE_H;
            } else if (j < jobs->nH + jobs->nP) {
                /* sigma || N, SHAKE256 padding (FIPS 203 PRF_eta) */
                Ipp64u n = (Ipp8u)(jobs->prfN0 + (j - jobs->nH));
                cp_kl_absorbSeed(laneState,
                                 l,
                                 jobs->sigma,
                                 n | (CP_KL_PAD_SHAKE << 8),
                                 CP_KL_RATE_H);
                lane[l].squeeze = 1;
            } else {
                /* rho || x || y, SHAKE128 padding (FIPS 203 Alg 7, input B) */
                int a = j - jobs->nH - jobs->nP, k = mlkemCtx->params.k, row = a / k, col = a % k;
                Ipp64u x = (Ipp8u)(jobs->matrixType == matrixAOrigin ? col : row);
                Ipp64u y = (Ipp8u)(jobs->matrixType == matrixAOrigin ? row : col);
                cp_kl_absorbSeed(laneState,
                                 l,
                                 jobs->rho,
                                 x | (y << 8) | (CP_KL_PAD_SHAKE << 16),
                                 CP_KL_RATE_A);
                lane[l].squeeze = 1;
            }
        }

#if defined(MLKEM_OPT_KL1) && (CP_KL_LANES == 8)
        /* one busy lane (the end of the 9-block H(ek) chain): a one-stream permutation is
         * cheaper than an x8 one. Idle lanes are not permuted; a lane is zeroed when it gets
         * its next job. Not used with 4 lanes, where one busy lane is rare. */
        if (active == 1) {
            int l1 = 0;
            while (lane[l1].job < 0)
                l1++;
            KL_PERMUTE1(laneState, l1);
        } else
#endif
            KL_PERMUTE(laneState);

        /* squeeze: destination and byte count of every lane that has output */
        Ipp8u* dst[CP_KL_LANES];
        int nOut[CP_KL_LANES], maxOut = 0;
        for (int l = 0; l < CP_KL_LANES; l++) {
            int j   = lane[l].job;
            nOut[l] = 0;
            dst[l]  = NULL;
            if (j < 0 || !lane[l].squeeze)
                continue;
            if (j < jobs->nH) {
                dst[l]  = jobs->hashes[j].out;
                nOut[l] = 32;
            } else if (j < jobs->nH + jobs->nP) {
                int p    = j - jobs->nH;
                int len  = 64 * jobs->prfEta[p];
                int left = len - (int)lane[l].off;
                dst[l]   = (Ipp8u*)jobs->prfPoly[p]->values + 512 - len + lane[l].off;
                nOut[l]  = left < CP_KL_RATE_H ? left : CP_KL_RATE_H;
            } else {
                dst[l]  = buf + l * CP_KL_RATE_A;
                nOut[l] = CP_KL_RATE_A;
            }
            maxOut = nOut[l] > maxOut ? nOut[l] : maxOut;
        }
        /* all output lengths are whole words (32, 56, 128, 136, 168 bytes); block b covers
         * words KL_BLOCK_WORDS*b .. +KL_BLOCK_WORDS-1, always < 25 for the 21-word rate */
        for (int b = 0; 8 * KL_BLOCK_WORDS * b < maxOut; b++) {
            KL_VEC rows[CP_KL_LANES];
            cp_kl_transpose(&laneState[KL_BLOCK_WORDS * b], rows);
            for (int l = 0; l < CP_KL_LANES; l++) {
                int m = nOut[l] / 8 - KL_BLOCK_WORDS * b;
                if (m <= 0)
                    continue;
                cp_kl_storeRow(dst[l] + 8 * KL_BLOCK_WORDS * b,
                               rows[l],
                               m < KL_BLOCK_WORDS ? m : KL_BLOCK_WORDS);
            }
        }

        /* consume, and refill finished lanes */
        for (int l = 0; l < CP_KL_LANES; l++) {
            int j = lane[l].job, done = 0;
            if (!nOut[l])
                continue;
            if (j < jobs->nH) {
                done = 1;
            } else if (j < jobs->nH + jobs->nP) {
                int p = j - jobs->nH;
                lane[l].off += (Ipp32u)nOut[l];
                if ((int)lane[l].off == 64 * jobs->prfEta[p]) {
                    Ipp16sPoly* poly = jobs->prfPoly[p];
                    IppStatus cbdSts =
                        cp_samplePolyCBD(poly,
                                         (Ipp8u*)poly->values + 512 - 64 * jobs->prfEta[p],
                                         jobs->prfEta[p]);
                    sts |= cbdSts;
                    if (jobs->prfNtt[p] == nttTransform) {
                        cp_NTT(poly);
                        cp_mlkemPolyBarrettReduce(poly);
                    }
                    done = 1;
                }
            } else {
                Ipp16sPoly* p = &jobs->matrixA[j - jobs->nH - jobs->nP];
                lane[l].ctr = KL_REJ(p->values, lane[l].ctr, buf + l * CP_KL_RATE_A, CP_KL_RATE_A);
                done        = lane[l].ctr >= 256;
            }
            if (done) {
                for (int w = 0; w < 25; w++)
                    laneState[w] = cp_kl_zeroLane(laneState[w], l);
                lane[l].job     = next < nJobs ? next++ : -1;
                lane[l].squeeze = 0;
                lane[l].off     = 0;
                lane[l].ctr     = 0;
                active -= lane[l].job < 0;
            }
        }
    }

#if (CP_KL_LANES == 8)
    PurgeBlock(tmpStk, sizeof(tmpStk));
#endif
    sts |= cp_mlStorageRelease(pStorage, arenaBytes); /* purges the state */
    return sts;
}

IPP_OWN_DEFN(IppStatus,
             cp_matrixAGenLanes,
             (Ipp16sPoly * matrixA,
              const Ipp8u rho[32],
              matrixAGenType matrixType,
              IppsMLKEMState* mlkemCtx,
              const cp_mlkemLaneHash* hashes,
              int nHashes))
{
    cp_klJobs jobs = { matrixA, rho,     matrixType, mlkemCtx->params.k * mlkemCtx->params.k,
                       hashes,  nHashes, NULL,       NULL,
                       NULL,    NULL,    0,          0 };
    return cp_kl_run(&jobs, mlkemCtx);
}

IPP_OWN_DEFN(IppStatus,
             cp_polyVecGenLanes,
             (Ipp16sPoly* const* polys,
              const Ipp8u* etas,
              const nttTransformFlag* ntt,
              int nPolys,
              const Ipp8u sigma[32],
              Ipp8u N0,
              IppsMLKEMState* mlkemCtx))
{
    cp_klJobs jobs = { NULL, NULL, matrixAOrigin, 0, NULL, 0, polys, etas, ntt, sigma, N0, nPolys };
    return cp_kl_run(&jobs, mlkemCtx);
}

IPP_OWN_DEFN(IppStatus,
             cp_matrixAPolyVecGenLanes,
             (Ipp16sPoly * matrixA,
              const Ipp8u rho[32],
              matrixAGenType matrixType,
              Ipp16sPoly* const* polys,
              const Ipp8u* etas,
              const nttTransformFlag* ntt,
              int nPolys,
              const Ipp8u sigma[32],
              Ipp8u N0,
              IppsMLKEMState* mlkemCtx,
              const cp_mlkemLaneHash* hashes,
              int nHashes))
{
    cp_klJobs jobs = { matrixA, rho,     matrixType, mlkemCtx->params.k * mlkemCtx->params.k,
                       hashes,  nHashes, polys,      etas,
                       ntt,     sigma,   N0,         nPolys };
    return cp_kl_run(&jobs, mlkemCtx);
}
#endif /* #if defined(MLKEM_OPT_KECCAK) */
