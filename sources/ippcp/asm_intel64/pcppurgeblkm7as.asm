;=========================================================================
; Copyright (C) 2014 Intel Corporation
;
; Licensed under the Apache License,  Version 2.0 (the "License");
; you may not use this file except in compliance with the License.
; You may obtain a copy of the License at
;
; 	http://www.apache.org/licenses/LICENSE-2.0
;
; Unless required by applicable law  or agreed  to  in  writing,  software
; distributed under  the License  is  distributed  on  an  "AS IS"  BASIS,
; WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
; See the License for the  specific  language  governing  permissions  and
; limitations under the License.
;=========================================================================

;
;
;     Purpose:  Cryptography Primitive.
;               Purge block
;
;
;

%include "asmdefs.inc"
%include "ia_32e.inc"

%if (_IPP32E >= _IPP32E_M7)

segment .text align=IPP_ALIGN_FACTOR


;***************************************************************
;* Purpose:     Clear memory block
;* Do not call directly, use PurgeBlock instead.
;*
;* void PurgeBlockInternal(Ipp8u *pDst, int len)
;*
;***************************************************************

;;
;; Lib = M7
;;
align IPP_ALIGN_FACTOR
IPPASM PurgeBlockInternal,PUBLIC
        USES_GPR rsi,rdi
        USES_XMM
        COMP_ABI 2
;; rdi:  pDst:  BYTE,    ; mem being clear
;; rsi:  len:      DWORD     ; length

%if (_IPP32E >= _IPP32E_L9)
   ;; 32-byte stores (ymm, not zmm: no 512-bit uops next to SHA-NI/AVX2 code).
   ;; len >= 64: unaligned head store, aligned stores 2 per iteration, an overlapping
   ;; store that ends at pDst+len. len < 64: two overlapping stores of the largest
   ;; size that fits; below 32 bytes general-purpose stores only, so short calls touch no
   ;; vector register and need no vzeroupper. Zeros written twice are harmless. Branches
   ;; depend on len only. len <= 0: nothing.
   movsxd   rcx, esi
   test     rcx, rcx
   jle      .quit
   lea      rdx, [rdi + rcx]          ; end
   cmp      rcx, 32
   jb       .lt32
   vpxor    xmm0, xmm0, xmm0
   cmp      rcx, 64
   jb       .small
   vmovdqu  [rdi], ymm0               ; head
   add      rdi, 32
   and      rdi, -32                  ; first aligned address after the head
   lea      rcx, [rdx - 64]
align IPP_ALIGN_FACTOR
.purge64:
   cmp      rdi, rcx
   ja       .tail32
   vmovdqa  [rdi], ymm0
   vmovdqa  [rdi + 32], ymm0
   add      rdi, 64
   jmp      .purge64
.tail32:
   lea      rcx, [rdx - 32]
   cmp      rdi, rcx
   ja       .last32
   vmovdqa  [rdi], ymm0
.last32:
   vmovdqu  [rdx - 32], ymm0
   jmp      .done
.small:                               ; 32 <= len < 64
   vmovdqu  [rdi], ymm0
   vmovdqu  [rdx - 32], ymm0
   jmp      .done
.lt32:                                ; 1 <= len < 32
   xor      eax, eax
   cmp      rcx, 16
   jb       .lt16
   mov      [rdi], rax
   mov      [rdi + 8], rax
   mov      [rdx - 16], rax
   mov      [rdx - 8], rax
   jmp      .quit
.lt16:
   cmp      rcx, 8
   jb       .lt8
   mov      [rdi], rax
   mov      [rdx - 8], rax
   jmp      .quit
.lt8:
   cmp      rcx, 4
   jb       .lt4
   mov      [rdi], eax
   mov      [rdx - 4], eax
   jmp      .quit
.lt4:
   mov      [rdi], al
   mov      [rdx - 1], al
   cmp      rcx, 2
   jbe      .quit
   mov      [rdi + 1], al
   jmp      .quit
.done:
   vzeroupper
%else
   movsxd   rcx, esi    ; store stream length
   xor      rax, rax
   sub      rcx, sizeof(qword)
   jl       .test_purge
.purge8:
   mov      qword [rdi], rax  ; clear
   add      rdi, sizeof(qword)
   sub      rcx, sizeof(qword)
   jge      .purge8

.test_purge:
   add      rcx, sizeof(qword)
   jz       .quit
.purge1:
   mov      byte [rdi], al
   add      rdi, sizeof(byte)
   sub      rcx, sizeof(byte)
   jg       .purge1
%endif

.quit:
   REST_XMM
   REST_GPR
   ret
ENDFUNC PurgeBlockInternal

%endif

