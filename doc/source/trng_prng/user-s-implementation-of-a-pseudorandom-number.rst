.. _users-implementation-of-a-pseudorandom-num-gen:

User's Implementation of a Pseudorandom Number Generator
========================================================

Functions that need random numbers take two parameters: ``rndFunc`` and ``pRndParam``.
``rndFunc`` is a callback of the ``IppBitSupplier`` type. The library calls it with ``pRndParam``
each time it needs random bits. You can pass your own generator or a generator built on this
library, for example on the :ref:`Hash DRBG <hash-drbg-index>`
(see :ref:`Using a DRBG as the RNG Callback <rng-drbg-callback>`). Some functions also accept
``NULL`` and then use a default generator
(see :ref:`Random Number Generation in Multithreaded Applications <rng-multithreaded>`).

Syntax
------

.. code:: cpp

    typedef IppStatus (IPP_CALL *IppBitSupplier)(Ipp32u* pRand, int nBits, void* pEbsParams);

Include Files
-------------

``ippcp.h``

Parameters
----------

.. list-table::
   :header-rows: 0

   * - pRand
     - Pointer to the output buffer of ``(nBits + 31) / 32`` 32-bit words.
   * - nBits
     - Number of random bits to generate.
   * - pEbsParams
     - The ``pRndParam`` value passed to the library function. Use it to pass the generator state.

Description
-----------

The callback fills the low ``nBits`` bits of ``pRand`` with random bits and sets the unused high
bits of the last word to zero. The generator must meet the requirements in
:ref:`Security Requirements <rng-security-requirements>`.

If the callback returns any value other than ``ippStsNoErr``, the calling function stops with an
error. Most functions return the callback's status as-is. Some, for example the RSA functions,
return ``ippStsErr`` instead.

``ippsGFpECSetPointRandom`` and ``ippsDLPValidateDH`` also require a non-NULL ``pRndParam``.

Return Values
-------------

.. list-table::
   :header-rows: 0

   * - ippStsNoErr
     - Indicates no error. Any other value indicates an error.

.. _rng-multithreaded:

Random Number Generation in Multithreaded Applications
------------------------------------------------------

The default generator reads a hardware entropy source on every call, so it does not scale with
the number of threads. For multithreaded or high-throughput use, give each thread its own DRBG.

Default RNG When ``rndFunc`` Is NULL
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

If ``rndFunc`` is ``NULL``, these functions get random bits from ``ippsTRNGenRDSEED``:

.. list-table::
   :header-rows: 1

   * - Function
     - Random bytes per call
   * - ``ippsMLKEM_KeyGen``
     - 64
   * - ``ippsMLKEM_Encaps``, ``ippsMLDSA_KeyGen``, ``ippsMLDSA_Sign``
     - 32
   * - ``ippsLMSKeyGen``
     - n + 16
   * - ``ippsLMSSign``
     - n
   * - ``ippsXMSSKeyGen``
     - 3n

Here n is the hash output size of the parameter set in bytes. ``ippsMLKEM_Decaps``,
``ippsMLDSA_Verify``, ``ippsLMSVerify``, ``ippsXMSSSign``, and ``ippsXMSSVerify`` do not use
random numbers. All other functions that take ``rndFunc`` (RSA, ECC, DLP, prime generation)
require a non-NULL callback.

RDSEED reads the hardware entropy source directly. Its output rate is limited, depends on the
platform, and is shared by all cores of the processor. When many threads call these functions at
the same time, they compete for RDSEED: each call waits longer, and total throughput stops growing
with the number of threads.

If RDSEED has no data ready, the library retries each 64-bit read up to 320 times. If a read still
fails, the function returns ``ippStsErr``. If the CPU does not support RDSEED, the function
returns ``ippStsNotSupportedModeErr``. Always check the returned status.

A DRBG reads entropy only when it is seeded or reseeded, so most calls do not use RDSEED.

.. _rng-drbg-callback:

Using a DRBG as the RNG Callback
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

To use the library's :ref:`Hash DRBG <hash-drbg-index>` as ``rndFunc``:

1. Once per thread, create the DRBG:

   - Get the context sizes with ``ippsHashDRBG_EntropyInputCtxGetSize`` and
     ``ippsHashDRBG_GetSize``, and allocate both contexts. The entropy input buffer must hold at
     least 1.5 times the security strength: 384 bits for strength 256.
   - Call ``ippsHashDRBG_EntropyInputCtxInit``, ``ippsHashDRBG_Init``, and
     ``ippsHashDRBG_Instantiate``. Strength 256 covers every parameter set in
     :ref:`Security Requirements <rng-security-requirements>`. With a ``NULL`` entropy callback,
     the DRBG gets its entropy from RDSEED, or from RDRAND if RDSEED fails. To use a specific
     entropy source, pass your own callback to ``ippsHashDRBG_EntropyInputCtxInit``.

2. Write an ``IppBitSupplier`` callback that calls ``ippsHashDRBG_Gen`` with the thread's
   contexts, the instantiated security strength, no prediction resistance, and no additional
   input, and returns its status. ``ippsHashDRBG_Gen`` accepts up to 65536 bits per call.
3. Pass the callback as ``rndFunc`` and the thread's contexts as ``pRndParam``.
4. When the thread ends, call ``ippsHashDRBG_Uninstantiate`` to zeroize the DRBG state, then
   free both contexts.

Notes:

- **State ownership.** The DRBG state is not thread-safe. Use one DRBG per thread, or protect a
  shared one with a lock. After ``fork()``, create a new DRBG in the child. Otherwise the parent
  and child produce the same random bits.
- **Seeding and reseeding.** ``ippsHashDRBG_Instantiate`` seeds the DRBG.
  ``ippsHashDRBG_Gen`` reseeds it after 2\ :sup:`24` requests. Call ``ippsHashDRBG_Reseed`` to
  add fresh entropy sooner.
- **Errors.** Check the status of every DRBG call. If ``ippsHashDRBG_Gen`` fails, it clears the
  DRBG state: instantiate the DRBG again before the next call. A failed callback is reported as
  described in :ref:`Description <users-implementation-of-a-pseudorandom-num-gen>` above.

.. _rng-security-requirements:

Security Requirements
---------------------

Use an approved random bit generator (NIST SP 800-90A/B/C) with a security strength at least as
high as the algorithm needs. FIPS 203 (ML-KEM) and FIPS 204 (ML-DSA) set these minimum strengths:

.. list-table::
   :header-rows: 1

   * - Parameter set
     - Security strength
   * - ML-KEM-512, ML-DSA-44
     - 128 bits
   * - ML-KEM-768, ML-DSA-65
     - 192 bits
   * - ML-KEM-1024, ML-DSA-87
     - 256 bits

For LMS, see the ``rndFunc`` parameter of ``ippsLMSKeyGen`` and ``ippsLMSSign``.

The library's :ref:`Hash DRBG <hash-drbg-index>` implements SP 800-90A. ``ippsPRNGen`` implements
the older FIPS 186-2 generator, which is not approved for these algorithms.
