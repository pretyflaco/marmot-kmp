/*
 * Copyright (c) 2025 Vitor Pamplona
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy of
 * this software and associated documentation files (the "Software"), to deal in
 * the Software without restriction, including without limitation the rights to use,
 * copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the
 * Software, and to permit persons to whom the Software is furnished to do so,
 * subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS
 * FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR
 * COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN
 * AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION
 * WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
 */
package com.vitorpamplona.marmot.appComponents.accountIdentityProof

import com.vitorpamplona.crypto.mldsa.MlDsa44
import com.vitorpamplona.crypto.mldsa.MlDsaKeyPair
import com.vitorpamplona.crypto.random.RandomInstance
import com.vitorpamplona.quartz.nip01Core.core.HexKey
import com.vitorpamplona.quartz.nip01Core.core.toHexKey
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * Where an account's 32-byte ML-DSA-44 seed `ξ` lives (`account-identity-proof-v3.md`, "Key
 * management"). The app backs it with its secure key storage; the seed never goes into a backup.
 *
 * The contract is fail-closed, as MDK's `ensure_pq_identity_seed` is:
 * - [load] returns null ONLY when the store confirms it holds no seed for the account. When it
 *   cannot tell (a locked keyring, a key that would not decrypt, an I/O error) it throws, and the
 *   caller mints nothing: a fresh seed there would silently replace the account's key.
 * - [save] either stores the seed durably or throws.
 */
interface AccountPqSeedStore {
    suspend fun load(account: HexKey): ByteArray?

    suspend fun save(
        account: HexKey,
        seed: ByteArray,
    )

    /** Removes [account]'s seed (account removal, a failed write's rollback). Absent is not an error. */
    suspend fun delete(account: HexKey)
}

/** An [AccountPqSeedStore] in memory, for tests and for clients that keep no keys on disk. */
class InMemoryAccountPqSeedStore : AccountPqSeedStore {
    private val mutex = Mutex()
    private val seeds = HashMap<HexKey, ByteArray>()

    override suspend fun load(account: HexKey): ByteArray? = mutex.withLock { seeds[account]?.copyOf() }

    override suspend fun save(
        account: HexKey,
        seed: ByteArray,
    ) = mutex.withLock { seeds[account] = seed.copyOf() }

    override suspend fun delete(account: HexKey) {
        mutex.withLock { seeds.remove(account) }
    }
}

/** The seed store could not answer, or holds a seed that is not 32 bytes: nothing was minted. */
class AccountPqSeedUnavailableException(
    message: String,
    cause: Throwable? = null,
) : Exception(message, cause)

/**
 * One account's post-quantum identity: its ML-DSA-44 keypair, from the seed in [store].
 *
 * [keyPair] is MDK's `ensure_pq_identity_seed`: load the seed; when the store confirms there is none,
 * draw a fresh 32-byte seed from the platform CSPRNG (never from the account's `nsec`, "Key-derivation
 * independence"), save it, read it back and compare, and remove it again when the read-back fails.
 * [replaceSeed] is MDK's `replace_pq_identity_seed`, for the kind 478 seed transfer: it writes the
 * new seed and restores the previous one if that write does not read back.
 *
 * A seed that had to be generated while the account already had leaves or KeyPackages carrying
 * another key is the lost-seed path: [status] says so ([Status.Active.generatedNow]), and the
 * manager refreshes those leaves and KeyPackages to the new key, which peers that pinned the old
 * one see as a key change.
 */
class AccountPqIdentity(
    private val store: AccountPqSeedStore,
    val account: HexKey,
) {
    sealed class Status {
        /** Not loaded yet. */
        data object Unknown : Status()

        /** The keypair is loaded; [pqPubKeyHash] is SHA-256 of its public key, the key's fingerprint. */
        class Active(
            val publicKey: ByteArray,
            val pqPubKeyHash: HexKey,
            /** True when this run generated the seed (first use, or the seed was lost). */
            val generatedNow: Boolean,
        ) : Status()

        /** The store could not answer: no KeyPackage, group or leaf refresh proceeds until it can. */
        class Unavailable(
            val reason: String,
        ) : Status()
    }

    private val mutex = Mutex()
    private var cached: MlDsaKeyPair? = null
    private val statusFlow = MutableStateFlow<Status>(Status.Unknown)
    val status: StateFlow<Status> = statusFlow.asStateFlow()

    /** The keypair, loading or (when confirmed absent) generating its seed. Throws [AccountPqSeedUnavailableException]. */
    suspend fun keyPair(): MlDsaKeyPair =
        mutex.withLock {
            cached?.let { return@withLock it }
            val loaded =
                try {
                    store.load(account)
                } catch (e: Exception) {
                    fail("The post-quantum key store could not be read", e)
                }
            val keyPair =
                if (loaded != null) {
                    if (loaded.size != MlDsa44.SEED_SIZE) fail("The stored post-quantum seed is ${loaded.size} bytes, not ${MlDsa44.SEED_SIZE}")
                    MlDsa44.keyPairFromSeed(loaded).also { activate(it, generatedNow = false) }
                } else {
                    MlDsa44.keyPairFromSeed(writeVerified(RandomInstance.bytes(MlDsa44.SEED_SIZE), previous = null)).also { activate(it, generatedNow = true) }
                }
            keyPair
        }

    /** The public key, when [keyPair] already loaded it; never touches the store. */
    fun loadedPublicKey(): ByteArray? = cached?.publicKey

    /**
     * Replaces the seed with [seed] (a 32-byte `ξ` another device of the account sent, kind 478). The
     * old seed is restored when the new one does not read back. Returns the new keypair. A store that
     * already holds [seed] is not written to (MDK `AccountHome::replace_pq_identity_seed`). Throws
     * [AccountPqSeedUnavailableException] when the store cannot answer: nothing changes then.
     */
    suspend fun replaceSeed(seed: ByteArray): MlDsaKeyPair =
        mutex.withLock {
            require(seed.size == MlDsa44.SEED_SIZE) { "A post-quantum seed is ${MlDsa44.SEED_SIZE} bytes" }
            val previous =
                try {
                    store.load(account)
                } catch (e: Exception) {
                    fail("The post-quantum key store could not be read", e)
                }
            try {
                if (previous != null && previous.contentEquals(seed)) {
                    val current = cached
                    if (current != null && current.publicKey.contentEquals(MlDsa44.keyPairFromSeed(seed).publicKey)) return@withLock current
                    return@withLock MlDsa44.keyPairFromSeed(seed).also { activate(it, generatedNow = false) }
                }
                MlDsa44.keyPairFromSeed(writeVerified(seed, previous)).also { activate(it, generatedNow = false) }
            } finally {
                previous?.fill(0)
            }
        }

    /**
     * A copy of the stored seed, for sending it to a device this one linked (kind 478): the caller
     * fills it with zeros once encoded. Null when the store confirms it holds none; throws
     * [AccountPqSeedUnavailableException] when it cannot answer. Never logged, never cached.
     */
    suspend fun seedForTransfer(): ByteArray? =
        mutex.withLock {
            val loaded =
                try {
                    store.load(account)
                } catch (e: Exception) {
                    fail("The post-quantum key store could not be read", e)
                }
            if (loaded != null && loaded.size != MlDsa44.SEED_SIZE) {
                loaded.fill(0)
                fail("The stored post-quantum seed is not ${MlDsa44.SEED_SIZE} bytes")
            }
            loaded
        }

    /** Deletes the seed (the account is being removed from this device). */
    suspend fun forget() =
        mutex.withLock {
            store.delete(account)
            cached = null
            statusFlow.value = Status.Unknown
        }

    private suspend fun writeVerified(
        seed: ByteArray,
        previous: ByteArray?,
    ): ByteArray {
        try {
            store.save(account, seed)
            val back = store.load(account)
            if (back == null || !back.contentEquals(seed)) throw IllegalStateException("the post-quantum seed did not read back")
            return back
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            try {
                if (previous != null) store.save(account, previous) else store.delete(account)
            } catch (rollback: Exception) {
                e.addSuppressed(rollback)
            }
            fail("The post-quantum seed could not be stored", e)
        }
    }

    private fun activate(
        keyPair: MlDsaKeyPair,
        generatedNow: Boolean,
    ) {
        cached = keyPair
        statusFlow.value = Status.Active(keyPair.publicKey, AccountIdentityProofV3.pqPubKeyHash(keyPair.publicKey).toHexKey(), generatedNow)
    }

    private fun fail(
        reason: String,
        cause: Throwable? = null,
    ): Nothing {
        statusFlow.value = Status.Unavailable(reason)
        throw AccountPqSeedUnavailableException(reason, cause)
    }
}
