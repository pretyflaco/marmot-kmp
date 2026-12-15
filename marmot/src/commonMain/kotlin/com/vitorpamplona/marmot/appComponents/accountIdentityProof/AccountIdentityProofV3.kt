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
import com.vitorpamplona.crypto.sha2.sha256
import com.vitorpamplona.marmot.appComponents.AppComponentIds
import com.vitorpamplona.marmot.foundation.authorizationProofs.MarmotAuthorizationProof
import com.vitorpamplona.marmot.mip01Groups.MlsCiphersuite
import com.vitorpamplona.marmot.mip01Groups.MlsSignatureScheme
import com.vitorpamplona.mls.codec.TlsReader
import com.vitorpamplona.mls.codec.TlsWriter
import com.vitorpamplona.quartz.nip01Core.core.Event
import com.vitorpamplona.quartz.nip01Core.core.HexKey
import com.vitorpamplona.quartz.nip01Core.core.hexToByteArray
import com.vitorpamplona.quartz.nip01Core.core.toHexKey
import com.vitorpamplona.quartz.nip01Core.crypto.EventHasher
import com.vitorpamplona.quartz.nip01Core.signers.EventTemplate
import com.vitorpamplona.quartz.nip01Core.signers.NostrSigner
import com.vitorpamplona.quartz.nip89AppHandlers.clientTag.withoutClientTag
import com.vitorpamplona.quartz.utils.Secp256k1Instance
import com.vitorpamplona.quartz.utils.TimeUtils

/**
 * `marmot.member.account-identity-proof.v3`, app component `0x8011`
 * (spec `app-components/account-identity-proof-v3.md`).
 *
 * The v2 proof (`0x8009`) binds a leaf's MLS signature key to the Nostr account in its
 * `BasicCredential` with one secp256k1 signature, which an adversary who breaks secp256k1 can
 * forge. This one binds the same leaf key with two signatures over the same inputs: the account's
 * BIP-340 signature of a local kind 490 event, and a Pure FIPS 204 ML-DSA-44 signature under the
 * account's post-quantum key ([AccountPqIdentity]), whose public half travels in the proof. The
 * classical half keeps every `npub` account and external signer working; the post-quantum half
 * only protects an account against a live secp256k1 forger when peers pinned its `pq_pubkey`
 * before the compromise ([PeerPqKeyPins]).
 *
 * The 3,836 bytes are fixed width:
 *
 * ```text
 * struct {
 *   MarmotAuthorizationProof classical_proof;   // 104 bytes, kind 490
 *   opaque pq_pubkey[1312];                     // ML-DSA-44 verification key
 *   opaque pq_signature[2420];                  // Pure ML-DSA-44 signature
 * } AccountIdentityProofV3;
 * ```
 *
 * It lives only in a LeafNode's `app_data_dictionary` (the KeyPackage leaf included), never in a
 * GroupContext, a KeyPackage-level dictionary, a GroupInfo, an `AppEphemeral` proposal or a SafeAAD
 * item, and never changes through `AppDataUpdate`. Like v2 it has no freshness rule: `created_at`
 * is signed and never compared with a clock.
 */
object AccountIdentityProofV3 {
    const val COMPONENT_ID = AppComponentIds.ACCOUNT_IDENTITY_PROOF_V3
    const val COMPONENT_NAME = "marmot.member.account-identity-proof.v3"

    /** Local signing template only: clients MUST NOT publish this kind to relays. */
    const val KIND = 490

    /** The proof-domain label of the `d` tag, and the ML-DSA-44 context string. */
    const val D_TAG_VALUE = "marmot.account-identity-proof.v3"

    const val CONTENT = "Authorize this MLS leaf key and post-quantum key for my Marmot account"

    /** `ctx = "marmot.account-identity-proof.v3"`: 32 ASCII bytes. */
    val CONTEXT: ByteArray = D_TAG_VALUE.encodeToByteArray()

    const val PQ_PUBKEY_SIZE = MlDsa44.PUBLIC_KEY_SIZE
    const val PQ_SIGNATURE_SIZE = MlDsa44.SIGNATURE_SIZE

    /** 104 + 1,312 + 2,420. A dictionary entry of any other length is malformed. */
    const val SIZE = MarmotAuthorizationProof.SIZE + PQ_PUBKEY_SIZE + PQ_SIGNATURE_SIZE

    /** `opaque mls_signature_key<1..8192>` in the TBS. */
    const val MAX_MLS_SIGNATURE_KEY_SIZE = 8192

    /** The ML-DSA-44 MLS signature scheme of ciphersuite `0x0020`. */
    private const val ML_DSA_44_SCHEME = "0x0904"
    private const val ML_DSA_65_SCHEME = "0x0905"
    private const val ML_DSA_87_SCHEME = "0x0906"

    /** The decoded component. */
    class Proof(
        val classicalProof: MarmotAuthorizationProof,
        val pqPubKey: ByteArray,
        val pqSignature: ByteArray,
    ) {
        init {
            require(pqPubKey.size == PQ_PUBKEY_SIZE) { "pq_pubkey must be $PQ_PUBKEY_SIZE bytes" }
            require(pqSignature.size == PQ_SIGNATURE_SIZE) { "pq_signature must be $PQ_SIGNATURE_SIZE bytes" }
        }

        val pqPubKeyHash: ByteArray get() = sha256(pqPubKey)

        fun encode(): ByteArray {
            val writer = TlsWriter()
            writer.putBytes(classicalProof.encode())
            writer.putBytes(pqPubKey)
            writer.putBytes(pqSignature)
            return writer.toByteArray()
        }
    }

    /** Exactly [SIZE] bytes with an in-range `created_at`, or null. */
    fun decodeOrNull(bytes: ByteArray): Proof? {
        if (bytes.size != SIZE) return null
        return try {
            val reader = TlsReader(bytes)
            val classical = MarmotAuthorizationProof.decode(reader.readBytes(MarmotAuthorizationProof.SIZE))
            Proof(classical, reader.readBytes(PQ_PUBKEY_SIZE), reader.readBytes(PQ_SIGNATURE_SIZE))
        } catch (e: IllegalArgumentException) {
            null
        }
    }

    /** `SHA-256(pq_pubkey)`, the shorthand the kind 490 event and the pins carry. */
    fun pqPubKeyHash(pqPubKey: ByteArray): ByteArray = sha256(pqPubKey)

    /**
     * The exact ordered tags of the kind 490 event: every element is signed, so name, order, arity
     * and value must match on both sides.
     */
    fun tags(
        ciphersuite: MlsCiphersuite,
        mlsSignatureKey: ByteArray,
        pqPubKeyHash: ByteArray,
    ): Array<Array<String>> =
        arrayOf(
            arrayOf("d", D_TAG_VALUE),
            arrayOf("component", AppComponentIds.toHex(COMPONENT_ID)),
            arrayOf("ciphersuite", ciphersuite.code),
            arrayOf("signature_scheme", ciphersuite.signatureScheme),
            arrayOf("mls_signature_key", mlsSignatureKey.toHexKey()),
            arrayOf("pq_pubkey_hash", pqPubKeyHash.toHexKey()),
        )

    /** The unsigned kind 490 event an account signer is asked to sign. */
    fun signingTemplate(
        ciphersuite: MlsCiphersuite,
        mlsSignatureKey: ByteArray,
        pqPubKey: ByteArray,
        createdAt: Long,
    ): EventTemplate<Event> = EventTemplate(createdAt, KIND, tags(ciphersuite, mlsSignatureKey, pqPubKeyHash(pqPubKey)), CONTENT)

    /** The kind 490 event id, for diagnostics and test vectors. */
    fun proofEventId(
        signerPubKey: HexKey,
        createdAt: Long,
        ciphersuite: MlsCiphersuite,
        mlsSignatureKey: ByteArray,
        pqPubKey: ByteArray,
    ): ByteArray = EventHasher.hashIdBytes(signerPubKey, createdAt, KIND, tags(ciphersuite, mlsSignatureKey, pqPubKeyHash(pqPubKey)), CONTENT)

    /**
     * `canonical_encode(AccountIdentityProofV3TBS)`: what the ML-DSA-44 signature covers.
     *
     * ```text
     * opaque signer_pubkey[32]; uint64 created_at; uint16 ciphersuite; uint16 signature_scheme;
     * opaque mls_signature_key<1..8192>; opaque pq_pubkey_hash[32];
     * ```
     */
    fun tbs(
        signerPubKey: ByteArray,
        createdAt: Long,
        ciphersuite: MlsCiphersuite,
        mlsSignatureKey: ByteArray,
        pqPubKeyHash: ByteArray,
    ): ByteArray {
        require(signerPubKey.size == MarmotAuthorizationProof.PUBKEY_SIZE) { "signer_pubkey must be 32 bytes" }
        require(mlsSignatureKey.size in 1..MAX_MLS_SIGNATURE_KEY_SIZE) { "mls_signature_key must be 1..$MAX_MLS_SIGNATURE_KEY_SIZE bytes" }
        require(pqPubKeyHash.size == 32) { "pq_pubkey_hash must be 32 bytes" }
        val writer = TlsWriter()
        writer.putBytes(signerPubKey)
        writer.putUint64(createdAt)
        writer.putUint16(uint16(ciphersuite.code))
        writer.putUint16(uint16(ciphersuite.signatureScheme))
        writer.putOpaqueVarInt(mlsSignatureKey)
        writer.putBytes(pqPubKeyHash)
        return writer.toByteArray()
    }

    private fun uint16(hex: String): Int = hex.removePrefix("0x").toInt(16)

    /**
     * Whether [mlsSignatureKey] is a valid key of [ciphersuite]'s signature scheme, which the spec
     * requires before a TBS is built: a 32-byte Ed25519 point that is not of small order, or an
     * ML-DSA public key of its fixed size (every bit pattern of that size is one).
     */
    fun isValidMlsSignatureKey(
        ciphersuite: MlsCiphersuite,
        mlsSignatureKey: ByteArray,
    ): Boolean {
        if (mlsSignatureKey.isEmpty() || mlsSignatureKey.size > MAX_MLS_SIGNATURE_KEY_SIZE) return false
        return when (ciphersuite.signatureScheme) {
            MlsSignatureScheme.ED25519 -> mlsSignatureKey.size == 32 && !isSmallOrderEd25519(mlsSignatureKey)

            ML_DSA_44_SCHEME -> mlsSignatureKey.size == 1312

            ML_DSA_65_SCHEME -> mlsSignatureKey.size == 1952

            ML_DSA_87_SCHEME -> mlsSignatureKey.size == 2592

            // P-256, P-384, P-521 and Ed448 suites are not ones Marmot runs: refused, as MDK refuses
            // every scheme it cannot check.
            else -> false
        }
    }

    /**
     * The encodings of the eight small-order Ed25519 points, sign bit cleared (libsodium's
     * `has_small_order` list, which also covers the non-canonical `p`, `p - 1` and `p + 1`).
     */
    private val SMALL_ORDER_ED25519: List<ByteArray> =
        listOf(
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0100000000000000000000000000000000000000000000000000000000000000",
            "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
            "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        ).map { it.hexToByteArray() }

    private fun isSmallOrderEd25519(key: ByteArray): Boolean {
        val masked = key.copyOf().also { it[31] = (it[31].toInt() and 0x7f).toByte() }
        return SMALL_ORDER_ED25519.any { it.contentEquals(masked) }
    }

    /** `ONE` as a 32-byte scalar, for [isValidAccountKey]. */
    private val SCALAR_ONE = ByteArray(32).also { it[31] = 1 }

    /**
     * Whether [identity] is a valid 32-byte x-only secp256k1 public key: multiplying the even-y
     * point `02 || x` by one fails for an x that is not on the curve or not below the field prime.
     */
    fun isValidAccountKey(identity: ByteArray): Boolean {
        if (identity.size != MarmotAuthorizationProof.PUBKEY_SIZE) return false
        return try {
            Secp256k1Instance.pubKeyTweakMulCompact(identity, SCALAR_ONE).contentEquals(identity)
        } catch (e: Exception) {
            false
        }
    }

    /**
     * Have [signer] and [pqKeyPair] authorize [mlsSignatureKey] for [signer]'s account.
     *
     * The kind 490 event goes to the bare signer (never the client-tag decorator, as for v2), and
     * what comes back is checked field by field before its signature is taken: an external signer
     * (NIP-46, NIP-55) may return something other than what it was asked to sign. The ML-DSA-44
     * signature is hedged (FIPS 204 §3.4). The finished component is validated before it is
     * returned, so a proof this client produces is always one it would accept.
     */
    suspend fun create(
        signer: NostrSigner,
        pqKeyPair: MlDsaKeyPair,
        ciphersuite: MlsCiphersuite,
        mlsSignatureKey: ByteArray,
        createdAt: Long = TimeUtils.now(),
    ): Proof {
        require(createdAt in 1..MarmotAuthorizationProof.MAX_CREATED_AT) {
            "account identity proof created_at must be in 1..${MarmotAuthorizationProof.MAX_CREATED_AT}"
        }
        require(pqKeyPair.publicKey.size == PQ_PUBKEY_SIZE) { "not an ML-DSA-44 key pair" }
        require(isValidMlsSignatureKey(ciphersuite, mlsSignatureKey)) { "the leaf signature key is not valid for ${ciphersuite.code}" }
        val account = signer.pubKey.hexToByteArray()
        require(isValidAccountKey(account)) { "the account key is not a valid secp256k1 x-only key" }

        val template = signingTemplate(ciphersuite, mlsSignatureKey, pqKeyPair.publicKey, createdAt)
        val signed: Event = signer.withoutClientTag().sign(template)
        require(signed.pubKey == signer.pubKey) { "signer returned a kind 490 proof event authored by a different account" }
        require(signed.createdAt == createdAt && signed.kind == KIND && signed.content == CONTENT) {
            "signer returned a different kind 490 proof event than requested"
        }
        require(sameTags(signed.tags, template.tags)) { "signer altered the kind 490 proof event tags" }
        require(EventHasher.hashIdCheck(signed.id, signed.pubKey, signed.createdAt, signed.kind, signed.tags, signed.content)) {
            "signer returned a kind 490 proof event whose id does not match its fields"
        }
        val classical = MarmotAuthorizationProof(account, createdAt, signed.sig.hexToByteArray())
        require(classical.verifySignatureOver(KIND, template.tags, CONTENT)) { "signer returned a kind 490 proof event with an invalid signature" }

        val message = tbs(account, createdAt, ciphersuite, mlsSignatureKey, pqPubKeyHash(pqKeyPair.publicKey))
        val pqSignature = MlDsa44.sign(pqKeyPair.privateKey, message, CONTEXT)
        val proof = Proof(classical, pqKeyPair.publicKey.copyOf(), pqSignature)
        val check = validate(proof.encode(), account, mlsSignatureKey, ciphersuite)
        check(check == Result.VALID) { "the account identity proof v3 just made does not validate: $check" }
        return proof
    }

    /**
     * Rules 3 to 6 of "Deterministic MLS validation" for one `0x8011` entry: [componentData] of the
     * leaf whose `BasicCredential` identity is [credentialIdentity] and signature key
     * [mlsSignatureKey], under [ciphersuite] (the KeyPackage's for a KeyPackage, the group's for a
     * member leaf). Placement and advertisement (rules 1 and 2) are the dictionary's
     * ([AccountIdentityProofs]).
     */
    fun validate(
        componentData: ByteArray?,
        credentialIdentity: ByteArray,
        mlsSignatureKey: ByteArray,
        ciphersuite: MlsCiphersuite,
    ): Result {
        if (componentData == null) return Result.MISSING
        val proof = decodeOrNull(componentData) ?: return Result.MALFORMED
        if (!isValidAccountKey(credentialIdentity)) return Result.CREDENTIAL_IDENTITY_MISMATCH
        if (!proof.classicalProof.signerPubKey.contentEquals(credentialIdentity)) return Result.CREDENTIAL_IDENTITY_MISMATCH
        if (!isValidMlsSignatureKey(ciphersuite, mlsSignatureKey)) return Result.INVALID_LEAF_KEY
        val hash = proof.pqPubKeyHash
        if (!proof.classicalProof.verifySignatureOver(KIND, tags(ciphersuite, mlsSignatureKey, hash), CONTENT)) return Result.BAD_CLASSICAL_SIGNATURE
        val message = tbs(credentialIdentity, proof.classicalProof.createdAt, ciphersuite, mlsSignatureKey, hash)
        if (!MlDsa44.verify(proof.pqPubKey, message, proof.pqSignature, CONTEXT)) return Result.BAD_PQ_SIGNATURE
        return Result.VALID
    }

    /** Why a `0x8011` entry was refused, with the spec's error code. */
    enum class Result(
        val errorCode: String,
    ) {
        VALID(""),

        /** No `0x8011` entry where one was looked for. */
        MISSING("invalid_encoding"),

        /** Not exactly 3,836 bytes, or `created_at` out of `1..2^53 - 1` (rule 3). */
        MALFORMED("invalid_encoding"),

        /** The credential is not a valid x-only secp256k1 key, or is not `signer_pubkey` (rule 4). */
        CREDENTIAL_IDENTITY_MISMATCH("invalid_encoding"),

        /** The leaf signature key is not valid for the ciphersuite. */
        INVALID_LEAF_KEY("invalid_encoding"),

        /** The reconstructed kind 490 event's BIP-340 signature fails (rule 5). */
        BAD_CLASSICAL_SIGNATURE("invalid_signature"),

        /** The Pure ML-DSA-44 signature fails, canonical `sigDecode` included (rule 6). */
        BAD_PQ_SIGNATURE("invalid_signature"),
    }

    /** The `pq_pubkey` of a well-formed entry, without verifying it; null when malformed. */
    fun pqPubKeyOf(componentData: ByteArray?): ByteArray? = componentData?.let { decodeOrNull(it) }?.pqPubKey

    private fun sameTags(
        a: Array<Array<String>>,
        b: Array<Array<String>>,
    ): Boolean = a.size == b.size && a.indices.all { a[it].contentEquals(b[it]) }
}
