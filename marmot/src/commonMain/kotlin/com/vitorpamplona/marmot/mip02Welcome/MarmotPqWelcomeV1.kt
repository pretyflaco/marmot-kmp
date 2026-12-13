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
package com.vitorpamplona.marmot.mip02Welcome

import com.vitorpamplona.crypto.hpke.Hpke
import com.vitorpamplona.crypto.hpke.HpkeAead
import com.vitorpamplona.crypto.hpke.HpkeKdf
import com.vitorpamplona.crypto.hpke.HpkeKem
import com.vitorpamplona.crypto.sha2.sha256
import com.vitorpamplona.crypto.xwing.XWing
import com.vitorpamplona.marmot.appComponents.NostrWelcomeWrapKeyV1
import com.vitorpamplona.marmot.features.ratchetTreeReference.RatchetTreeBlob
import com.vitorpamplona.marmot.features.ratchetTreeReference.RatchetTreeLocator
import com.vitorpamplona.marmot.features.ratchetTreeReference.RatchetTreeReference
import com.vitorpamplona.mls.codec.TlsReader
import com.vitorpamplona.mls.codec.TlsWriter
import com.vitorpamplona.mls.framing.WireFormat
import com.vitorpamplona.mls.messages.Welcome
import com.vitorpamplona.quartz.nip01Core.core.toHexKey

/**
 * `MarmotPqWelcomeV1`, the content of a kind 442 Welcome rumor (`transports/nostr.md`,
 * "Post-quantum Welcome outer envelope"):
 *
 * ```text
 * version(1) = 0x01 || kem_id(2) = 0x647a || enc(1120) || HPKE Base Seal("", plain)
 * plain = uint32_be(L) || MarmotPqWelcomePayloadV1 (L bytes) || zeros to padded_len(L)
 * hpke_info = "marmot-pq-welcome-v1" || 0x01 || kem_id || delivery_kind || recipient(32)
 *             || SHA-256(wrap_pk) || SHA-256(key_package_ref)
 * ```
 *
 * HPKE is `MLKEM768-X25519` / HKDF-SHA384 / ChaCha20Poly1305, sealed to the target KeyPackage's
 * `0x8014` key ([NostrWelcomeWrapKeyV1]). The envelope names no KeyPackage: a receiver finds its
 * own by trying each wrap key it holds, and `hpke_info` binds the one that opens.
 */
object MarmotPqWelcomeV1 {
    const val KIND = 442
    const val VERSION = 0x01
    const val DELIVERY_PUBLISHED = 0x01
    const val DELIVERY_REINIT = 0x02
    private val INFO_LABEL = "marmot-pq-welcome-v1".encodeToByteArray()
    const val INFO_SIZE = 120
    private const val HEADER_SIZE = 3
    private const val TAG_SIZE = 16
    private const val MIN_PLAIN_SIZE = 36

    /** The smallest decoded envelope for `0x647a`: header, enc and a 52-byte ciphertext. */
    const val MIN_SIZE = HEADER_SIZE + XWing.CIPHERTEXT_SIZE + MIN_PLAIN_SIZE + TAG_SIZE

    private val hpke = Hpke(HpkeKem.XWING, HpkeKdf.HKDF_SHA384, HpkeAead.CHACHA20_POLY1305)

    /** The 120-byte `hpke_info` binding the recipient account, the wrap key and the KeyPackage. */
    fun hpkeInfo(
        deliveryKind: Int,
        recipientPubKey: ByteArray,
        wrapPublicKey: ByteArray,
        keyPackageRef: ByteArray,
    ): ByteArray {
        require(deliveryKind == DELIVERY_PUBLISHED || deliveryKind == DELIVERY_REINIT) { "delivery_kind is 1 or 2" }
        require(recipientPubKey.size == 32) { "the recipient is a 32-byte x-only key" }
        val w = TlsWriter()
        w.putBytes(INFO_LABEL)
        w.putUint8(VERSION)
        w.putUint16(NostrWelcomeWrapKeyV1.KEM_XWING)
        w.putUint8(deliveryKind)
        w.putBytes(recipientPubKey)
        w.putBytes(sha256(wrapPublicKey))
        w.putBytes(sha256(keyPackageRef))
        return w.toByteArray().also { check(it.size == INFO_SIZE) }
    }

    /** `MarmotPqWelcomePayloadV1`, canonical. */
    fun encodePayload(
        mlsWelcome: ByteArray,
        ratchetTree: RatchetTreeReference?,
    ): ByteArray {
        val w = TlsWriter()
        w.putOpaqueVarInt(mlsWelcome)
        if (ratchetTree == null) {
            w.putUint8(0)
        } else {
            w.putUint8(1)
            encodeReference(w, ratchetTree)
        }
        return w.toByteArray()
    }

    /** `RatchetTreeReferenceV1` in the Marmot binary profile. */
    private fun encodeReference(
        w: TlsWriter,
        reference: RatchetTreeReference,
    ) {
        w.putUint8(1)
        w.putBytes(hexBytes(reference.blobSha256))
        w.putUint32(reference.blobSize)
        w.putUint64(reference.availableUntil.toLong())
        val locators = TlsWriter()
        for (locator in reference.locators) {
            locators.putOpaqueVarInt(locator.kind.encodeToByteArray())
            locators.putOpaqueVarInt(locator.value.encodeToByteArray())
        }
        w.putOpaqueVarInt(locators.toByteArray())
    }

    /** `uint32_be(L) || payload || zeros` up to `4 + padded_len(L)`. */
    fun pad(payload: ByteArray): ByteArray {
        val length = payload.size
        val plain = ByteArray(4 + RatchetTreeBlob.paddedLen(length))
        plain[0] = (length ushr 24).toByte()
        plain[1] = (length ushr 16).toByte()
        plain[2] = (length ushr 8).toByte()
        plain[3] = length.toByte()
        payload.copyInto(plain, 4)
        return plain
    }

    /**
     * Seals [mlsWelcome] (and its [ratchetTree] reference, if any) to [wrapKey], the target
     * KeyPackage's `0x8014` entry, for [recipientPubKey]'s account. [ephemeral] fixes the 64 bytes
     * of X-Wing encapsulation randomness, for tests only.
     */
    fun seal(
        recipientPubKey: ByteArray,
        wrapKey: NostrWelcomeWrapKeyV1,
        keyPackageRef: ByteArray,
        mlsWelcome: ByteArray,
        ratchetTree: RatchetTreeReference? = null,
        deliveryKind: Int = DELIVERY_PUBLISHED,
        ephemeral: ByteArray? = null,
    ): ByteArray {
        require(wrapKey.kemId == NostrWelcomeWrapKeyV1.KEM_XWING) { "unsupported 0x8014 KEM" }
        require(XWing.isValidPublicKey(wrapKey.publicKey)) { "invalid 0x8014 wrap key" }
        val plain = pad(encodePayload(mlsWelcome, ratchetTree))
        val info = hpkeInfo(deliveryKind, recipientPubKey, wrapKey.publicKey, keyPackageRef)
        val (enc, ctx) = hpke.setupSender(wrapKey.publicKey, info, ephemeral)
        val ciphertext = ctx.seal(ByteArray(0), plain)
        plain.fill(0)
        val w = TlsWriter()
        w.putUint8(VERSION)
        w.putUint16(NostrWelcomeWrapKeyV1.KEM_XWING)
        w.putBytes(enc)
        w.putBytes(ciphertext)
        return w.toByteArray()
    }

    /** A well-framed envelope, before any key is tried. */
    class Envelope(
        val enc: ByteArray,
        val ciphertext: ByteArray,
    )

    /**
     * Receiver step 4: version, a supported KEM and the minimum length. Throws
     * [IllegalArgumentException] otherwise: the delivery is rejected.
     */
    fun parse(bytes: ByteArray): Envelope {
        require(bytes.size >= MIN_SIZE) { "a MarmotPqWelcomeV1 is at least $MIN_SIZE bytes" }
        require((bytes[0].toInt() and 0xFF) == VERSION) { "unsupported MarmotPqWelcomeV1 version" }
        val kem = ((bytes[1].toInt() and 0xFF) shl 8) or (bytes[2].toInt() and 0xFF)
        require(kem == NostrWelcomeWrapKeyV1.KEM_XWING) { "unsupported MarmotPqWelcomeV1 KEM 0x${kem.toString(16)}" }
        val encEnd = HEADER_SIZE + XWing.CIPHERTEXT_SIZE
        return Envelope(bytes.copyOfRange(HEADER_SIZE, encEnd), bytes.copyOfRange(encEnd, bytes.size))
    }

    /** One local wrap key a delivery may be for, with the KeyPackage and delivery kind it is bound to. */
    class Candidate(
        val wrapPrivateKey: ByteArray,
        val wrapPublicKey: ByteArray,
        val keyPackageRef: ByteArray,
        val deliveryKind: Int = DELIVERY_PUBLISHED,
    )

    /** Receiver step 5 for one candidate: the plaintext, or null when this key does not open it. */
    fun tryOpen(
        envelope: Envelope,
        recipientPubKey: ByteArray,
        candidate: Candidate,
    ): ByteArray? {
        val info = hpkeInfo(candidate.deliveryKind, recipientPubKey, candidate.wrapPublicKey, candidate.keyPackageRef)
        return try {
            hpke.setupReceiver(envelope.enc, candidate.wrapPrivateKey, info).openOrNull(ByteArray(0), envelope.ciphertext)
        } catch (e: IllegalArgumentException) {
            null
        }
    }

    /** What an opened envelope carries. */
    class Payload(
        val mlsWelcome: ByteArray,
        val ratchetTree: RatchetTreeReference?,
    )

    /**
     * Receiver step 6: the length prefix, exact padding, zero padding, then the payload strictly,
     * with no trailing bytes, an `MLSMessage` of wire format `mls_welcome`, and a well-formed
     * reference. Throws [IllegalArgumentException] on any failure: the delivery is rejected.
     */
    fun decodePlain(plain: ByteArray): Payload {
        require(plain.size >= MIN_PLAIN_SIZE) { "the plaintext is at least $MIN_PLAIN_SIZE bytes" }
        val length =
            ((plain[0].toInt() and 0xFF) shl 24) or ((plain[1].toInt() and 0xFF) shl 16) or
                ((plain[2].toInt() and 0xFF) shl 8) or (plain[3].toInt() and 0xFF)
        require(length >= 1 && length <= plain.size - 4) { "the payload length is out of range" }
        require(plain.size == 4 + RatchetTreeBlob.paddedLen(length)) { "the plaintext is not padded to padded_len" }
        for (i in 4 + length until plain.size) require(plain[i].toInt() == 0) { "the padding is not zero" }
        return decodePayload(plain.copyOfRange(4, 4 + length))
    }

    fun decodePayload(payload: ByteArray): Payload {
        val r = TlsReader(payload)
        val mlsWelcome =
            try {
                r.readOpaqueVarInt()
            } catch (e: Exception) {
                throw IllegalArgumentException("the mls_welcome length is malformed", e)
            }
        require(mlsWelcome.isNotEmpty()) { "mls_welcome is empty" }
        val tree =
            when (r.readUint8()) {
                0 -> null
                1 -> decodeReference(r)
                else -> throw IllegalArgumentException("has_ratchet_tree must be 0 or 1")
            }
        require(!r.hasRemaining) { "trailing bytes after the payload" }
        requireWelcome(mlsWelcome)
        return Payload(mlsWelcome, tree)
    }

    private fun requireWelcome(bytes: ByteArray) {
        try {
            val r = TlsReader(bytes)
            require(r.readUint16() == 1) { "MLSMessage version must be mls10" }
            require(r.readUint16() == WireFormat.WELCOME.value) { "not an mls_welcome" }
            Welcome.decodeTls(r)
            require(!r.hasRemaining) { "trailing bytes after the Welcome" }
        } catch (e: IllegalArgumentException) {
            throw e
        } catch (e: Exception) {
            throw IllegalArgumentException("mls_welcome does not decode: ${e.message}", e)
        }
    }

    private fun decodeReference(r: TlsReader): RatchetTreeReference {
        try {
            require(r.readUint8() == 1) { "unsupported ratchet_tree reference version" }
            val hash = r.readBytes(32).toHexKey()
            val size = r.readUint32()
            val until = r.readUint64().toULong()
            val lr = TlsReader(r.readOpaqueVarInt())
            val locators = ArrayList<RatchetTreeLocator>()
            while (lr.hasRemaining) {
                val kind = lr.readOpaqueVarInt()
                val value = lr.readOpaqueVarInt()
                require(kind.size in 1..RatchetTreeLocator.MAX_KIND && value.size in 1..RatchetTreeLocator.MAX_VALUE_BYTES) { "a locator is out of bounds" }
                locators.add(RatchetTreeLocator(kind.decodeToString(throwOnInvalidSequence = true), value.decodeToString(throwOnInvalidSequence = true)))
            }
            // The reference's own rules: 1..4 unique well-formed locators, the size bounds, the hash form.
            return RatchetTreeReference(locators, hash, size, until)
        } catch (e: IllegalArgumentException) {
            throw e
        } catch (e: Exception) {
            throw IllegalArgumentException("the ratchet_tree reference is malformed: ${e.message}", e)
        }
    }

    private fun hexBytes(hex: String): ByteArray = ByteArray(hex.length / 2) { hex.substring(2 * it, 2 * it + 2).toInt(16).toByte() }
}
