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
package com.vitorpamplona.marmot.appComponents

import com.vitorpamplona.crypto.xwing.XWing
import com.vitorpamplona.crypto.xwing.XWingKeyPair
import com.vitorpamplona.mls.codec.TlsReader
import com.vitorpamplona.mls.codec.TlsWriter
import com.vitorpamplona.mls.components.AppDataDictionary
import com.vitorpamplona.mls.components.ComponentData
import com.vitorpamplona.mls.components.ComponentsList
import com.vitorpamplona.mls.messages.MlsKeyPackage

/**
 * `marmot.transport.nostr.welcome-wrap-key.v1` (`0x8014`): the per-KeyPackage X-Wing
 * (`MLKEM768-X25519`, HPKE KEM `0x647a`) key a kind 442 post-quantum Welcome is sealed to
 * (`app-components/nostr-welcome-wrap-key-v1.md`).
 *
 * ```text
 * struct { uint16 kem_id; opaque public_key<1..8192>; } NostrWelcomeWrapKeyV1;
 * ```
 *
 * It lives only in the `app_data_dictionary` of `KeyPackage.extensions`, never in a leaf, a
 * GroupContext or a private (kind 460) KeyPackage, and no group may require it. Each KeyPackage
 * gets a fresh keypair; the private half never leaves the device.
 */
class NostrWelcomeWrapKeyV1(
    val kemId: Int,
    val publicKey: ByteArray,
) {
    fun encode(): ByteArray {
        val w = TlsWriter()
        w.putUint16(kemId)
        w.putOpaqueVarInt(publicKey)
        return w.toByteArray()
    }

    fun toComponent(): ComponentData = ComponentData(AppComponentIds.NOSTR_WELCOME_WRAP_KEY_V1, encode())

    /** What a KeyPackage says about its wrap key, from its decoded, signature-checked extensions. */
    sealed class Presence {
        /** No `0x8014` anywhere: a legacy kind 444 Welcome is allowed. */
        object Absent : Presence()

        /** A valid key: the Welcome MUST be kind 442 to it. */
        class Present(
            val key: NostrWelcomeWrapKeyV1,
        ) : Presence()

        /** Malformed, unsupported, or advertised without an entry: the candidate is rejected (fail closed). */
        class Invalid(
            val reason: String,
        ) : Presence()
    }

    companion object {
        /** `MLKEM768-X25519` (draft-ietf-hpke-pq), the one registered KEM. */
        const val KEM_XWING = XWing.HPKE_KEM_ID

        /** The canonical size of an `0x647a` entry: kem_id, the `0x44c0` length prefix and 1,216 key bytes. */
        const val ENCODED_SIZE = 2 + 2 + XWing.PUBLIC_KEY_SIZE

        fun of(keyPair: XWingKeyPair): NostrWelcomeWrapKeyV1 = NostrWelcomeWrapKeyV1(KEM_XWING, keyPair.publicKey)

        /**
         * Strictly decodes [data]: canonical encoding, no trailing bytes, the registered KEM, a
         * 1,216-byte key whose ML-KEM coefficients are below q and whose X25519 half is not low
         * order. Null for anything else.
         */
        fun decode(data: ByteArray): NostrWelcomeWrapKeyV1? =
            try {
                val r = TlsReader(data)
                val kem = r.readUint16()
                val key = r.readOpaqueVarInt()
                when {
                    r.hasRemaining -> null

                    kem != KEM_XWING -> null

                    // Canonical length: an over-long varint prefix is malformed even with the right key.
                    data.size != ENCODED_SIZE -> null

                    !XWing.isValidPublicKey(key) -> null

                    else -> NostrWelcomeWrapKeyV1(kem, key)
                }
            } catch (e: Exception) {
                null
            }

        /** The `0x8014` entry of [keyPackage]'s KeyPackage-level dictionary, raw, or null when it has none. */
        private fun rawEntry(keyPackage: MlsKeyPackage): ByteArray? =
            try {
                AppDataDictionary.fromExtensions(keyPackage.extensions)?.get(AppComponentIds.NOSTR_WELCOME_WRAP_KEY_V1)
            } catch (e: Exception) {
                null
            }

        /** Whether [keyPackage]'s leaf lists `0x8014` among the components it supports. */
        fun isAdvertised(keyPackage: MlsKeyPackage): Boolean =
            try {
                AppDataDictionary
                    .fromExtensions(keyPackage.leafNode.extensions)
                    ?.get(ComponentsList.APP_COMPONENTS_ID)
                    ?.let { ComponentsList.decode(it) }
                    ?.contains(AppComponentIds.NOSTR_WELCOME_WRAP_KEY_V1) == true
            } catch (e: Exception) {
                false
            }

        /** "Validation" and "Selection, downgrade resistance, and fallback" of `transports/nostr.md`. */
        fun presenceIn(keyPackage: MlsKeyPackage): Presence {
            val raw = rawEntry(keyPackage)
            if (raw == null) {
                return if (isAdvertised(keyPackage)) Presence.Invalid("the leaf advertises 0x8014 but the KeyPackage carries no wrap key") else Presence.Absent
            }
            val key = decode(raw) ?: return Presence.Invalid("the KeyPackage's 0x8014 wrap key is malformed or unsupported")
            // The leaf in a 0x8014 KeyPackage need not list it for the entry to be usable: the entry is what
            // the inviter reads. An entry without the advertisement is still delivered to as kind 442.
            return Presence.Present(key)
        }
    }
}
