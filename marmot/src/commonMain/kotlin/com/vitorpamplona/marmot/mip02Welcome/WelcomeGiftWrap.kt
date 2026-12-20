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

import com.vitorpamplona.marmot.appComponents.NostrWelcomeWrapKeyV1
import com.vitorpamplona.marmot.features.ratchetTreeReference.RatchetTreeReference
import com.vitorpamplona.marmot.mip02Welcome.WelcomeGiftWrap.wrapForRecipient
import com.vitorpamplona.quartz.marmot.mip02Welcome.WelcomeEvent
import com.vitorpamplona.quartz.nip01Core.core.Event
import com.vitorpamplona.quartz.nip01Core.core.HexKey
import com.vitorpamplona.quartz.nip01Core.core.hexToByteArray
import com.vitorpamplona.quartz.nip01Core.crypto.KeyPair
import com.vitorpamplona.quartz.nip01Core.relay.normalizer.NormalizedRelayUrl
import com.vitorpamplona.quartz.nip01Core.signers.NostrSigner
import com.vitorpamplona.quartz.nip01Core.signers.NostrSignerSync
import com.vitorpamplona.quartz.nip44Encryption.Nip44
import com.vitorpamplona.quartz.nip59Giftwrap.rumors.Rumor
import com.vitorpamplona.quartz.nip59Giftwrap.rumors.RumorAssembler
import com.vitorpamplona.quartz.nip59Giftwrap.seals.SealEvent
import com.vitorpamplona.quartz.nip59Giftwrap.wraps.GiftWrapEvent
import com.vitorpamplona.quartz.nip89AppHandlers.clientTag.withoutClientTag
import com.vitorpamplona.quartz.utils.TimeUtils
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi

/**
 * Composes the NIP-59 gift wrap pipeline for Marmot Welcome messages (MIP-02).
 *
 * The delivery flow:
 *   WelcomeEvent (unsigned rumor, kind:444)
 *     → SealEvent (kind:13, encrypted with sender's key)
 *       → GiftWrapEvent (kind:1059, encrypted with ephemeral key to recipient)
 *
 * CRITICAL: The Commit that adds the new member MUST be confirmed by relays
 * BEFORE calling [wrapForRecipient], to prevent MLS state forks.
 */
object WelcomeGiftWrap {
    /**
     * Wraps a WelcomeEvent through the full NIP-59 gift wrap pipeline.
     *
     * @param welcomeBase64 base64-encoded MLS Welcome message
     * @param keyPackageEventId event ID of the KeyPackage consumed for this invitation
     * @param relays relays where the new member should look for GroupEvents
     * @param recipientPubKey public key of the new member being invited
     * @param signer the sender's signer (used to seal the rumor)
     * @param createdAt timestamp for the welcome event (defaults to now)
     * @return GiftWrapEvent ready to publish to relays
     */
    suspend fun wrapForRecipient(
        welcomeBase64: String,
        keyPackageEventId: HexKey,
        relays: List<NormalizedRelayUrl>,
        recipientPubKey: HexKey,
        signer: NostrSigner,
        nostrGroupId: HexKey? = null,
        createdAt: Long = TimeUtils.now(),
        /** The delivery's ratchet tree reference, for a Welcome whose GroupInfo carries no tree. */
        ratchetTree: RatchetTreeReference? = null,
    ): GiftWrapEvent {
        // Step 1: Build the WelcomeEvent template directly as an unsigned rumor.
        // Per NIP-59 rumors MUST have an empty sig field, so we skip the outer
        // signature entirely and let the SealEvent carry authorship.
        val welcomeTemplate =
            WelcomeEvent.build(
                welcomeBase64 = welcomeBase64,
                keyPackageEventId = keyPackageEventId,
                relays = relays,
                nostrGroupId = nostrGroupId,
                createdAt = createdAt,
            ) {
                ratchetTree?.let { add(it.toTag()) }
            }
        val welcomeRumor: WelcomeEvent =
            RumorAssembler.assembleRumor(
                pubKey = signer.pubKey,
                ev = welcomeTemplate,
            )

        // Step 2: Create a Rumor from the unsigned event and seal it (kind:13)
        val rumor = Rumor.create(welcomeRumor)
        val sealEvent =
            SealEvent.create(
                rumor = rumor,
                encryptTo = recipientPubKey,
                // NIP-59: a seal carries no tags; the app's client tag would make MDK drop the wrap.
                signer = signer.withoutClientTag(),
            )

        // Step 3: Gift wrap (kind:1059) with an ephemeral key to the recipient
        return GiftWrapEvent.create(
            event = sealEvent,
            recipientPubKey = recipientPubKey,
        )
    }

    /**
     * A kind 442 post-quantum Welcome (`transports/nostr.md`, "Envelope format"): [mlsWelcome] sealed
     * by [MarmotPqWelcomeV1] to the target KeyPackage's [wrapKey], in an unsigned rumor with no tags
     * whose author is a fresh ephemeral key E2, in a kind 13 seal signed by E2, in a kind 1059 gift
     * wrap signed by another fresh key E1. All three timestamps are randomized. No signer call is
     * needed: nothing here carries the sender's identity, which the joiner learns from the MLS
     * GroupInfo. Relays travel only in GroupInfo `0x8004`.
     */
    @OptIn(ExperimentalEncodingApi::class)
    suspend fun wrapPqForRecipient(
        mlsWelcome: ByteArray,
        wrapKey: NostrWelcomeWrapKeyV1,
        keyPackageRef: ByteArray,
        recipientPubKey: HexKey,
        ratchetTree: RatchetTreeReference? = null,
        deliveryKind: Int = MarmotPqWelcomeV1.DELIVERY_PUBLISHED,
    ): GiftWrapEvent {
        val envelope = MarmotPqWelcomeV1.seal(recipientPubKey.hexToByteArray(), wrapKey, keyPackageRef, mlsWelcome, ratchetTree, deliveryKind)
        // E2: the seal and rumor key, used once. Its NIP-44 key is computed here rather than through a
        // signer, which would keep the throwaway key in the shared conversation-key cache.
        val sealKey = NostrSignerSync(KeyPair())
        val rumor: Event =
            RumorAssembler.assembleRumor(
                pubKey = sealKey.pubKey,
                createdAt = TimeUtils.randomWithTwoDays(),
                kind = MarmotPqWelcomeV1.KIND,
                tags = emptyArray(),
                content = Base64.Default.encode(envelope),
            )
        val conversationKey = Nip44.v2.computeConversationKey(sealKey.keyPair.privKey!!, recipientPubKey.hexToByteArray())
        val sealContent = Nip44.v2.encrypt(Rumor.toJson(Rumor.create(rumor)), conversationKey).encodePayload()
        conversationKey.fill(0)
        val seal: SealEvent = sealKey.sign(TimeUtils.randomWithTwoDays(), SealEvent.KIND, emptyArray(), sealContent)
        // E1: GiftWrapEvent.create signs with its own fresh key.
        return GiftWrapEvent.create(event = seal, recipientPubKey = recipientPubKey)
    }
}
