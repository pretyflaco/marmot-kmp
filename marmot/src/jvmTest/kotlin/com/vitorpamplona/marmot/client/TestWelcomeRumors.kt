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
package com.vitorpamplona.marmot.client

import com.vitorpamplona.marmot.features.ratchetTreeReference.RatchetTreeReference
import com.vitorpamplona.marmot.mip02Welcome.MarmotPqWelcomeV1
import com.vitorpamplona.quartz.marmot.mip02Welcome.WelcomeEvent
import com.vitorpamplona.quartz.nip01Core.core.Event
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi
import kotlin.test.assertEquals

/** What an invitee's Welcome rumor carries, for a kind 444 Welcome and a kind 442 post-quantum one alike. */
class OpenedWelcome(
    val mlsWelcome: ByteArray,
    val ratchetTree: RatchetTreeReference?,
)

/**
 * Opens a Welcome rumor this manager's account received, without joining: a kind 444 reads its
 * content and tags, a kind 442 is decrypted with the wrap key of the KeyPackage it was sent to.
 * A test reaches the MLS Welcome this way whichever kind the sender picked.
 */
@OptIn(ExperimentalEncodingApi::class)
suspend fun MarmotManager.openWelcomeRumor(rumor: Event): OpenedWelcome {
    if (rumor is WelcomeEvent) {
        val tree = if (RatchetTreeReference.isPresentIn(rumor.tags)) RatchetTreeReference.fromTags(rumor.tags) else null
        return OpenedWelcome(Base64.decode(rumor.welcomeBase64()), tree)
    }
    assertEquals(MarmotPqWelcomeV1.KIND, rumor.kind, "not a Welcome rumor")
    val (_, payload) = inboundProcessor.pqWelcomeTarget(rumor, signer.pubKey).getOrThrow()
    return OpenedWelcome(payload.mlsWelcome, payload.ratchetTree)
}

/** [MarmotManager.ingestWelcome] or [MarmotManager.ingestPqWelcome], by the rumor's kind. */
suspend fun MarmotManager.ingestWelcomeRumor(rumor: Event): MarmotIngestResult = if (rumor is WelcomeEvent) ingestWelcome(rumor) else ingestPqWelcome(rumor)
