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
package com.vitorpamplona.marmot.features.ratchetTreeReference

/**
 * Where ratchet tree blobs go and come from (`features/ratchet-tree-reference.md`, "Upload" and "Fetching
 * and verification"). The app implements it over its blob hosts; `blossom-v1` is the only locator kind.
 */
interface RatchetTreeBlobs {
    /**
     * Store [blob] at one or two endpoints: [preferredServers] first (the group's
     * `encrypted-media.v2` default endpoints, in order), then the app's own media servers. Each upload is
     * authorized with a FRESH ephemeral key used for nothing else, never the account key, and the blob is
     * served without authorization.
     *
     * @return the server roots that stored it and confirmed its hash; empty when none did.
     */
    suspend fun upload(
        blob: ByteArray,
        preferredServers: List<String>,
    ): List<String>

    /** The bytes at [url], at most [maxBytes] of them; null when it serves none (or more). */
    suspend fun fetch(
        url: String,
        maxBytes: Long,
    ): ByteArray?
}

/** When this client sends a Welcome's ratchet tree by reference instead of inline. */
enum class RatchetTreeSendPolicy {
    /** Always inline, as a client without this feature does. */
    INLINE,

    /**
     * By reference when every added KeyPackage advertises `0xf2e1` and the inline Welcome would pass the
     * Nostr binding's 64 KiB inline threshold ([INLINE_THRESHOLD_BYTES]), inline otherwise.
     */
    WHEN_LARGE,

    /** By reference whenever every added KeyPackage advertises `0xf2e1`: what interop tests use. */
    WHEN_SUPPORTED,
    ;

    companion object {
        /** `transports/nostr.md`: 65,536 bytes of the serialized gift-wrapped event. */
        const val INLINE_THRESHOLD_BYTES = 65_536

        /** How long the inviter keeps the blob available after it releases a delivery: 30 days. */
        const val AVAILABILITY_SECS = 30L * 24 * 60 * 60

        /** The local cap on a blob this client fetches. */
        const val MAX_FETCH_BYTES = 16L * 1024 * 1024

        /** Clock skew allowed when checking a reference's `available_until`. */
        const val CLOCK_SKEW_SECS = 10L * 60
    }
}
