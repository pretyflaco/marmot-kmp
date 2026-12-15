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

    /**
     * [upload], authorized by [authKey]: the blob's own ephemeral secp256k1 key, which the inviter
     * keeps until it deletes the blob ("Upload": the same key authorizes the upload, every re-upload
     * and the deletion, and nothing else). An app that cannot sign with a given key uploads with a
     * key of its own, and cannot delete the blob later.
     */
    suspend fun upload(
        blob: ByteArray,
        preferredServers: List<String>,
        authKey: ByteArray,
    ): List<String> = upload(blob, preferredServers)

    /** Store [blob] again at [serverRoot], authorized by [authKey]; true when it confirmed the hash. */
    suspend fun reupload(
        serverRoot: String,
        blob: ByteArray,
        authKey: ByteArray,
    ): Boolean = false

    /** Delete the blob [blobSha256] from [serverRoot], authorized by [authKey]; true when the host did. */
    suspend fun delete(
        serverRoot: String,
        blobSha256: String,
        authKey: ByteArray,
    ): Boolean = false

    /** Whether [serverRoot] still serves [blobSha256]: true, false, or null when it could not tell. */
    suspend fun holds(
        serverRoot: String,
        blobSha256: String,
    ): Boolean? = null
}

/** When this client sends a Welcome's ratchet tree by reference instead of inline. */
enum class RatchetTreeSendPolicy {
    /** Always inline, as a client without this feature does. */
    INLINE,

    /**
     * By reference when every added KeyPackage advertises `0xf2e1` and the inline Welcome would pass
     * [INLINE_THRESHOLD_BYTES], inline otherwise.
     */
    WHEN_LARGE,

    /** By reference whenever every added KeyPackage advertises `0xf2e1`: what interop tests use. */
    WHEN_SUPPORTED,
    ;

    companion object {
        /**
         * 1 MiB of the serialized gift-wrapped event, MDK's `RATCHET_TREE_INLINE_THRESHOLD_BYTES`.
         *
         * `transports/nostr.md` suggests 65,536 bytes (strfry's default `maxEventSize`), but the same
         * binding asks group and inbox relays to accept 2 MiB events, and a `0x0020` leaf with its
         * `0x8011` proof is large enough that 64 KiB would send most post-quantum chats of four or
         * more by reference. White Noise, since MDK #4301 and #4325, fetches such a tree on its own only
         * from its deployment's servers and holds the invite for the user's consent otherwise, so a
         * by-reference invite from us would wait. Matching MDK keeps those invites inline.
         */
        const val INLINE_THRESHOLD_BYTES = 1_048_576

        /** How long the inviter keeps the blob available after it releases a delivery: 30 days. */
        const val AVAILABILITY_SECS = 30L * 24 * 60 * 60

        /** The local cap on a blob this client fetches. */
        const val MAX_FETCH_BYTES = 16L * 1024 * 1024

        /** Clock skew allowed when checking a reference's `available_until`. */
        const val CLOCK_SKEW_SECS = 10L * 60
    }
}
