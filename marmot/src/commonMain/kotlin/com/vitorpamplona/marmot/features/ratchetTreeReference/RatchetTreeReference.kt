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

import com.vitorpamplona.quartz.nip01Core.core.HexKey

/**
 * One place a ratchet tree blob can be fetched from (`features/ratchet-tree-reference.md`, "Reference"),
 * with the locator kinds and structural rules of encrypted media: `kind` is 1..64 bytes of `a-z`,
 * `0-9` and `-`, `value` 1..2176 bytes of UTF-8.
 */
data class RatchetTreeLocator(
    val kind: String,
    val value: String,
) {
    /** `<kind> <value>`, the form a `ratchet_tree` tag carries. */
    fun encode(): String = "$kind $value"

    /** Whether [kind] and [value] keep the structural rules; a reference with a broken one is malformed. */
    fun isWellFormed(): Boolean = kind.length in 1..MAX_KIND && KIND.matches(kind) && value.isNotEmpty() && value.encodeToByteArray().size <= MAX_VALUE_BYTES

    companion object {
        /** The only locator kind this client follows: a BUD-01 Blossom fetch URL. */
        const val BLOSSOM_V1 = "blossom-v1"
        const val MAX_KIND = 64
        const val MAX_VALUE_BYTES = 2176
        private val KIND = Regex("^[a-z0-9-]+$")

        /** The `<kind> <value>` text split at its first space, or null when it has none. */
        fun decode(text: String): RatchetTreeLocator? {
            val space = text.indexOf(' ')
            if (space <= 0) return null
            return RatchetTreeLocator(text.substring(0, space), text.substring(space + 1))
        }

        /**
         * The `blossom-v1` locator of [blobSha256] on [serverRoot]: `server_root || "/" || hash_hex`, with
         * no extension, query or fragment. Built from the endpoint, never from a URL a server returned.
         */
        fun blossom(
            serverRoot: String,
            blobSha256: HexKey,
        ): RatchetTreeLocator = RatchetTreeLocator(BLOSSOM_V1, normalizeRoot(serverRoot) + "/" + blobSha256)

        /** The endpoint's base URL without a trailing `/`. */
        fun normalizeRoot(serverRoot: String): String = serverRoot.trim().trimEnd('/')
    }
}

/**
 * A ratchet tree reference: where a Welcome's ratchet tree is, as an encrypted blob, and how long it stays
 * there (`features/ratchet-tree-reference.md`). It carries no key: inviter and joiner both derive
 * `tree_key` from the Commit's resulting epoch ([RatchetTreeBlob.TREE_KEY_CONTEXT]).
 *
 * On Nostr it travels as the kind 444 `ratchet_tree` tag (`transports/nostr.md`, "Welcome delivery"):
 * `["ratchet_tree", "1", <blob_sha256>, <blob_size>, <available_until>, <locator>, ...]`.
 */
data class RatchetTreeReference(
    /** 1 to 4 unique locators, in the order the joiner tries them. */
    val locators: List<RatchetTreeLocator>,
    /** SHA-256 of the stored blob, lowercase hex. */
    val blobSha256: HexKey,
    /** The blob's length: at least 64 and less than 2^32. */
    val blobSize: Long,
    /** Unix seconds until which the inviter keeps the blob available, an unsigned 64-bit integer. */
    val availableUntil: ULong,
) {
    init {
        require(locators.size in 1..MAX_LOCATORS) { "a reference names 1 to $MAX_LOCATORS locators" }
        require(locators.toSet().size == locators.size) { "a reference repeats a locator" }
        require(locators.all { it.isWellFormed() }) { "a reference locator breaks the locator rules" }
        require(SHA256_HEX.matches(blobSha256)) { "blob_sha256 is 64 lowercase hex characters" }
        require(blobSize in MIN_BLOB_SIZE..<MAX_BLOB_SIZE_EXCLUSIVE) { "blob_size is at least $MIN_BLOB_SIZE and less than 2^32" }
    }

    /** The kind 444 `ratchet_tree` tag. */
    fun toTag(): Array<String> = arrayOf(TAG_NAME, VERSION, blobSha256, blobSize.toString(), availableUntil.toString()) + locators.map { it.encode() }

    /**
     * The locators this client can follow, in order: `blossom-v1` ones in the fallback fetch URL form that
     * name this reference's hash. A joiner skips the rest without contacting them.
     */
    fun usableBlossomUrls(): List<String> =
        locators
            .filter { it.kind == RatchetTreeLocator.BLOSSOM_V1 }
            .map { it.value }
            .filter { isBlossomFetchUrl(it, blobSha256) }

    companion object {
        const val TAG_NAME = "ratchet_tree"
        const val VERSION = "1"
        const val MAX_LOCATORS = 4
        const val MIN_BLOB_SIZE = 64L
        const val MAX_BLOB_SIZE_EXCLUSIVE = 1L shl 32
        private val SHA256_HEX = Regex("^[0-9a-f]{64}$")
        private val DECIMAL = Regex("^(0|[1-9][0-9]*)$")

        /** Whether [tags] carry a `ratchet_tree` tag at all, well formed or not. */
        fun isPresentIn(tags: Array<Array<String>>): Boolean = tags.any { it.isNotEmpty() && it[0] == TAG_NAME }

        /**
         * The reference in [tags], or null when there is none.
         *
         * @throws IllegalArgumentException when the tags carry more than one `ratchet_tree` tag or one
         *   that breaks a rule: the delivery is then malformed, and so rejected.
         */
        fun fromTags(tags: Array<Array<String>>): RatchetTreeReference? {
            val found = tags.filter { it.isNotEmpty() && it[0] == TAG_NAME }
            if (found.isEmpty()) return null
            require(found.size == 1) { "a Welcome carries at most one ratchet_tree tag" }
            return parse(found[0])
        }

        /** Parses one `ratchet_tree` tag; throws [IllegalArgumentException] when it is malformed. */
        fun parse(tag: Array<String>): RatchetTreeReference {
            require(tag.size in 6..9 && tag[0] == TAG_NAME) { "ratchet_tree carries five to eight values" }
            require(tag[1] == VERSION) { "unsupported ratchet_tree version ${tag[1]}" }
            require(DECIMAL.matches(tag[3]) && DECIMAL.matches(tag[4])) { "ratchet_tree sizes are plain decimals" }
            val size = requireNotNull(tag[3].toLongOrNull()) { "blob_size out of range" }
            val until = requireNotNull(tag[4].toULongOrNull()) { "available_until out of range" }
            val locators = tag.drop(5).map { requireNotNull(RatchetTreeLocator.decode(it)) { "a locator is `<kind> <value>`" } }
            return RatchetTreeReference(locators, tag[2], size, until)
        }

        /** `server_root || "/" || hash_hex` with no extension, query or fragment, over http(s). */
        fun isBlossomFetchUrl(
            url: String,
            blobSha256: HexKey,
        ): Boolean {
            if (!(url.startsWith("https://") || url.startsWith("http://"))) return false
            if (url.contains('?') || url.contains('#')) return false
            val slash = url.lastIndexOf('/')
            // A host between `://` and the hash's slash: `https:///<hash>` names no server.
            if (slash <= url.indexOf("://") + 3) return false
            return url.substring(slash + 1) == blobSha256 && url.substring(0, slash).isNotEmpty()
        }
    }
}
