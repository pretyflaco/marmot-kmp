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

import com.vitorpamplona.quartz.nip01Core.core.HexKey
import kotlin.concurrent.Volatile

/**
 * Where [MarmotManager] keeps the Welcomes held for a post-quantum key confirmation
 * ([MarmotManager.heldWelcomeStore]), as one blob. It holds decrypted Welcome rumors, so the app
 * encrypts it at rest.
 */
interface MarmotHeldWelcomeStore {
    /** The saved blob, null when none was ever saved. Throws when the store cannot answer. */
    suspend fun load(): ByteArray?

    suspend fun save(bytes: ByteArray)
}

/** A [MarmotHeldWelcomeStore] in memory. */
class InMemoryMarmotHeldWelcomeStore : MarmotHeldWelcomeStore {
    @Volatile
    private var bytes: ByteArray? = null

    override suspend fun load(): ByteArray? = bytes?.copyOf()

    override suspend fun save(bytes: ByteArray) {
        this.bytes = bytes.copyOf()
    }
}

private const val HELD_WELCOMES_FORMAT = "marmot-held-welcomes-v1"

/** One line per held group: `H`, the group id and the Welcome rumor's JSON, tab-separated. */
internal fun encodeHeldWelcomes(rumors: Map<HexKey, String>): ByteArray =
    buildString {
        append(HELD_WELCOMES_FORMAT).append('\n')
        for ((groupId, json) in rumors) {
            // Compact JSON escapes every control character, so it holds no tab or newline.
            append("H\t")
                .append(groupId)
                .append('\t')
                .append(json)
                .append('\n')
        }
    }.encodeToByteArray()

/** [encodeHeldWelcomes] read back; an unknown format or a malformed line is skipped. */
internal fun decodeHeldWelcomes(bytes: ByteArray?): Map<HexKey, String> {
    if (bytes == null) return emptyMap()
    val lines = bytes.decodeToString().split('\n')
    if (lines.firstOrNull() != HELD_WELCOMES_FORMAT) return emptyMap()
    val out = LinkedHashMap<HexKey, String>()
    for (line in lines.drop(1)) {
        val parts = line.split('\t', limit = 3)
        if (parts.size == 3 && parts[0] == "H" && parts[1].isNotEmpty()) out[parts[1]] = parts[2]
    }
    return out
}
