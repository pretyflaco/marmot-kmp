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

import com.vitorpamplona.crypto.chacha.ChaCha20Poly1305
import com.vitorpamplona.crypto.random.RandomInstance
import com.vitorpamplona.crypto.sha2.sha256
import com.vitorpamplona.mls.crypto.MlsCipherSuite
import com.vitorpamplona.mls.group.MlsGroup
import com.vitorpamplona.mls.schedule.KeySchedule
import com.vitorpamplona.quartz.nip01Core.core.toHexKey

/**
 * The encrypted ratchet tree blob of `features/ratchet-tree-reference.md` ("Blob"):
 *
 * ```text
 * plain    = uint32(L) || tree_bytes || zero bytes up to padded_len(L)
 * tree_key = MLS-Exporter("marmot", "ratchet-tree-v1", 32) at the Commit's resulting epoch
 * blob     = nonce(12) || ChaCha20-Poly1305(tree_key, nonce, plain, aad = "marmot-ratchet-tree-v1")
 * ```
 *
 * `tree_bytes` is the `ratchet_tree` extension data exactly as an inline Welcome would carry it. The key
 * is fixed ChaCha20-Poly1305 whatever the group's ciphersuite.
 */
object RatchetTreeBlob {
    const val EXPORTER_LABEL = "marmot"
    val TREE_KEY_CONTEXT = "ratchet-tree-v1".encodeToByteArray()
    const val TREE_KEY_LENGTH = 32
    val AAD = "marmot-ratchet-tree-v1".encodeToByteArray()
    private const val NONCE_SIZE = 12
    private const val TAG_SIZE = 16

    /** `tree_key` of the epoch [group] is at: the resulting epoch of the Commit whose Welcomes name the blob. */
    fun treeKey(group: MlsGroup): ByteArray = group.exporterSecret(EXPORTER_LABEL, TREE_KEY_CONTEXT, TREE_KEY_LENGTH)

    /**
     * `tree_key` from an epoch's exporter secret, for a joiner that has not built the group yet. The
     * exporter runs on the group's [suite] (its hash and `Nh`), even though the blob cipher stays fixed.
     */
    fun treeKeyFromExporterSecret(
        exporterSecret: ByteArray,
        suite: MlsCipherSuite = MlsCipherSuite.DEFAULT,
    ): ByteArray = KeySchedule.mlsExporter(exporterSecret, EXPORTER_LABEL, TREE_KEY_CONTEXT, TREE_KEY_LENGTH, suite)

    /**
     * NIP-44's `calc_padded_len` without its 65,535-byte cap: 32 up to 32 bytes, else the next multiple of
     * a chunk that is 32 while the next power of two is at most 256, and an eighth of it above.
     */
    fun paddedLen(length: Int): Int {
        require(length >= 1) { "a ratchet tree is never empty" }
        // Past 2^30 the next power of two overflows an Int and the loop below would never end.
        require(length <= 1 shl 30) { "a ratchet tree of $length bytes is too large to seal" }
        if (length <= 32) return 32
        var nextPower = 1
        while (nextPower < length) nextPower = nextPower shl 1
        val chunk = if (nextPower <= 256) 32 else nextPower / 8
        return chunk * ((length - 1) / chunk + 1)
    }

    /** The blob's length for a tree of [treeLength] bytes: `12 + 4 + padded_len(L) + 16`. */
    fun blobSize(treeLength: Int): Int = NONCE_SIZE + 4 + paddedLen(treeLength) + TAG_SIZE

    /** Encrypts [treeBytes] under [treeKey] with a fresh random nonce. */
    fun seal(
        treeBytes: ByteArray,
        treeKey: ByteArray,
        nonce: ByteArray = RandomInstance.bytes(NONCE_SIZE),
    ): ByteArray {
        require(treeKey.size == TREE_KEY_LENGTH) { "tree_key is $TREE_KEY_LENGTH bytes" }
        require(nonce.size == NONCE_SIZE) { "the nonce is $NONCE_SIZE bytes" }
        val length = treeBytes.size
        val plain = ByteArray(4 + paddedLen(length))
        plain[0] = (length ushr 24).toByte()
        plain[1] = (length ushr 16).toByte()
        plain[2] = (length ushr 8).toByte()
        plain[3] = length.toByte()
        treeBytes.copyInto(plain, 4)
        return nonce + ChaCha20Poly1305.encrypt(plain, AAD, nonce, treeKey)
    }

    /** The hex SHA-256 a reference names for [blob]. */
    fun hashOf(blob: ByteArray): String = sha256(blob).toHexKey()

    /**
     * The tree in [blob], after the checks of "Fetching and verification": decryption under [treeKey], the
     * length prefix, the exact padded length and all-zero padding.
     *
     * @throws IllegalArgumentException when any check fails ("Reference invalid").
     */
    fun open(
        blob: ByteArray,
        treeKey: ByteArray,
    ): ByteArray {
        require(blob.size >= NONCE_SIZE + 4 + 32 + TAG_SIZE) { "a ratchet tree blob is at least 64 bytes" }
        val nonce = blob.copyOfRange(0, NONCE_SIZE)
        val plain =
            ChaCha20Poly1305.decryptOrNull(blob.copyOfRange(NONCE_SIZE, blob.size), AAD, nonce, treeKey)
                ?: throw IllegalArgumentException("the ratchet tree blob does not decrypt under tree_key")
        val length =
            ((plain[0].toInt() and 0xff) shl 24) or ((plain[1].toInt() and 0xff) shl 16) or
                ((plain[2].toInt() and 0xff) shl 8) or (plain[3].toInt() and 0xff)
        require(length >= 1 && length <= plain.size - 4) { "the ratchet tree length prefix is out of range" }
        require(plain.size == 4 + paddedLen(length)) { "the ratchet tree blob is not padded to padded_len" }
        for (i in 4 + length until plain.size) require(plain[i].toInt() == 0) { "the ratchet tree padding is not zero" }
        return plain.copyOfRange(4, 4 + length)
    }
}
