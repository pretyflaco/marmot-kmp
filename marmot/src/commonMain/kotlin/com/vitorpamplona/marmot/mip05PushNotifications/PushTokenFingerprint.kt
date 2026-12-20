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
package com.vitorpamplona.marmot.mip05PushNotifications

import com.vitorpamplona.crypto.sha2.sha256
import com.vitorpamplona.mls.codec.TlsWriter
import com.vitorpamplona.quartz.marmot.mip05PushNotifications.PushPlatform
import com.vitorpamplona.quartz.marmot.mip05PushNotifications.PushSignedRecord
import com.vitorpamplona.quartz.nip01Core.core.toHexKey

/**
 * The `token_fingerprint` a producer writes into its push records (`features/push-notifications.md`,
 * "Token fingerprint", marmot#569): salted per `(group_id, member_id)`, so one device's token gives
 * unlinkable fingerprints in different groups and accounts, and nobody who lacks the MLS group id
 * can match a token against it offline.
 *
 * ```text
 * SHA-256("marmot-push-token-fingerprint-v1" || group_id<1..255> || member_id[32]
 *         || platform_byte[1] || device_token<1..1021>)
 * token_fingerprint = "sha256:" || lowercase_hex(first 12 bytes)
 * ```
 *
 * Both vectors carry a QUIC variable-length prefix. Recipients cannot recompute it (they hold no
 * token) and only check the wire syntax ([PushSignedRecord.fingerprintBytes]), so records from a
 * producer that still writes the legacy unsalted `SHA-256(platform_byte || device_token)`
 * ([PushSignedRecord.fingerprintOf]) stay valid; this library no longer produces that form.
 */
object PushTokenFingerprint {
    /** The 32-byte ASCII domain prefix, with no terminator. */
    const val DOMAIN = "marmot-push-token-fingerprint-v1"

    const val MAX_GROUP_ID_BYTES = 255
    const val MAX_DEVICE_TOKEN_BYTES = 1021

    /**
     * The fingerprint of [deviceToken] on [platform] for the member [memberId] (its 32-byte
     * BasicCredential identity) in the MLS group [groupId] (its raw group id).
     */
    fun of(
        groupId: ByteArray,
        memberId: ByteArray,
        platform: PushPlatform,
        deviceToken: ByteArray,
    ): String {
        require(groupId.size in 1..MAX_GROUP_ID_BYTES) { "group_id must be 1..$MAX_GROUP_ID_BYTES bytes, was ${groupId.size}" }
        require(memberId.size == 32) { "member_id must be 32 bytes, was ${memberId.size}" }
        require(deviceToken.size in 1..MAX_DEVICE_TOKEN_BYTES) { "device_token must be 1..$MAX_DEVICE_TOKEN_BYTES bytes, was ${deviceToken.size}" }
        val writer = TlsWriter()
        writer.putBytes(DOMAIN.encodeToByteArray())
        writer.putOpaqueVarInt(groupId)
        writer.putBytes(memberId)
        writer.putUint8(platform.byte.toInt() and 0xFF)
        writer.putOpaqueVarInt(deviceToken)
        val digest = sha256(writer.toByteArray())
        return PushSignedRecord.FINGERPRINT_PREFIX + digest.copyOfRange(0, PushSignedRecord.FINGERPRINT_BYTES).toHexKey()
    }
}
