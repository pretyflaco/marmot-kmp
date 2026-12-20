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

import com.vitorpamplona.quartz.marmot.mip05PushNotifications.PushPlatform
import com.vitorpamplona.quartz.marmot.mip05PushNotifications.PushSignedRecord
import com.vitorpamplona.quartz.nip01Core.core.hexToByteArray
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull

/** `features/push-notifications.md`, "Token fingerprint" (marmot#569). */
class PushTokenFingerprintTest {
    private val groupId = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f".hexToByteArray()
    private val memberId = "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9".hexToByteArray()
    private val token = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef".hexToByteArray()

    @Test
    fun theSpecVector() {
        assertEquals("sha256:6f84acbda1460b2190f07460", PushTokenFingerprint.of(groupId, memberId, PushPlatform.APNS, token))
    }

    @Test
    fun itParsesAsAWireFingerprint() {
        assertNotNull(PushSignedRecord.fingerprintBytes(PushTokenFingerprint.of(groupId, memberId, PushPlatform.FCM, token)))
    }

    @Test
    fun groupsAccountsAndPlatformsGiveUnlinkableFingerprints() {
        val base = PushTokenFingerprint.of(groupId, memberId, PushPlatform.APNS, token)
        val otherGroup = groupId.copyOf().also { it[0] = 1 }
        val otherMember = memberId.copyOf().also { it[0] = 0 }
        assertNotEquals(base, PushTokenFingerprint.of(otherGroup, memberId, PushPlatform.APNS, token))
        assertNotEquals(base, PushTokenFingerprint.of(groupId, otherMember, PushPlatform.APNS, token))
        assertNotEquals(base, PushTokenFingerprint.of(groupId, memberId, PushPlatform.FCM, token))
        assertNotEquals(base, PushSignedRecord.fingerprintOf(PushPlatform.APNS, token))
    }

    @Test
    fun outOfRangeInputsAreRefused() {
        assertFailsWith<IllegalArgumentException> { PushTokenFingerprint.of(ByteArray(0), memberId, PushPlatform.APNS, token) }
        assertFailsWith<IllegalArgumentException> { PushTokenFingerprint.of(ByteArray(256), memberId, PushPlatform.APNS, token) }
        assertFailsWith<IllegalArgumentException> { PushTokenFingerprint.of(groupId, ByteArray(31), PushPlatform.APNS, token) }
        assertFailsWith<IllegalArgumentException> { PushTokenFingerprint.of(groupId, memberId, PushPlatform.APNS, ByteArray(0)) }
        assertFailsWith<IllegalArgumentException> { PushTokenFingerprint.of(groupId, memberId, PushPlatform.APNS, ByteArray(1022)) }
    }
}
