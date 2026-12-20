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

import com.vitorpamplona.quartz.nip01Core.core.Event
import com.vitorpamplona.quartz.nip01Core.crypto.KeyPair
import com.vitorpamplona.quartz.nip01Core.signers.NostrSignerInternal
import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs

/**
 * The held-Welcome store when it cannot answer at first, and when a retry fails: a Welcome held
 * before a restart is never lost from the store or from memory.
 */
class MarmotHeldWelcomeRecoveryTest {
    private val earlier = "e".repeat(64)
    private val later = "f".repeat(64)
    private val third = "d".repeat(64)

    /** A store whose first [failures] loads throw, as a keystore still locked at boot does. */
    private class LockedAtFirst(
        initial: ByteArray,
        var failures: Int,
    ) : MarmotHeldWelcomeStore {
        var bytes: ByteArray? = initial

        override suspend fun load(): ByteArray? {
            if (failures > 0) {
                failures--
                error("the keystore is locked")
            }
            return bytes
        }

        override suspend fun save(bytes: ByteArray) {
            this.bytes = bytes
        }
    }

    private fun manager() = MarmotManager(NostrSignerInternal(KeyPair()), SnapshotStateStore(), SnapshotMessageStore(), SnapshotBundleStore(), publisher = ACCEPTING_RELAY)

    private fun rumor(tag: String) = Event("0".repeat(64), "1".repeat(64), 1L, 444, arrayOf(arrayOf("x", tag)), "", "")

    @Test
    fun aWelcomeHeldWhileTheStoreCannotBeReadKeepsTheOnesHeldBeforeTheRestart() =
        runBlocking<Unit> {
            val store = LockedAtFirst(encodeHeldWelcomes(mapOf(earlier to rumor("earlier").toJson())), failures = 1)
            val m = manager().also { it.heldWelcomeStore = store }
            m.holdWelcome(later, rumor("later")) { MarmotIngestResult.Failure("still held") }
            // Once the store answers, both are held, in memory and on disk.
            assertEquals(setOf(earlier, later), m.heldWelcomeGroups())
            assertEquals(setOf(earlier, later), decodeHeldWelcomes(store.bytes).keys)
        }

    @Test
    fun aRetryThatThrowsLeavesTheOtherHeldWelcomesHeld() =
        runBlocking<Unit> {
            val m = manager().also { it.heldWelcomeStore = InMemoryMarmotHeldWelcomeStore() }
            m.holdWelcome(earlier, rumor("earlier")) { error("the blob server is down") }
            m.holdWelcome(later, rumor("later")) { MarmotIngestResult.Failure("refused") }
            m.holdWelcome(third, rumor("third")) { MarmotIngestResult.Failure("refused") }
            val results = m.retryHeldWelcomes()
            // The one that threw is still held; the others ran.
            assertIs<MarmotIngestResult.Failure>(results[earlier])
            assertEquals(setOf(later, third), results.keys - earlier)
            assertEquals(setOf(earlier), m.heldWelcomeGroups())
            assertEquals(setOf(earlier), m.heldWelcomeGroupIds.value)
        }
}
