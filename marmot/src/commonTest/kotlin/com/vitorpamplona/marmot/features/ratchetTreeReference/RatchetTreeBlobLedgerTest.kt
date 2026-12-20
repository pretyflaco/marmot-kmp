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

import com.vitorpamplona.quartz.nip01Core.core.toHexKey
import kotlinx.coroutines.test.runTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** "Availability and lifetime" of `features/ratchet-tree-reference.md`, over a fake host. */
class RatchetTreeBlobLedgerTest {
    /** Two endpoints that remember which key stored each blob and delete only for that key. */
    private class FakeHosts(
        val honoursDelete: Boolean = true,
    ) : RatchetTreeBlobs {
        val stored = HashMap<Pair<String, String>, Pair<ByteArray, String>>()

        override suspend fun upload(
            blob: ByteArray,
            preferredServers: List<String>,
        ): List<String> = error("the ledger always uploads with the blob's own key")

        override suspend fun upload(
            blob: ByteArray,
            preferredServers: List<String>,
            authKey: ByteArray,
        ): List<String> = preferredServers.onEach { reupload(it, blob, authKey) }

        override suspend fun reupload(
            serverRoot: String,
            blob: ByteArray,
            authKey: ByteArray,
        ): Boolean {
            stored[serverRoot to RatchetTreeBlob.hashOf(blob)] = blob to authKey.toHexKey()
            return true
        }

        override suspend fun delete(
            serverRoot: String,
            blobSha256: String,
            authKey: ByteArray,
        ): Boolean {
            val held = stored[serverRoot to blobSha256] ?: return true
            if (!honoursDelete || held.second != authKey.toHexKey()) return false
            stored.remove(serverRoot to blobSha256)
            return true
        }

        override suspend fun holds(
            serverRoot: String,
            blobSha256: String,
        ): Boolean = (serverRoot to blobSha256) in stored

        override suspend fun fetch(
            url: String,
            maxBytes: Long,
        ): ByteArray? = null
    }

    private val roots = listOf("http://a.example", "http://b.example")
    private val blob = ByteArray(300) { it.toByte() }
    private val hash = RatchetTreeBlob.hashOf(blob)
    private val key = ByteArray(32) { 7 }
    private val t0 = 1_800_000_000L

    private suspend fun ledgerWithOneBlob(hosts: FakeHosts): RatchetTreeBlobLedger {
        val ledger = RatchetTreeBlobLedger(InMemoryRatchetTreeBlobLedgerStore())
        hosts.upload(blob, roots, key)
        ledger.add(RatchetTreeBlobRecord.of(blob, hash, roots, key, t0))
        ledger.released(hash, t0 + RatchetTreeSendPolicy.AVAILABILITY_SECS)
        return ledger
    }

    @Test
    fun aLostBlobIsUploadedAgainByteForByteUntilItsDeadline() =
        runTest {
            val hosts = FakeHosts()
            val ledger = ledgerWithOneBlob(hosts)
            hosts.stored.remove(roots[1] to hash)
            val pass = ledger.maintain(hosts, now = t0 + 60)
            assertEquals(listOf(hash to roots[1]), pass.reuploaded)
            assertTrue(pass.deleted.isEmpty())
            assertContentEquals(blob, hosts.stored[roots[1] to hash]?.first)
            // Re-uploaded with the blob's own key, so it can still be deleted.
            assertEquals(key.toHexKey(), hosts.stored[roots[1] to hash]?.second)
        }

    @Test
    fun aBlobIsKeptUntilItsLatestDeliveryExpiresThenDeletedWithItsKey() =
        runTest {
            val hosts = FakeHosts()
            val ledger = ledgerWithOneBlob(hosts)
            // A later sibling delivery pushes the deadline out; an earlier one does not pull it in.
            ledger.released(hash, t0 + RatchetTreeSendPolicy.AVAILABILITY_SECS + 100)
            ledger.released(hash, t0 + 10)
            val due = t0 + RatchetTreeSendPolicy.AVAILABILITY_SECS + 50
            assertTrue(ledger.maintain(hosts, now = due).deleted.isEmpty())
            assertEquals(2, hosts.stored.size)
            val pass = ledger.maintain(hosts, now = due + 100)
            assertEquals(listOf(hash), pass.deleted)
            assertTrue(hosts.stored.isEmpty())
            assertTrue(ledger.all().isEmpty())
        }

    @Test
    fun aHostThatKeepsTheBlobKeepsTheRecordForTheNextPass() =
        runTest {
            val hosts = FakeHosts(honoursDelete = false)
            val ledger = ledgerWithOneBlob(hosts)
            val pass = ledger.maintain(hosts, now = t0 + RatchetTreeSendPolicy.AVAILABILITY_SECS + 1)
            assertTrue(pass.deleted.isEmpty())
            assertEquals(roots, ledger.all().single().roots)
        }

    @Test
    fun aBlobNoDeliveryNamedGoesThirtyDaysAfterItsUpload() =
        runTest {
            val hosts = FakeHosts()
            val ledger = RatchetTreeBlobLedger(InMemoryRatchetTreeBlobLedgerStore())
            hosts.upload(blob, roots, key)
            ledger.add(RatchetTreeBlobRecord.of(blob, hash, roots, key, t0))
            assertNull(ledger.all().single().availableUntil)
            assertEquals(listOf(hash), ledger.maintain(hosts, now = t0 + RatchetTreeSendPolicy.AVAILABILITY_SECS + 1).deleted)
        }

    @Test
    fun theLedgerSurvivesARestart() =
        runTest {
            val store = InMemoryRatchetTreeBlobLedgerStore()
            RatchetTreeBlobLedger(store).add(RatchetTreeBlobRecord.of(blob, hash, roots, key, t0))
            val again = RatchetTreeBlobLedger(store).all().single()
            assertEquals(hash, again.sha256)
            assertContentEquals(blob, again.blob())
            assertContentEquals(key, again.authKey())
            assertEquals(roots, again.roots)
        }

    @Test
    fun aReleaseDuringAMaintenancePassIsKept() =
        runTest {
            val ledger = RatchetTreeBlobLedger(InMemoryRatchetTreeBlobLedgerStore())
            val hosts =
                object : RatchetTreeBlobs by FakeHosts() {
                    var during: (suspend () -> Unit)? = null

                    override suspend fun holds(
                        serverRoot: String,
                        blobSha256: String,
                    ): Boolean {
                        // The endpoints are called without the ledger's lock: a delivery is released meanwhile.
                        during?.invoke()
                        during = null
                        return true
                    }
                }
            ledger.add(RatchetTreeBlobRecord.of(blob, hash, roots, key, t0))
            val until = t0 + 40L * 24 * 3600
            hosts.during = { ledger.released(hash, until) }
            ledger.maintain(hosts, now = t0 + 1)
            assertEquals(until, ledger.all().single().availableUntil, "the release is not overwritten by the pass")
        }

    @Test
    fun aLedgerThatCannotBeReadIsNotOverwritten() =
        runTest {
            val store = InMemoryRatchetTreeBlobLedgerStore()
            store.save("{not json")
            val ledger = RatchetTreeBlobLedger(store)
            ledger.add(RatchetTreeBlobRecord.of(blob, hash, roots, key, t0))
            assertEquals("{not json", store.load(), "every other blob's deletion key is still there to recover")
        }

    @Test
    fun theDocumentIsParsedOnceNotOnEveryCall() =
        runTest {
            val store =
                object : RatchetTreeBlobLedgerStore {
                    val inner = InMemoryRatchetTreeBlobLedgerStore()
                    var loads = 0

                    override suspend fun load(): String? = inner.load().also { loads++ }

                    override suspend fun save(document: String) = inner.save(document)
                }
            RatchetTreeBlobLedger(store).add(RatchetTreeBlobRecord.of(blob, hash, roots, key, t0))
            store.loads = 0
            val ledger = RatchetTreeBlobLedger(store)
            ledger.released(hash, t0 + 10)
            ledger.released(hash, t0 + 20)
            ledger.maintain(FakeHosts().also { it.upload(blob, roots, key) }, now = t0 + 1)
            assertEquals(t0 + 20, ledger.all().single().availableUntil)
            assertEquals(1, store.loads)
            assertEquals(t0 + 20, RatchetTreeBlobLedger(store).all().single().availableUntil, "writes still reach the store")
        }
}
