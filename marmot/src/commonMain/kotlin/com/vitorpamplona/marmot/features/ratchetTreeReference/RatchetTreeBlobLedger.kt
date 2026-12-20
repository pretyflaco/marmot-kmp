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
import com.vitorpamplona.quartz.nip01Core.core.hexToByteArray
import com.vitorpamplona.quartz.nip01Core.core.toHexKey
import com.vitorpamplona.quartz.utils.Log
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.put
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi

/**
 * One ratchet tree blob this device uploaded, kept until it deletes it (`features/ratchet-tree-reference.md`,
 * "Availability and lifetime"): the blob's bytes, so a re-upload sends them identically and never
 * re-encrypts; where it is stored; the ephemeral key that authorizes every operation on it; and the
 * latest `available_until` of the deliveries that name it, null until one is released.
 */
@OptIn(ExperimentalEncodingApi::class)
class RatchetTreeBlobRecord(
    val sha256: HexKey,
    val blobBase64: String,
    val roots: List<String>,
    val authKeyHex: HexKey,
    val uploadedAt: Long,
    val availableUntil: Long? = null,
) {
    fun blob(): ByteArray = Base64.decode(blobBase64)

    fun authKey(): ByteArray = authKeyHex.hexToByteArray()

    /**
     * When the blob may go. After its latest delivery's `available_until`; for a blob no delivery ever
     * named (its Commit was never confirmed), as long after its upload as a delivery would have lasted.
     */
    fun deadline(): Long = availableUntil ?: (uploadedAt + RatchetTreeSendPolicy.AVAILABILITY_SECS)

    fun copy(
        roots: List<String> = this.roots,
        availableUntil: Long? = this.availableUntil,
    ) = RatchetTreeBlobRecord(sha256, blobBase64, roots, authKeyHex, uploadedAt, availableUntil)

    companion object {
        fun of(
            blob: ByteArray,
            sha256: HexKey,
            roots: List<String>,
            authKey: ByteArray,
            uploadedAt: Long,
        ) = RatchetTreeBlobRecord(sha256, Base64.encode(blob), roots, authKey.toHexKey(), uploadedAt)
    }
}

/**
 * Where the app keeps [RatchetTreeBlobRecord]s across restarts: one opaque document, written whole.
 * It holds each blob's deletion key, so an app keeps it at rest as it keeps its other account secrets.
 */
interface RatchetTreeBlobLedgerStore {
    suspend fun load(): String?

    suspend fun save(document: String)
}

/** A [RatchetTreeBlobLedgerStore] that forgets on restart, for tests and apps without storage. */
class InMemoryRatchetTreeBlobLedgerStore : RatchetTreeBlobLedgerStore {
    private var document: String? = null

    override suspend fun load(): String? = document

    override suspend fun save(document: String) {
        this.document = document
    }
}

/** The blobs this device keeps available, and what [maintain] did to them. */
class RatchetTreeBlobLedger(
    private val store: RatchetTreeBlobLedgerStore,
) {
    private val mutex = Mutex()

    /**
     * The records as last read or written, under [mutex]. The document holds every kept blob (up to
     * 30 days of them, each up to MiBs, as base64), so it is parsed once, not on every call; writes
     * go through to the store.
     */
    private var cached: List<RatchetTreeBlobRecord>? = null

    /** What one [maintain] pass did. */
    class Maintenance(
        /** Blobs whose deadline passed, deleted from every endpoint that held them. */
        val deleted: List<HexKey>,
        /** `blob hash → endpoint` where a lost blob was stored again. */
        val reuploaded: List<Pair<HexKey, String>>,
        /** Blobs still kept. */
        val kept: Int,
    )

    suspend fun all(): List<RatchetTreeBlobRecord> = mutex.withLock { read().orEmpty() }

    suspend fun add(record: RatchetTreeBlobRecord) =
        mutex.withLock {
            update { records -> records.filter { it.sha256 != record.sha256 } + record }
        }

    /** A delivery naming [sha256] was released with [availableUntil]; the blob stays until the latest. */
    suspend fun released(
        sha256: HexKey,
        availableUntil: Long,
    ) = mutex.withLock {
        update { records -> records.map { if (it.sha256 == sha256 && (it.availableUntil ?: 0) < availableUntil) it.copy(availableUntil = availableUntil) else it } }
    }

    /**
     * Delete [sha256] now from every endpoint: its Commit was abandoned, so no delivery will name it
     * ("Upload": an inviter that abandons a Commit deletes its blob).
     */
    suspend fun abandon(
        sha256: HexKey,
        blobs: RatchetTreeBlobs,
    ) {
        val record = mutex.withLock { read()?.firstOrNull { it.sha256 == sha256 } } ?: return
        val left = deleteEverywhere(record, blobs)
        mutex.withLock { update { records -> records.filter { it.sha256 != sha256 } + listOfNotNull(left) } }
    }

    /**
     * One pass of "Availability and lifetime": a blob past its deadline is deleted from every endpoint
     * with its own key; one still due is checked at each endpoint and uploaded again, byte for byte,
     * where it was lost. A host that would not delete keeps the record, to try again next pass.
     */
    suspend fun maintain(
        blobs: RatchetTreeBlobs,
        now: Long,
    ): Maintenance {
        val records = mutex.withLock { read() } ?: return Maintenance(emptyList(), emptyList(), 0)
        val deleted = mutableListOf<HexKey>()
        val reuploaded = mutableListOf<Pair<HexKey, String>>()
        val keep = mutableListOf<RatchetTreeBlobRecord>()
        // Roots that still hold a blob this pass tried to delete.
        val leftRoots = HashMap<HexKey, List<String>>()
        for (record in records) {
            if (now > record.deadline()) {
                val left = deleteEverywhere(record, blobs)
                if (left == null) deleted += record.sha256 else keep += left.also { leftRoots[record.sha256] = it.roots }
                continue
            }
            for (root in record.roots) {
                if (blobs.holds(root, record.sha256) == false && blobs.reupload(root, record.blob(), record.authKey())) {
                    reuploaded += record.sha256 to root
                }
            }
            keep += record
        }
        mutex.withLock {
            // Applied to the ledger as it is now, not as this pass read it: a release, an add or an
            // abandon that ran meanwhile (the endpoints were called without the lock) is kept. Only what
            // this pass did changes: a blob deleted everywhere goes, one still held somewhere keeps those roots.
            val gone = deleted.toSet()
            update { current ->
                current.mapNotNull { record ->
                    when {
                        record.sha256 in gone -> null
                        record.sha256 in leftRoots -> record.copy(roots = record.roots.filter { it in leftRoots.getValue(record.sha256) })
                        else -> record
                    }
                }
            }
        }
        return Maintenance(deleted, reuploaded, keep.size)
    }

    /** Delete [record]'s blob at each root; the record with the roots that still hold it, or null. */
    private suspend fun deleteEverywhere(
        record: RatchetTreeBlobRecord,
        blobs: RatchetTreeBlobs,
    ): RatchetTreeBlobRecord? {
        val left = record.roots.filterNot { root -> blobs.delete(root, record.sha256, record.authKey()) || blobs.holds(root, record.sha256) == false }
        return if (left.isEmpty()) null else record.copy(roots = left)
    }

    /**
     * [transform] of the ledger, written back; nothing is written when the document cannot be read, so
     * a corrupt one is never replaced by a list that has lost every other blob's deletion key.
     */
    private suspend fun update(transform: (List<RatchetTreeBlobRecord>) -> List<RatchetTreeBlobRecord>) {
        val records = read() ?: return
        write(transform(records))
    }

    /** The records, or null when the stored document cannot be read (logged). Caller holds [mutex]. */
    private suspend fun read(): List<RatchetTreeBlobRecord>? = cached ?: load()?.also { cached = it }

    private suspend fun load(): List<RatchetTreeBlobRecord>? =
        try {
            val array = store.load()?.let { Json.parseToJsonElement(it) as? JsonArray ?: throw IllegalArgumentException("the ledger is not a JSON array") }.orEmpty()
            array.mapNotNull { element ->
                val o = element as? JsonObject ?: return@mapNotNull null
                RatchetTreeBlobRecord(
                    sha256 = o.string("sha256") ?: return@mapNotNull null,
                    blobBase64 = o.string("blob") ?: return@mapNotNull null,
                    roots = (o["roots"] as? JsonArray)?.mapNotNull { (it as? JsonPrimitive)?.content }.orEmpty(),
                    authKeyHex = o.string("auth_key") ?: return@mapNotNull null,
                    uploadedAt = o["uploaded_at"]?.jsonPrimitive?.longOrNull ?: return@mapNotNull null,
                    availableUntil = o["available_until"]?.jsonPrimitive?.longOrNull,
                )
            }
        } catch (e: Exception) {
            currentCoroutineContext().ensureActive()
            Log.w("RatchetTreeBlobLedger", "could not read the tree blob ledger; leaving it as it is", e)
            null
        }

    private suspend fun write(records: List<RatchetTreeBlobRecord>) {
        // Dropped first: a save that throws leaves the next read to the store, not to records it may not hold.
        cached = null
        save(records)
        cached = records
    }

    private suspend fun save(records: List<RatchetTreeBlobRecord>) =
        store.save(
            buildJsonArray {
                for (r in records) {
                    add(
                        buildJsonObject {
                            put("sha256", r.sha256)
                            put("blob", r.blobBase64)
                            put("roots", buildJsonArray { r.roots.forEach { add(JsonPrimitive(it)) } })
                            put("auth_key", r.authKeyHex)
                            put("uploaded_at", r.uploadedAt)
                            r.availableUntil?.let { put("available_until", it) }
                        },
                    )
                }
            }.toString(),
        )

    private fun JsonObject.string(name: String): String? = (this[name] as? JsonPrimitive)?.takeIf { it.isString }?.content
}
