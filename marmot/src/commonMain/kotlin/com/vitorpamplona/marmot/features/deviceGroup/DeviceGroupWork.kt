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
package com.vitorpamplona.marmot.features.deviceGroup

import com.vitorpamplona.mls.codec.TlsReader
import com.vitorpamplona.mls.codec.TlsWriter
import com.vitorpamplona.quartz.nip01Core.core.HexKey
import com.vitorpamplona.quartz.nip01Core.core.hexToByteArray
import com.vitorpamplona.quartz.nip01Core.core.toHexKey

/**
 * Device-group work a device keeps across restarts that is not trust (`account-sync.md` "History
 * deliveries", `device-group.md` "Labels, clients and platforms"): the histories it owes siblings
 * its Commits added to chats, the deliveries it read and cannot import yet, the user edits of roster
 * labels it may have to make again after a lost fork, the attachment keys imported histories
 * brought, and inbound answers/re-broadcasts waiting for room in a full device-group outbox.
 *
 * Persisted format (API): [encode] / [decode], version 1 or 2, in the Marmot binary profile:
 *
 * ```text
 * uint8 version = 1 | 2;
 * OwedV1 owed<V>;    OwedV1 = opaque chat<V> (the chat's Nostr group id); opaque slot[32]; uint64 owed_at
 * KeptV1 kept<V>;    KeptV1 = opaque content<V> (the kind 473 content, UTF-8); opaque key[32];
 *                             opaque ciphertext_sha256[32]; uint64 read_at
 * EditV1 edits<V>;   EditV1 = opaque slot[32]; opaque label<V> (UTF-8); optional<uint32> settings;
 *                             opaque written<V> (16-byte rename_ids); opaque replaced<V> (16-byte rename_ids)
 * KeyV1 keys<V>;     KeyV1  = opaque chat<V> (Nostr group id); opaque ciphertext_sha256[32]; opaque file_key[32]
 * // Version 2 only (written only when any v2 field is non-empty/true; otherwise written as version 1):
 * PendingKpV2 pending_kp<V>; PendingKpV2 = opaque sender_slot[32]; opaque request_event_id[32];
 *                                          uint16 want; uint16 ciphersuite; uint64 requested_at
 * uint8 flags;               // bit 0 = rewindBroadcastPending, bit 1 = broadcastRequestPending
 * ```
 *
 * It holds bundle keys and attachment keys: a store MUST encrypt it at rest.
 */
class DeviceGroupWork(
    val owed: List<OwedHistory> = emptyList(),
    val kept: List<KeptDelivery> = emptyList(),
    val edits: List<KeptEdit> = emptyList(),
    val attachmentKeys: List<AttachmentKey> = emptyList(),
) {
    private var _pendingKeyPackageRequests: List<PendingKeyPackageRequest> = emptyList()
    private var _rewindBroadcastPending: Boolean = false
    private var _broadcastRequestPending: Boolean = false

    /**
     * Inbound private KeyPackage requests waiting for room in a full device-group outbox.
     * Multiple deferred requests from the same `(senderSlot, ciphersuite)` coalesce by keeping
     * `maxOf(want)` and the latest `requestEventId` (with issued stock always bounded by
     * [MarmotDeviceGroupManager.MAX_PRIVATE_PER_SIBLING]).
     */
    val pendingKeyPackageRequests: List<PendingKeyPackageRequest>
        get() = _pendingKeyPackageRequests

    /** Whether a rewound device group still owes a small-state re-broadcast once the outbox has room. */
    val rewindBroadcastPending: Boolean
        get() = _rewindBroadcastPending

    /** Whether a sibling's broadcast request is still waiting for room in the outbox. */
    val broadcastRequestPending: Boolean
        get() = _broadcastRequestPending

    constructor(
        owed: List<OwedHistory>,
        kept: List<KeptDelivery>,
        edits: List<KeptEdit>,
        attachmentKeys: List<AttachmentKey>,
        pendingKeyPackageRequests: List<PendingKeyPackageRequest>,
        rewindBroadcastPending: Boolean,
        broadcastRequestPending: Boolean,
    ) : this(owed, kept, edits, attachmentKeys) {
        _pendingKeyPackageRequests = pendingKeyPackageRequests
        _rewindBroadcastPending = rewindBroadcastPending
        _broadcastRequestPending = broadcastRequestPending
    }

    operator fun component1(): List<OwedHistory> = owed

    operator fun component2(): List<KeptDelivery> = kept

    operator fun component3(): List<KeptEdit> = edits

    operator fun component4(): List<AttachmentKey> = attachmentKeys

    fun copy(
        owed: List<OwedHistory> = this.owed,
        kept: List<KeptDelivery> = this.kept,
        edits: List<KeptEdit> = this.edits,
        attachmentKeys: List<AttachmentKey> = this.attachmentKeys,
    ): DeviceGroupWork =
        DeviceGroupWork(
            owed = owed,
            kept = kept,
            edits = edits,
            attachmentKeys = attachmentKeys,
            pendingKeyPackageRequests = pendingKeyPackageRequests,
            rewindBroadcastPending = rewindBroadcastPending,
            broadcastRequestPending = broadcastRequestPending,
        )

    fun withDeferredOutbox(
        pendingKeyPackageRequests: List<PendingKeyPackageRequest> = this.pendingKeyPackageRequests,
        rewindBroadcastPending: Boolean = this.rewindBroadcastPending,
        broadcastRequestPending: Boolean = this.broadcastRequestPending,
    ): DeviceGroupWork =
        DeviceGroupWork(
            owed = owed,
            kept = kept,
            edits = edits,
            attachmentKeys = attachmentKeys,
            pendingKeyPackageRequests = pendingKeyPackageRequests,
            rewindBroadcastPending = rewindBroadcastPending,
            broadcastRequestPending = broadcastRequestPending,
        )

    override fun equals(other: Any?): Boolean =
        this === other ||
            (
                other is DeviceGroupWork &&
                    owed == other.owed &&
                    kept == other.kept &&
                    edits == other.edits &&
                    attachmentKeys == other.attachmentKeys &&
                    pendingKeyPackageRequests == other.pendingKeyPackageRequests &&
                    rewindBroadcastPending == other.rewindBroadcastPending &&
                    broadcastRequestPending == other.broadcastRequestPending
            )

    override fun hashCode(): Int {
        var result = owed.hashCode()
        result = 31 * result + kept.hashCode()
        result = 31 * result + edits.hashCode()
        result = 31 * result + attachmentKeys.hashCode()
        result = 31 * result + pendingKeyPackageRequests.hashCode()
        result = 31 * result + rewindBroadcastPending.hashCode()
        result = 31 * result + broadcastRequestPending.hashCode()
        return result
    }

    override fun toString(): String =
        "DeviceGroupWork(owed=$owed, kept=$kept, edits=$edits, attachmentKeys=$attachmentKeys, " +
            "pendingKeyPackageRequests=$pendingKeyPackageRequests, " +
            "rewindBroadcastPending=$rewindBroadcastPending, " +
            "broadcastRequestPending=$broadcastRequestPending)"

    /** A chat's history this device owes the sibling in [slot], since [owedAt]. */
    data class OwedHistory(
        val chat: HexKey,
        val slot: HexKey,
        val owedAt: Long,
    )

    /** A delivery read at [readAt] that waits for its chat or its blob, with the bundle key and hash it opened to. */
    class KeptDelivery(
        val content: String,
        val key: ByteArray,
        val hash: ByteArray,
        val readAt: Long,
    ) {
        override fun equals(other: Any?): Boolean = other is KeptDelivery && content == other.content && key.contentEquals(other.key) && hash.contentEquals(other.hash) && readAt == other.readAt

        override fun hashCode(): Int = content.hashCode() * 31 + readAt.hashCode()
    }

    /**
     * A user's edit of [slot]'s entry (`Labels, clients and platforms`): the [label] it intends, its
     * [settings] (null for a label-only rename, which never invents settings), the `rename_id`s it
     * wrote and the ones it replaced.
     */
    data class KeptEdit(
        val slot: HexKey,
        val label: String,
        val settings: Int? = null,
        val written: List<HexKey>,
        val replaced: List<HexKey>,
    )

    /** An attachment key an imported history brought, for a file of the chat [chat]. */
    data class AttachmentKey(
        val chat: HexKey,
        val ciphertextSha256: HexKey,
        val fileKey: HexKey,
    )

    /**
     * A sibling's private KeyPackage request (kind 459) waiting for room in the device-group outbox
     * so it can be answered by the next [MarmotDeviceGroupManager.refresh] or
     * [MarmotDeviceGroupManager.start] without losing the already-decrypted request.
     */
    data class PendingKeyPackageRequest(
        val senderSlot: HexKey,
        val requestEventId: HexKey,
        val want: Int,
        val ciphersuite: Int,
        val requestedAt: Long,
    ) {
        init {
            require(senderSlot.length == 64 && LOWER_HEX.matches(senderSlot)) { "senderSlot must be 32 bytes of lowercase hex" }
            require(requestEventId.length == 64 && LOWER_HEX.matches(requestEventId)) { "requestEventId must be 32 bytes of lowercase hex" }
            require(want in 1..PrivateKeyPackageRequest.MAX_WANT) { "want must be 1 to ${PrivateKeyPackageRequest.MAX_WANT}" }
            require(ciphersuite in 0..0xFFFF) { "ciphersuite must be 16 bits" }
        }
    }

    fun encode(): ByteArray {
        val hasV2 = pendingKeyPackageRequests.isNotEmpty() || rewindBroadcastPending || broadcastRequestPending
        val w = TlsWriter()
        w.putUint8(if (hasV2) VERSION_V2 else VERSION)
        w.putOpaqueVarInt(
            TlsWriter()
                .also { a ->
                    owed.forEach {
                        a.putOpaqueVarInt(it.chat.hexToByteArray())
                        a.putBytes(it.slot.hexToByteArray())
                        a.putUint64(it.owedAt)
                    }
                }.toByteArray(),
        )
        w.putOpaqueVarInt(
            TlsWriter()
                .also { a ->
                    kept.forEach {
                        a.putOpaqueVarInt(it.content.encodeToByteArray())
                        a.putBytes(it.key)
                        a.putBytes(it.hash)
                        a.putUint64(it.readAt)
                    }
                }.toByteArray(),
        )
        w.putOpaqueVarInt(
            TlsWriter()
                .also { a ->
                    edits.forEach {
                        a.putBytes(it.slot.hexToByteArray())
                        a.putOpaqueVarInt(it.label.encodeToByteArray())
                        if (it.settings == null) {
                            a.putUint8(0)
                        } else {
                            a.putUint8(1)
                            a.putUint32(it.settings.toLong())
                        }
                        a.putOpaqueVarInt(ids(it.written))
                        a.putOpaqueVarInt(ids(it.replaced))
                    }
                }.toByteArray(),
        )
        w.putOpaqueVarInt(
            TlsWriter()
                .also { a ->
                    attachmentKeys.forEach {
                        a.putOpaqueVarInt(it.chat.hexToByteArray())
                        a.putBytes(it.ciphertextSha256.hexToByteArray())
                        a.putBytes(it.fileKey.hexToByteArray())
                    }
                }.toByteArray(),
        )
        if (hasV2) {
            require(pendingKeyPackageRequests.size <= MAX_PENDING_KEY_PACKAGE_REQUESTS) {
                "pendingKeyPackageRequests exceeds max $MAX_PENDING_KEY_PACKAGE_REQUESTS"
            }
            w.putOpaqueVarInt(
                TlsWriter()
                    .also { a ->
                        pendingKeyPackageRequests.forEach {
                            a.putBytes(it.senderSlot.hexToByteArray())
                            a.putBytes(it.requestEventId.hexToByteArray())
                            a.putUint16(it.want)
                            a.putUint16(it.ciphersuite)
                            a.putUint64(it.requestedAt)
                        }
                    }.toByteArray(),
            )
            var flags = 0
            if (rewindBroadcastPending) flags = flags or FLAG_REWIND_BROADCAST
            if (broadcastRequestPending) flags = flags or FLAG_BROADCAST_REQUEST
            w.putUint8(flags)
        }
        return w.toByteArray()
    }

    companion object {
        const val VERSION = 1
        const val VERSION_V2 = 2

        /**
         * Upper bound on distinct deferred `(senderSlot, ciphersuite)` KeyPackage requests.
         * Exceeds the maximum valid roster/ciphersuite cross-product (20 devices * 8 ciphersuites = 160).
         */
        const val MAX_PENDING_KEY_PACKAGE_REQUESTS = 256
        private const val RENAME_ID_SIZE = 16
        private const val FLAG_REWIND_BROADCAST = 1
        private const val FLAG_BROADCAST_REQUEST = 2
        private const val KNOWN_FLAGS_MASK = FLAG_REWIND_BROADCAST or FLAG_BROADCAST_REQUEST
        private val LOWER_HEX = Regex("^[0-9a-f]*$")

        private fun ids(list: List<HexKey>): ByteArray = TlsWriter().also { a -> list.forEach { a.putBytes(it.hexToByteArray()) } }.toByteArray()

        private fun readIds(bytes: ByteArray): List<HexKey> {
            require(bytes.size % RENAME_ID_SIZE == 0) { "a rename_id list is a run of 16-byte ids" }
            val r = TlsReader(bytes)
            val out = ArrayList<HexKey>()
            while (r.hasRemaining) out.add(r.readBytes(RENAME_ID_SIZE).toHexKey())
            return out
        }

        fun decode(bytes: ByteArray): DeviceGroupWork {
            val r = TlsReader(bytes)
            val version = r.readUint8()
            require(version == VERSION || version == VERSION_V2) { "unknown device-group work version" }
            val owed = ArrayList<OwedHistory>()
            TlsReader(r.readOpaqueVarInt()).let { a ->
                while (a.hasRemaining) owed.add(OwedHistory(a.readOpaqueVarInt().toHexKey(), a.readBytes(32).toHexKey(), a.readUint64()))
            }
            val kept = ArrayList<KeptDelivery>()
            TlsReader(r.readOpaqueVarInt()).let { a ->
                while (a.hasRemaining) kept.add(KeptDelivery(a.readOpaqueVarInt().decodeToString(), a.readBytes(32), a.readBytes(32), a.readUint64()))
            }
            val edits = ArrayList<KeptEdit>()
            TlsReader(r.readOpaqueVarInt()).let { a ->
                while (a.hasRemaining) {
                    val slot = a.readBytes(32).toHexKey()
                    val label = a.readOpaqueVarInt().decodeToString()
                    val settings =
                        when (a.readUint8()) {
                            0 -> null
                            1 -> a.readUint32().toInt()
                            else -> throw IllegalArgumentException("invalid presence byte")
                        }
                    edits.add(KeptEdit(slot, label, settings, readIds(a.readOpaqueVarInt()), readIds(a.readOpaqueVarInt())))
                }
            }
            val keys = ArrayList<AttachmentKey>()
            TlsReader(r.readOpaqueVarInt()).let { a ->
                while (a.hasRemaining) keys.add(AttachmentKey(a.readOpaqueVarInt().toHexKey(), a.readBytes(32).toHexKey(), a.readBytes(32).toHexKey()))
            }
            val pendingKp = ArrayList<PendingKeyPackageRequest>()
            var rewindPending = false
            var broadcastReqPending = false
            if (version == VERSION_V2) {
                TlsReader(r.readOpaqueVarInt()).let { a ->
                    while (a.hasRemaining) {
                        require(pendingKp.size < MAX_PENDING_KEY_PACKAGE_REQUESTS) {
                            "pendingKeyPackageRequests exceeds max $MAX_PENDING_KEY_PACKAGE_REQUESTS"
                        }
                        pendingKp.add(
                            PendingKeyPackageRequest(
                                senderSlot = a.readBytes(32).toHexKey(),
                                requestEventId = a.readBytes(32).toHexKey(),
                                want = a.readUint16(),
                                ciphersuite = a.readUint16(),
                                requestedAt = a.readUint64(),
                            ),
                        )
                    }
                }
                val flags = r.readUint8()
                require((flags and KNOWN_FLAGS_MASK.inv()) == 0) { "unknown device-group work flags" }
                rewindPending = (flags and FLAG_REWIND_BROADCAST) != 0
                broadcastReqPending = (flags and FLAG_BROADCAST_REQUEST) != 0
            }
            require(!r.hasRemaining) { "device-group work has trailing bytes" }
            return DeviceGroupWork(owed, kept, edits, keys, pendingKp, rewindPending, broadcastReqPending)
        }
    }
}

/** Where a device keeps its [DeviceGroupWork]. An app's implementation encrypts it at rest. */
interface DeviceGroupWorkStore {
    suspend fun load(): DeviceGroupWork?

    suspend fun save(work: DeviceGroupWork)

    /**
     * Change only the kept deliveries of the record: drop [removed] (matched by content; one it does
     * not hold is no error), then add [added] at the end. Up to [MarmotDeviceGroupManager.MAX_KEPT_DELIVERIES]
     * deliveries of up to 32 KiB can wait for their chats, and rewriting all of them with [save] as
     * each arrives costs about 900 MB for a full set. A store that keeps each delivery as its own
     * record overrides this; [load] MUST then return the record with the change applied, [save] MUST
     * still replace all of it, and the write MUST be durable before this returns.
     *
     * @return false when this store does not implement it, having changed nothing: the caller then
     *   falls back to [save].
     */
    suspend fun updateKept(
        added: List<DeviceGroupWork.KeptDelivery>,
        removed: List<DeviceGroupWork.KeptDelivery>,
    ): Boolean = false
}

/** A [DeviceGroupWorkStore] in memory, for tests and headless runs. */
class InMemoryDeviceGroupWorkStore(
    private var work: DeviceGroupWork? = null,
) : DeviceGroupWorkStore {
    override suspend fun load(): DeviceGroupWork? = work

    override suspend fun save(work: DeviceGroupWork) {
        this.work = work
    }
}
