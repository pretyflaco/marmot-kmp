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

import com.vitorpamplona.marmot.OutboundGroupEvent
import com.vitorpamplona.mls.codec.TlsReader
import com.vitorpamplona.mls.codec.TlsWriter
import com.vitorpamplona.quartz.marmot.mip03GroupMessages.GroupEvent
import com.vitorpamplona.quartz.nip01Core.core.Event

/**
 * Pending device-group outbound events persisted across restarts (`marmot-kmp#32`): answers to
 * inbound requests, small-state broadcasts on move activation or rewind, and `SelfRemove` proposals
 * produced when a sibling declines a chat.
 *
 * Persisted format (API): [encode] / [decode], version 1:
 *
 * ```text
 * uint8 version = 1;
 * OutboxEntryV1 entries<V>;
 *   OutboxEntryV1 = opaque nostr_group_id<V> (UTF-8);
 *                   opaque marmot_message_id<V> (UTF-8);
 *                   opaque signed_event_json<V> (UTF-8);
 *                   uint8 has_epoch (0 | 1);
 *                   [uint64 epoch]
 * ```
 *
 * The signed `kind:445` payloads carry encrypted group events and metadata, so an app's store MUST
 * encrypt it at rest.
 */
data class DeviceGroupOutbox(
    val events: List<OutboundGroupEvent> = emptyList(),
) {
    fun encode(): ByteArray {
        require(events.size <= MAX_EVENTS) { "device-group outbox exceeds max entries ($MAX_EVENTS)" }
        val w = TlsWriter()
        w.putUint8(VERSION)
        w.putOpaqueVarInt(
            TlsWriter()
                .also { a ->
                    events.forEach { entry ->
                        a.putOpaqueVarInt(entry.nostrGroupId.encodeToByteArray())
                        a.putOpaqueVarInt(entry.marmotMessageId.encodeToByteArray())
                        a.putOpaqueVarInt(entry.signedEvent.toJson().encodeToByteArray())
                        if (entry.epoch == null) {
                            a.putUint8(0)
                        } else {
                            a.putUint8(1)
                            a.putUint64(entry.epoch)
                        }
                    }
                }.toByteArray(),
        )
        return w.toByteArray()
    }

    companion object {
        const val VERSION = 1
        const val MAX_EVENTS = 256

        fun decode(bytes: ByteArray): DeviceGroupOutbox {
            val r = TlsReader(bytes)
            require(r.readUint8() == VERSION) { "unknown device-group outbox version" }
            val entries = ArrayList<OutboundGroupEvent>()
            TlsReader(r.readOpaqueVarInt()).let { a ->
                while (a.hasRemaining) {
                    require(entries.size < MAX_EVENTS) { "device-group outbox exceeds max entries ($MAX_EVENTS)" }
                    val nostrGroupId = a.readOpaqueVarInt().decodeToString()
                    require(nostrGroupId.isNotEmpty()) { "device-group outbox entry missing nostrGroupId" }
                    val marmotMessageId = a.readOpaqueVarInt().decodeToString()
                    require(marmotMessageId.isNotEmpty()) { "device-group outbox entry missing marmotMessageId" }
                    val signedJson = a.readOpaqueVarInt().decodeToString()
                    val parsedEvent =
                        try {
                            Event.fromJson(signedJson)
                        } catch (e: Exception) {
                            throw IllegalArgumentException("invalid device-group outbox event JSON", e)
                        }
                    val groupEvent =
                        parsedEvent as? GroupEvent
                            ?: throw IllegalArgumentException("device-group outbox entry is not a GroupEvent")
                    val epoch =
                        when (a.readUint8()) {
                            0 -> null
                            1 -> a.readUint64()
                            else -> throw IllegalArgumentException("invalid epoch presence byte")
                        }
                    entries.add(OutboundGroupEvent(groupEvent, nostrGroupId, marmotMessageId, epoch))
                }
            }
            require(!r.hasRemaining) { "device-group outbox has trailing bytes" }
            return DeviceGroupOutbox(entries)
        }
    }
}

/** Where a device keeps its [DeviceGroupOutbox]. An app's implementation encrypts it at rest. */
interface DeviceGroupOutboxStore {
    suspend fun load(): DeviceGroupOutbox?

    suspend fun save(outbox: DeviceGroupOutbox)
}

/** A [DeviceGroupOutboxStore] in memory, for tests and headless runs. */
class InMemoryDeviceGroupOutboxStore(
    private var outbox: DeviceGroupOutbox? = null,
) : DeviceGroupOutboxStore {
    override suspend fun load(): DeviceGroupOutbox? = outbox

    override suspend fun save(outbox: DeviceGroupOutbox) {
        this.outbox = outbox
    }
}
