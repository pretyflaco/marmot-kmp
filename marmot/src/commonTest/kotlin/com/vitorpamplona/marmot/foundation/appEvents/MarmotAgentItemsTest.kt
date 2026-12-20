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
package com.vitorpamplona.marmot.foundation.appEvents

import com.vitorpamplona.marmot.TestResourceLoader
import com.vitorpamplona.quartz.nip01Core.core.Event
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Kinds 1201 and 1202 and the kind 1009 versions of an item, against every example in the
 * spec's `features/agents-in-chats-examples.json` (copied verbatim; MDK's readers checked its
 * `readable` flags).
 */
class MarmotAgentItemsTest {
    private val root = Json.parseToJsonElement(TestResourceLoader().loadString("marmot/app-events/agents-in-chats-examples.json")).jsonObject
    private val placeholders = root["placeholders"]!!.jsonObject.mapValues { it.value.jsonPrimitive.content }
    private val examples = root["examples"]!!.jsonArray.map { it.jsonObject }

    private fun example(name: String) = examples.first { it["name"]!!.jsonPrimitive.content == name }

    private fun JsonObject.toEvent(
        id: String? = null,
        createdAt: Long = 1_700_000_000,
        author: String? = null,
    ): Event {
        val tags = this["tags"]!!.jsonArray.map { tag -> tag.jsonArray.map { it.jsonPrimitive.content }.toTypedArray() }.toTypedArray()
        val assumed = this["assumed_id"]?.jsonPrimitive?.content?.let { placeholders[it] }
        return Event(
            id = id ?: assumed ?: "ff".repeat(32),
            pubKey = author ?: placeholders[this["author"]!!.jsonPrimitive.content] ?: "0f".repeat(32),
            createdAt = createdAt,
            kind = this["kind"]!!.jsonPrimitive.int,
            tags = tags,
            content = this["content"]?.jsonPrimitive?.content ?: "",
            sig = "",
        )
    }

    @Test
    fun everyExampleReadsAsTheSpecSays() {
        var checked = 0
        for (example in examples) {
            val event = example.toEvent()
            val readable = example["readable"]!!.jsonPrimitive.boolean
            val name = example["name"]!!.jsonPrimitive.content
            val read =
                when (event.kind) {
                    MarmotAgentItem.KIND -> MarmotAgentItem.fromFirstEvent(event) != null
                    MarmotAppEvent.KIND_EDIT -> MarmotAgentVersions.versionItem(event) != null
                    MarmotAgentRequest.KIND -> MarmotAgentRequest.fromEvent(event) != null
                    else -> continue
                }
            assertEquals(readable, read, "example $name")
            checked++
        }
        assertTrue(checked >= 40, "only $checked agent examples were checked")
    }

    @Test
    fun anItemReadsItsTags() {
        val item = assertNotNull(MarmotAgentItem.fromFirstEvent(example("approval-waiting").toEvent()))
        assertEquals(1, item.version)
        assertEquals(MarmotAgentItem.State.WAITING, item.state)
        assertEquals("approval", item.itemType)
        assertEquals("codex", item.harness)
        assertEquals("approval-1", item.itemId)
        assertTrue(item.alerts())
        val turn = assertNotNull(MarmotAgentItem.fromFirstEvent(example("turn-started").toEvent()))
        assertEquals(placeholders["prompt"], turn.startedBy)
        assertFalse(turn.alerts())
    }

    @Test
    fun aRepeatedOrMalformedTagMakesAnItemUnreadable() {
        val tags = example("turn-started").toEvent().tags

        fun with(vararg extra: Array<String>) = MarmotAgentItem.fromTags(tags + extra)
        assertNull(with(arrayOf("v", "2")))
        assertNull(MarmotAgentItem.fromTags(tags.map { if (it[0] == "v") arrayOf("v", "01") else it }.toTypedArray()))
        assertNull(MarmotAgentItem.fromTags(tags.map { if (it[0] == "seq") arrayOf("seq", "0") else it }.toTypedArray()))
        assertNull(MarmotAgentItem.fromTags(tags.map { if (it[0] == "fields") arrayOf("fields", "{\"body\":{}}") else it }.toTypedArray()))
        assertNull(MarmotAgentItem.fromTags(tags.filter { it[0] != "harness" }.toTypedArray()))
        assertNull(with(arrayOf("settles", "not-an-id")))
    }

    @Test
    fun theHighestVersionByTheItemsAuthorIsCurrent() {
        val first = example("turn-started").toEvent()
        val failed = example("turn-failed").toEvent(id = "a1".repeat(32), createdAt = 1_700_000_010)
        val finished = example("turn-finished").toEvent(id = "a2".repeat(32), createdAt = 1_700_000_005)
        // A higher `v` wins whatever its created_at, and the arrival order does not matter.
        assertEquals(finished.id, MarmotAgentVersions.current(first, listOf(failed, finished))?.id)
        assertEquals(finished.id, MarmotAgentVersions.current(first, listOf(finished, failed))?.id)
        // A version by another account changes nothing.
        val forged = example("turn-finished").toEvent(id = "a3".repeat(32), author = placeholders["bob"])
        assertNull(MarmotAgentVersions.current(first, listOf(forged)))
        // A version its author retracted no longer counts.
        assertEquals(failed.id, MarmotAgentVersions.current(first, listOf(failed, finished), retracted = setOf(finished.id))?.id)
        // A version that does not name this item is not one of its versions.
        assertNull(MarmotAgentVersions.current(example("approval-waiting").toEvent(), listOf(failed)))
    }

    @Test
    fun aVersionMustBeAboveTheFirstEventAndATextEditIsNoVersion() {
        val first = example("turn-started").toEvent()
        val sameVersion = Event("a4".repeat(32), first.pubKey, 1_700_000_001, MarmotAppEvent.KIND_EDIT, first.tags + arrayOf(arrayOf("e", first.id)), "again", "")
        assertNull(MarmotAgentVersions.current(first, listOf(sameVersion)))
        val textEdit = MarmotMessageEdit(first.id, "rewritten", 1_700_000_002, first.pubKey).toAppEvent()
        val asEvent = Event(textEdit.id, textEdit.pubKey, textEdit.createdAt, textEdit.kind, textEdit.tags, textEdit.content, "")
        assertNull(MarmotAgentVersions.versionItem(asEvent))
        assertNull(MarmotAgentVersions.current(first, listOf(asEvent)))
    }

    @Test
    fun aRequestIsSettledOnlyByTheAgentItNames() {
        val request = example("request-choice").toEvent()
        val answered = example("approval-answered").toEvent(id = "a5".repeat(32))
        assertTrue(MarmotAgentVersions.isSettled(request, listOf(answered)))
        val byBob = example("approval-answered").toEvent(id = "a6".repeat(32), author = placeholders["bob"])
        assertFalse(MarmotAgentVersions.isSettled(request, listOf(byBob)))
        assertFalse(MarmotAgentVersions.isSettled(request, emptyList()))
    }

    @Test
    fun anUnreadableRequestForTheAgentIsSettledByItsRefusal() {
        val request = example("request-choice").toEvent()
        // The same request without its details: still for the agent, not readable.
        val unreadable = Event(request.id, request.pubKey, request.createdAt, request.kind, request.tags.filterNot { it[0] == "details" }.toTypedArray(), request.content, request.sig)
        assertNull(MarmotAgentRequest.fromEvent(unreadable))
        val answered = example("approval-answered").toEvent(id = "a5".repeat(32))
        assertTrue(MarmotAgentVersions.isSettled(unreadable, listOf(answered)), "the agent's notice settles it")
        // A request with two p tags is for no agent, so nothing settles it.
        val forNoOne = Event(request.id, request.pubKey, request.createdAt, request.kind, request.tags + arrayOf(arrayOf("p", "c".repeat(64))), request.content, request.sig)
        assertFalse(MarmotAgentVersions.isSettled(forNoOne, listOf(answered)))
    }

    @Test
    fun aRequestBuiltHereReadsBack() {
        val agent = placeholders.getValue("agent")
        val item = placeholders.getValue("approval_item")
        val tags = assertNotNull(MarmotAgentRequest.tags(agent, "{\"action\":\"choice\",\"choice\":\"allow_once\"}", item))
        val request = assertNotNull(MarmotAgentRequest.fromTags(tags))
        assertEquals(agent, request.agent)
        assertEquals(item, request.item)
        assertEquals("choice", request.action)
        // Never built when the agent could not read it.
        assertNull(MarmotAgentRequest.tags(agent, "{\"choice\":\"allow_once\"}", item))
        assertNull(MarmotAgentRequest.tags("not-a-key", "{\"action\":\"interrupt\"}"))
    }

    @Test
    fun agentItemsAreTimelineRowsAndRequestsAreNot() {
        val self = "01".repeat(32)
        assertTrue(MarmotAppEvent.isTimelineRow(MarmotAgentItem.KIND, placeholders.getValue("agent"), self))
        assertFalse(MarmotAppEvent.isTimelineRow(MarmotAgentRequest.KIND, placeholders.getValue("owner"), self))
    }
}
