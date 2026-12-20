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

import com.vitorpamplona.quartz.nip01Core.core.Event
import com.vitorpamplona.quartz.nip01Core.core.HexKey
import com.vitorpamplona.quartz.nip01Core.core.TagArray
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/**
 * Kind 1201, one item of an agent's run in a chat (`features/agents-in-chats.md`): a turn, a
 * tool call, an approval it waits on, a question, a plan, a notice, the session.
 *
 * Its `content` is a plain rendering any client can show; the tags say what it is. Later
 * versions are kind 1009 edits that carry the whole item again with a higher `v`
 * ([MarmotAgentVersions]). These are MDK's reading rules (`AgentItem::from_tags`): an item
 * missing a required tag, repeating one, or with a value out of shape is unreadable, and a
 * client shows an unreadable item at most as a generic row from its first event's content.
 */
class MarmotAgentItem(
    val version: Long,
    val state: State,
    val title: String,
    val harness: String,
    val itemId: String,
    val seq: Long,
    /** The `type` inside `fields`: `turn`, `tool`, `approval`, `question`, ... */
    val itemType: String,
    /** The `fields` tag as sent. */
    val fieldsJson: String,
    val session: String?,
    val turn: String?,
    /** The chat message that started the turn. */
    val startedBy: HexKey?,
    /** The requests whose effect this version shows, in tag order. */
    val settles: List<HexKey>,
) {
    enum class State(
        val code: String,
    ) {
        RUNNING("running"),
        WAITING("waiting"),
        DONE("done"),
        FAILED("failed"),
        DECLINED("declined"),
        CANCELLED("cancelled"),
        ;

        companion object {
            fun parse(code: String): State? = entries.firstOrNull { it.code == code }
        }
    }

    /** Whether this version calls for a person: an approval or question waiting, or a turn that failed. */
    fun alerts(): Boolean =
        when (itemType) {
            "approval", "question" -> state == State.WAITING
            "turn" -> state == State.FAILED
            else -> false
        }

    companion object {
        const val KIND = MarmotAppEvent.KIND_AGENT_ITEM

        /**
         * The item [tags] describe, or null when they are not a readable item. Reads a first
         * event or a version alike; a version's `e` is not looked at here.
         */
        fun fromTags(tags: TagArray): MarmotAgentItem? {
            val tagged = AgentTags(tags)
            return try {
                val fields = tagged.required("fields")
                MarmotAgentItem(
                    version = positive(tagged.required("v")),
                    state = requireNotNull(State.parse(tagged.required("state"))),
                    title = tagged.required("title"),
                    harness = tagged.required("harness").also { require(it.isNotEmpty()) },
                    itemId = tagged.required("item_id").also { require(it.isNotEmpty()) },
                    seq = positive(tagged.required("seq")),
                    itemType = requireNotNull(jsonObjectString(fields, "type")),
                    fieldsJson = fields,
                    session = tagged.optional("session"),
                    turn = tagged.optional("turn"),
                    startedBy = tagged.optional("started_by")?.also { require(isEventId(it)) },
                    settles = tagged.all("settles").onEach { require(isEventId(it)) },
                )
            } catch (_: IllegalArgumentException) {
                null
            }
        }

        /**
         * The item a kind 1201 first event carries, or null when it is not one or is
         * unreadable. An `e` is allowed only as the parent of an item in a subagent's thread,
         * beside its `E` root; any other would read as an edit's target.
         */
        fun fromFirstEvent(event: Event): MarmotAgentItem? {
            if (event.kind != KIND) return null
            val tagged = AgentTags(event.tags)
            return try {
                val root = tagged.optional("E")?.also { require(isEventId(it)) }
                tagged.optional("e")?.let { parent -> require(root != null && isEventId(parent)) }
                fromTags(event.tags)
            } catch (_: IllegalArgumentException) {
                null
            }
        }

        private fun positive(value: String): Long {
            // Plain decimal only, no sign or leading zero, so one version has one spelling.
            require(value.isNotEmpty() && value.all { it in '0'..'9' } && !value.startsWith('0'))
            val number = requireNotNull(value.toLongOrNull())
            require(number > 0)
            return number
        }
    }
}

/**
 * Kind 1202, a person's answer or control for an agent: "Allow once", "Stop", a new session.
 *
 * It is not a chat row, does not alert and changes nothing by itself: the agent decides, and
 * settles the request with an item version or a `refused` notice naming it in `settles`
 * ([MarmotAgentVersions.isSettled]).
 */
class MarmotAgentRequest(
    /** The agent it is for. */
    val agent: HexKey,
    /** The first event of the item it acts on, when it names one. */
    val item: HexKey?,
    /** The `action` inside `details`: `choice`, `questions`, `interrupt`, `new_session`, `set` or `own`. */
    val action: String,
    /** The `details` tag as sent. */
    val detailsJson: String,
) {
    companion object {
        const val KIND = MarmotAppEvent.KIND_AGENT_REQUEST

        val ACTIONS = setOf("choice", "questions", "interrupt", "new_session", "set", "own")

        /** The request [event] makes, or null when it is not a readable one. */
        fun fromEvent(event: Event): MarmotAgentRequest? = if (event.kind == KIND) fromTags(event.tags) else null

        /**
         * The request [tags] make, or null when not readable: exactly one `p` naming the agent,
         * at most one `e`, and one `details` JSON object whose `action` is a non-empty string.
         * An action this client does not know is still readable; the agent refuses it.
         */
        fun fromTags(tags: TagArray): MarmotAgentRequest? {
            val tagged = AgentTags(tags)
            return try {
                val details = tagged.required("details")
                MarmotAgentRequest(
                    agent = tagged.required("p").also { require(isEventId(it)) },
                    item = tagged.optional("e")?.also { require(isEventId(it)) },
                    action = requireNotNull(jsonObjectString(details, "action")),
                    detailsJson = details,
                )
            } catch (_: IllegalArgumentException) {
                null
            }
        }

        /**
         * The tags of a request to [agent] with [detailsJson], acting on [item] when given, or
         * null when they would not be readable (so a client never sends one an agent cannot read).
         */
        fun tags(
            agent: HexKey,
            detailsJson: String,
            item: HexKey? = null,
        ): TagArray? {
            val tags =
                buildList {
                    add(arrayOf("p", agent))
                    add(arrayOf("details", detailsJson))
                    if (item != null) add(arrayOf("e", item))
                }.toTypedArray()
            return tags.takeIf { fromTags(it) != null }
        }
    }
}

/**
 * The versions of an agent item (`agents-in-chats.md`, "Versions of an item").
 *
 * A kind 1009 naming a kind 1201 is a version, not a text edit, when its tags without its one
 * `e` read as a readable item with no further `e`, its author's ACCOUNT wrote the first event,
 * its `v` is above the first event's (0 when that one is unreadable), and its author has not
 * retracted it. The current version is the accepted one with the highest `v`, then the latest
 * `created_at`, then the greatest event id. Versions are an item's states, not corrections: a
 * client shows the current one in the first event's place and never marks it edited.
 */
object MarmotAgentVersions {
    /** The item a kind 1009 [edit] carries as a version, or null when it is not a readable version. */
    fun versionItem(edit: Event): MarmotAgentItem? {
        if (edit.kind != MarmotAppEvent.KIND_EDIT) return null
        val targets = edit.tags.count { it.isNotEmpty() && it[0] == "e" }
        if (targets != 1) return null
        val rest = edit.tags.filter { it.isEmpty() || it[0] != "e" }.toTypedArray()
        return MarmotAgentItem.fromTags(rest)
    }

    /** The event id the version [edit] names, or null when it names none or several. */
    fun targetOf(edit: Event): HexKey? = edit.tags.singleOrNull { it.size >= 2 && it[0] == "e" }?.get(1)

    /**
     * The current version of the item whose first event is [first], among [candidates] (any
     * events; non-versions and versions of other items are skipped), or null when the first
     * event is still current. [retracted] holds event ids their authors deleted.
     */
    fun current(
        first: Event,
        candidates: Collection<Event>,
        retracted: Set<HexKey> = emptySet(),
    ): Event? {
        if (first.kind != MarmotAgentItem.KIND) return null
        val baseVersion = MarmotAgentItem.fromFirstEvent(first)?.version ?: 0L
        var best: Event? = null
        var bestVersion = 0L
        for (edit in candidates) {
            if (edit.pubKey != first.pubKey || edit.id in retracted || targetOf(edit) != first.id) continue
            val item = versionItem(edit) ?: continue
            if (item.version <= baseVersion) continue
            val current = best
            val wins =
                current == null ||
                    item.version > bestVersion ||
                    (item.version == bestVersion && (edit.createdAt > current.createdAt || (edit.createdAt == current.createdAt && edit.id > current.id)))
            if (wins) {
                best = edit
                bestVersion = item.version
            }
        }
        return best
    }

    /**
     * Whether [request] (a kind 1202 to an agent) is settled by one of [events]: an event from
     * the agent the request is for that names it in `settles`. Nothing else settles it; a
     * request whose settling event never arrives stays pending.
     */
    fun isSettled(
        request: Event,
        events: Collection<Event>,
    ): Boolean {
        // The agent a request is for: exactly one `p` naming an account. One the agent cannot read is
        // still settled, by its refusal ("A request for the agent that is not readable is still settled").
        if (request.kind != MarmotAgentRequest.KIND) return false
        val agent =
            request.tags
                .filter { it.isNotEmpty() && it[0] == "p" }
                .singleOrNull()
                ?.getOrNull(1)
                ?.takeIf { isEventId(it) } ?: return false
        return events.any { event ->
            event.pubKey == agent && event.tags.any { it.size >= 2 && it[0] == "settles" && it[1] == request.id }
        }
    }
}

/** Reads an agent event's single-valued tags; a repeated one makes the event unreadable. */
private class AgentTags(
    private val tags: TagArray,
) {
    fun all(name: String): List<String> = tags.filter { it.isNotEmpty() && it[0] == name }.map { it.getOrNull(1) ?: "" }

    fun optional(name: String): String? {
        val values = all(name)
        require(values.size <= 1)
        return values.firstOrNull()
    }

    fun required(name: String): String = requireNotNull(optional(name))
}

private val agentJson = Json { ignoreUnknownKeys = true }

private fun jsonObjectString(
    json: String,
    key: String,
): String? =
    try {
        ((agentJson.parseToJsonElement(json) as? JsonObject)?.get(key) as? JsonPrimitive)
            ?.takeIf { it.isString }
            ?.content
            ?.takeIf { it.isNotEmpty() }
    } catch (_: Exception) {
        null
    }

private fun isEventId(value: String): Boolean = value.length == 64 && value.all { it in '0'..'9' || it in 'a'..'f' }
