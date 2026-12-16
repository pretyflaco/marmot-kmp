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
package com.vitorpamplona.marmot.mip00KeyPackages

import com.vitorpamplona.marmot.appComponents.AppComponentIds
import com.vitorpamplona.marmot.appComponents.ComponentReceiverRules
import com.vitorpamplona.marmot.appComponents.NostrWelcomeWrapKeyV1
import com.vitorpamplona.marmot.appComponents.accountIdentityProof.AccountIdentityProofs
import com.vitorpamplona.marmot.mip00KeyPackages.KeyPackageUtils.isCryptographicallyValid
import com.vitorpamplona.marmot.mip00KeyPackages.KeyPackageUtils.isValid
import com.vitorpamplona.marmot.mip01Groups.MlsCiphersuite
import com.vitorpamplona.mls.codec.TlsReader
import com.vitorpamplona.mls.components.AppDataDictionary
import com.vitorpamplona.mls.components.ComponentsList
import com.vitorpamplona.mls.crypto.MlsCryptoProvider
import com.vitorpamplona.mls.framing.MlsMessage
import com.vitorpamplona.mls.framing.WireFormat
import com.vitorpamplona.mls.messages.MlsKeyPackage
import com.vitorpamplona.mls.tree.Credential
import com.vitorpamplona.quartz.marmot.mip00KeyPackages.KeyPackageEvent
import com.vitorpamplona.quartz.marmot.mip00KeyPackages.LegacyKeyPackageEvent
import com.vitorpamplona.quartz.marmot.mip00KeyPackages.PublishedKeyPackage
import com.vitorpamplona.quartz.marmot.mip00KeyPackages.encoding
import com.vitorpamplona.quartz.marmot.mip00KeyPackages.keyPackageRef
import com.vitorpamplona.quartz.marmot.mip00KeyPackages.mlsCiphersuite
import com.vitorpamplona.quartz.marmot.mip00KeyPackages.mlsExtensions
import com.vitorpamplona.quartz.marmot.mip00KeyPackages.mlsProposals
import com.vitorpamplona.quartz.marmot.mip00KeyPackages.mlsProtocolVersion
import com.vitorpamplona.quartz.marmot.mip00KeyPackages.tags.EncodingTag
import com.vitorpamplona.quartz.marmot.mip00KeyPackages.tags.MlsCiphersuiteTag
import com.vitorpamplona.quartz.marmot.mip00KeyPackages.tags.MlsProposalsTag
import com.vitorpamplona.quartz.marmot.mip00KeyPackages.tags.MlsProtocolVersionTag
import com.vitorpamplona.quartz.nip01Core.core.Event
import com.vitorpamplona.quartz.nip01Core.core.HexKey
import com.vitorpamplona.quartz.nip01Core.core.fastAny
import com.vitorpamplona.quartz.nip01Core.core.toHexKey
import com.vitorpamplona.quartz.nip01Core.relay.normalizer.NormalizedRelayUrl
import com.vitorpamplona.quartz.nip01Core.signers.EventTemplate
import com.vitorpamplona.quartz.utils.TimeUtils
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi

/**
 * Utility functions for KeyPackage lifecycle management (MIP-00).
 *
 * Covers:
 * - Selection policy: prefer non-last-resort, highest created_at, validate encoding
 * - Rotation: publish new kind:30443 under same d-tag after joining a group
 * - Migration: support both kind:443 (legacy) and kind:30443 (addressable) during transition
 */
object KeyPackageUtils {
    /**
     * 84 days plus a one-hour clock-skew margin — the maximum span a Marmot
     * KeyPackage `Lifetime` may cover (`foundation/key-packages.md`).
     */
    const val MAX_LIFETIME_SECONDS = 7_261_200L

    /**
     * Frame a KeyPackage for publication.
     *
     * `foundation/key-packages.md` is explicit: "a transport publication is
     * unambiguously the framed `MLSMessage`, not a bare `KeyPackage` struct."
     * The envelope is only four bytes — `ProtocolVersion` then
     * `WireFormat = mls_key_package` — but omitting it is not a cosmetic
     * difference. A reader that expects the envelope reads a bare KeyPackage's
     * leading `0x0001 0x0001` as version 1, wire format 1 (`mls_public_message`)
     * and then parses the rest as a PublicMessage, desyncing a few fields in
     * and failing on whatever byte it lands on. That is exactly how MDK
     * rejected every KeyPackage we published, with a decode error naming a
     * value that appears nowhere in the structure.
     */
    fun frameKeyPackage(keyPackage: MlsKeyPackage): ByteArray =
        MlsMessage(
            wireFormat = WireFormat.KEY_PACKAGE,
            payload = keyPackage.toTlsBytes(),
        ).toTlsBytes()

    /**
     * Decode published KeyPackage bytes, framed or bare.
     *
     * Framed is what the spec requires and what we now publish. The bare form
     * is accepted because every KeyPackage this client published before the fix
     * is bare, and those are still sitting on relays inside their publication
     * lifetime; refusing them would make our own users un-invitable by each
     * other until every one of them rotated.
     *
     * The two are told apart by the envelope rather than by trial and error: a
     * framed message starts with `ProtocolVersion = 1` and
     * `WireFormat = mls_key_package`, and a bare KeyPackage's second field is
     * its ciphersuite, which is never 5 for any suite Marmot uses.
     */
    fun decodeKeyPackage(bytes: ByteArray): MlsKeyPackage {
        if (bytes.size >= 4) {
            val version = ((bytes[0].toInt() and 0xFF) shl 8) or (bytes[1].toInt() and 0xFF)
            val wireFormat = ((bytes[2].toInt() and 0xFF) shl 8) or (bytes[3].toInt() and 0xFF)
            if (version == MlsMessage.MLS_VERSION_10 && wireFormat == WireFormat.KEY_PACKAGE.value) {
                val message = MlsMessage.decodeTls(TlsReader(bytes))
                return MlsKeyPackage.decodeTls(TlsReader(message.payload))
            }
        }
        return MlsKeyPackage.decodeTls(TlsReader(bytes))
    }

    /** Legacy non-addressable KeyPackage kind (pre-migration) */
    const val LEGACY_KIND = LegacyKeyPackageEvent.KIND // 443

    /** Current addressable KeyPackage kind */
    const val CURRENT_KIND = KeyPackageEvent.KIND // 30443

    /** Maximum number of d-tag slots a user should maintain */
    const val MAX_SLOTS = 10

    /**
     * Logical name for the primary KeyPackage slot.
     * This is NOT the actual d-tag value — the actual d-tag is a randomly
     * generated 64-char hex string stored persistently in [KeyPackageRotationManager].
     */
    const val PRIMARY_SLOT = "primary"

    /**
     * Generates a cryptographically random d-tag value per MIP-00:
     * a 32-byte (64 hex char) random identifier for a KeyPackage slot.
     */
    fun generateRandomDTag(): String = MlsCryptoProvider.randomBytes(32).toHexKey()

    /**
     * Selects the best KeyPackage from a set of candidates for a given user.
     *
     * Selection policy (MIP-00):
     * 1. Filter out invalid KeyPackages (bad encoding, missing required fields)
     * 2. Prefer non-last-resort KeyPackages (those with multiple slots available)
     * 3. Among valid candidates, prefer highest created_at (most recent)
     *
     * @param candidates list of KeyPackageEvents to choose from
     * @param lastResortDTag d-tag of the user's last-resort KeyPackage (if known)
     * @return the best KeyPackage, or null if no valid candidates
     */
    fun selectBest(
        candidates: List<KeyPackageEvent>,
        lastResortDTag: String? = null,
    ): KeyPackageEvent? {
        val valid = candidates.filter { isValid(it) }
        if (valid.isEmpty()) return null

        // Prefer non-last-resort KeyPackages
        val nonLastResort = valid.filter { it.dTag() != lastResortDTag }
        val pool = nonLastResort.ifEmpty { valid }

        // Select the most recent
        return pool.maxByOrNull { it.createdAt }
    }

    /**
     * Pick the KeyPackage to invite [author] with, from everything a
     * [com.vitorpamplona.marmot.MarmotFilters.keyPackagesMigration]
     * query returned.
     *
     * MIP-00 "Consuming legacy kind:443 events": clients "MUST prefer valid
     * `kind:30443` events. If no valid `kind:30443` is available, clients MAY
     * fall back to the freshest valid `kind:443` event", and within 443s
     * "MUST prefer the event with the highest `created_at`". So:
     *
     * 1. drop events by anyone but [author] (a relay can answer with anything);
     * 2. among kind 30443 candidates that pass [isCryptographicallyValid], take
     *    the newest;
     * 3. only if there is none, do the same among kind 443 candidates.
     *
     * Both kinds go through the same [isCryptographicallyValid] — tag shape,
     * ciphersuite, required extensions and proposals, KeyPackageRef, credential
     * identity, signature and lifetime — so the fallback never accepts a
     * package the 30443 path would refuse. Ties on `created_at` go to the lower
     * event id, the deterministic tie-break `transports/nostr.md` uses.
     *
     * @return the chosen event, or null when no candidate of either kind is valid
     */
    fun selectForInvite(
        candidates: Collection<PublishedKeyPackage>,
        author: HexKey,
        nowSeconds: Long = TimeUtils.now(),
    ): PublishedKeyPackage? {
        val byAuthor = candidates.filter { it.pubKey == author }
        return newestValid(byAuthor.filterIsInstance<KeyPackageEvent>(), nowSeconds)
            ?: newestValid(byAuthor.filterIsInstance<LegacyKeyPackageEvent>(), nowSeconds)
    }

    /** NIP-09 deletion request kind. */
    const val DELETION_KIND = 5

    /** `foundation/key-packages.md`: a candidate is fresh when published at most 30 days before selection. */
    const val FRESH_SECONDS = 2_592_000L

    /** `foundation/key-packages.md`: at most 20 KeyPackages of one account in one Commit. */
    const val MAX_PER_ACCOUNT = 20

    /**
     * How far past the selection time a KeyPackage's `created_at` may lie and
     * still be considered: MDK's directory default (five minutes). A later one
     * is skipped before its slot is chosen, so it cannot supersede the slot's
     * current publication.
     */
    const val MAX_FUTURE_SKEW_SECONDS = 300L

    /**
     * Every KeyPackage to invite [author] with — one leaf per device
     * (`foundation/key-packages.md`, "Selection and lifecycle";
     * `transports/nostr.md`, "Slot deletion"), as MDK's
     * `select_key_packages_from_records` chooses them:
     *
     * 1. Only [author]'s kind 30443 events count, none dated more than
     *    [MAX_FUTURE_SKEW_SECONDS] in the future. Each `d` slot's newest
     *    publication is its candidate (ties to the lower id), and the slot has
     *    none when that one is deleted or invalid ([isCryptographicallyValid]).
     *    A deletion is a kind-5 event by [author] that names the candidate by
     *    `e`, or names its slot by `a` (`30443:<author>:<d>`, the author in any
     *    case) and is at or after the candidate's `created_at`.
     * 2. [compatible] must hold — every primitive and component the group
     *    will require. Freshness never overrides it.
     * 3. Ranked non-last-resort first, then newest, then lower KeyPackageRef.
     *    Of candidates sharing a leaf signature key (one device publishing in
     *    several slots) only the highest-ranked stays: a Commit cannot add two
     *    leaves with one key, and the second would get a Welcome without its
     *    secrets. Every candidate published within [FRESH_SECONDS], at most
     *    [MAX_PER_ACCOUNT]; with none fresh, the single highest-ranked one.
     *
     * There is no legacy kind 443 fallback: MDK never selects a legacy
     * publication, so an account with only those is not invited.
     *
     * A device publishing several ciphersuites is one logical device ([logicalDevices]): it
     * counts once, by its `0x0001` candidate when [compatible] accepts one, else by its best
     * other one. A group of a fixed suite says so in [compatible]
     * (`MarmotManager.inviteCompatibility` does), or calls the overload with a ciphersuite.
     */
    fun selectAllForInvite(
        candidates: Collection<Event>,
        author: HexKey,
        nowSeconds: Long = TimeUtils.now(),
        compatible: (MlsKeyPackage) -> Boolean = { true },
    ): List<PublishedKeyPackage> {
        val ranked = rankedCandidates(candidates, author, nowSeconds, compatible)
        val chosen =
            logicalDevices(ranked)
                .values
                .mapTo(HashSet()) { device -> device.firstOrNull { it.ciphersuite == MlsCiphersuite.DEFAULT.id } ?: device.first() }
        return pickForInvite(ranked.filter { it in chosen }, nowSeconds)
    }

    /** Fresh first, one per leaf signature key, at most [MAX_PER_ACCOUNT]; the single best with none fresh. */
    private fun pickForInvite(
        ranked: List<RankedCandidate>,
        nowSeconds: Long,
    ): List<PublishedKeyPackage> {
        val hasFresh = ranked.any { nowSeconds - it.event.createdAt <= FRESH_SECONDS }
        val signatureKeys = HashSet<HexKey>()
        return ranked
            .asSequence()
            .filter { !hasFresh || nowSeconds - it.event.createdAt <= FRESH_SECONDS }
            .filter { signatureKeys.add(it.signatureKey) }
            .take(if (hasFresh) MAX_PER_ACCOUNT else 1)
            .map { it.event }
            .toList()
    }

    /**
     * [selectAllForInvite] for a group of [ciphersuite] (step 2 of "Selection and lifecycle"):
     * only candidates of that suite count. A logical device holds at most one candidate per suite
     * (its primary slot for `0x0001`, one derived secondary slot for any other), so filtering by
     * the suite leaves at most one candidate per logical device.
     */
    fun selectAllForInvite(
        candidates: Collection<Event>,
        author: HexKey,
        nowSeconds: Long,
        ciphersuite: Int,
        compatible: (MlsKeyPackage) -> Boolean,
    ): List<PublishedKeyPackage> {
        val ranked = rankedCandidates(candidates, author, nowSeconds) { it.cipherSuite == ciphersuite && compatible(it) }
        return pickForInvite(ranked, nowSeconds)
    }

    /** One slot's current, valid, compatible candidate, decoded, with what ranking needs. */
    class RankedCandidate internal constructor(
        val event: KeyPackageEvent,
        val keyPackage: MlsKeyPackage,
        val lastResort: Boolean,
        val ref: String,
        val signatureKey: HexKey,
    ) {
        val slot: String get() = event.dTag()
        val ciphersuite: Int get() = keyPackage.cipherSuite
    }

    /**
     * Step 1 of "Selection and lifecycle": [author]'s slots, each with its newest publication as
     * its candidate, dropping deleted, invalid and incompatible ones, ranked non-last-resort
     * first, then newest, then lower KeyPackageRef.
     */
    @OptIn(ExperimentalEncodingApi::class)
    fun rankedCandidates(
        candidates: Collection<Event>,
        author: HexKey,
        nowSeconds: Long,
        compatible: (MlsKeyPackage) -> Boolean,
    ): List<RankedCandidate> {
        val deletions = candidates.filter { it.kind == DELETION_KIND && it.pubKey == author }

        fun namesSlot(
            reference: String,
            slot: String,
        ): Boolean {
            val parts = reference.split(':', limit = 3)
            return parts.size == 3 && parts[0].toIntOrNull() == KeyPackageEvent.KIND && parts[1].equals(author, ignoreCase = true) && parts[2] == slot
        }

        // A deletion of primary slot `d_p` also covers each secondary slot derived from it.
        fun coversSecondary(
            reference: String,
            slot: String,
            ciphersuite: Int?,
        ): Boolean {
            if (ciphersuite == null || ciphersuite == MlsCiphersuite.DEFAULT.id) return false
            val parts = reference.split(':', limit = 3)
            if (parts.size != 3 || parts[0].toIntOrNull() != KeyPackageEvent.KIND || !parts[1].equals(author, ignoreCase = true)) return false
            val primary = parts[2]
            return primary.length == 64 && primary.all { it.isHexChar() } && KeyPackageSlots.deriveSuiteSlotHex(primary.lowercase(), ciphersuite) == slot
        }

        fun deleted(event: KeyPackageEvent): Boolean {
            val slot = event.dTag()
            val ciphersuite = event.mlsCiphersuite()?.let { MlsCiphersuite.fromCode(it)?.id }
            return deletions.any { deletion ->
                deletion.tags.fastAny { it.size >= 2 && it[0] == "e" && it[1].equals(event.id, ignoreCase = true) } ||
                    (
                        deletion.createdAt >= event.createdAt &&
                            deletion.tags.fastAny { it.size >= 2 && it[0] == "a" && (namesSlot(it[1], slot) || coversSecondary(it[1], slot, ciphersuite)) }
                    )
            }
        }

        return candidates
            .filterIsInstance<KeyPackageEvent>()
            .filter { it.pubKey == author && it.createdAt <= nowSeconds + MAX_FUTURE_SKEW_SECONDS }
            // One current publication per slot: the newest, ties to the lower id.
            .groupBy { it.dTag() }
            .mapNotNull { (_, slot) -> slot.sortedWith(compareByDescending<KeyPackageEvent> { it.createdAt }.thenBy { it.id }).first() }
            .filter { !deleted(it) && isCryptographicallyValid(it, nowSeconds) }
            .mapNotNull { event ->
                val keyPackage =
                    try {
                        decodeKeyPackage(Base64.decode(event.content))
                    } catch (_: Throwable) {
                        return@mapNotNull null
                    }
                if (!compatible(keyPackage)) return@mapNotNull null
                val lastResort = AppDataDictionary.fromExtensionsOrEmpty(keyPackage.extensions).contains(ComponentsList.LAST_RESORT_KEY_PACKAGE_ID)
                RankedCandidate(event, keyPackage, lastResort, event.keyPackageRef().orEmpty().lowercase(), keyPackage.leafNode.signatureKey.toHexKey())
            }.sortedWith(compareBy<RankedCandidate> { it.lastResort }.thenByDescending { it.event.createdAt }.thenBy { it.ref })
    }

    /**
     * The roster slot of a device whose KeyPackage [keyPackage] sits in [KeyPackageEvent.dTag]
     * (`features/device-group.md`, "Sign-ins"; MDK `resolve_canonical_roster_slot`): its own slot
     * for a `0x0001` KeyPackage, else the one primary slot among [accountKeyPackages] (the account's
     * own kind 30443s) holding a valid `0x0001` KeyPackage that lists the suite and derives this
     * slot. Null when none does or more than one does: such a sign-in cannot be linked.
     */
    @OptIn(ExperimentalEncodingApi::class)
    fun canonicalSlot(
        keyPackage: KeyPackageEvent,
        accountKeyPackages: Collection<KeyPackageEvent>,
        nowSeconds: Long = TimeUtils.now(),
    ): String? {
        val published = keyPackage.dTag()
        val suite =
            try {
                decodeKeyPackage(Base64.decode(keyPackage.content)).cipherSuite
            } catch (e: Exception) {
                return null
            }
        if (suite == MlsCiphersuite.DEFAULT.id) return published
        val primaries =
            accountKeyPackages
                .asSequence()
                .filter { it.pubKey == keyPackage.pubKey && isCryptographicallyValid(it, nowSeconds) }
                .mapNotNull { event ->
                    val kp =
                        try {
                            decodeKeyPackage(Base64.decode(event.content))
                        } catch (e: Exception) {
                            null
                        }
                    kp?.takeIf { it.cipherSuite == MlsCiphersuite.DEFAULT.id }?.let { event.dTag() to it.leafNode.capabilities.ciphersuites }
                }.filter { (slot, advertised) -> KeyPackageSlots.pairs(slot, advertised, published, suite) }
                .map { it.first }
                .toSet()
        return primaries.singleOrNull()
    }

    /**
     * The logical device each of one account's [ranked] candidates belongs to, as its key (step 1
     * of "Selection and lifecycle"): a candidate of `cs != 0x0001` in slot `d_s` belongs to the
     * device of primary slot `d_p` when `d_s == derive_suite_slot(d_p, cs)` and `d_p`'s `0x0001`
     * candidate lists `cs`; every other candidate is its own device, keyed by its slot.
     */
    fun logicalDevices(ranked: List<RankedCandidate>): Map<String, List<RankedCandidate>> {
        val primaries = ranked.filter { it.ciphersuite == MlsCiphersuite.DEFAULT.id }
        return ranked.groupBy { candidate ->
            if (candidate.ciphersuite == MlsCiphersuite.DEFAULT.id) {
                candidate.slot
            } else {
                primaries
                    .firstOrNull { p -> KeyPackageSlots.pairs(p.slot, p.keyPackage.leafNode.capabilities.ciphersuites, candidate.slot, candidate.ciphersuite) }
                    ?.slot ?: candidate.slot
            }
        }
    }

    /**
     * Step 3 of "Selection and lifecycle", founding creation: the creator's most preferred suite in
     * [preferred] (from [MlsCiphersuite.preferenceOrder]) for which every selected logical device
     * of every invitee in [candidatesByAccount] has a qualifying candidate, else `0x0001`. An
     * account's selected devices are those with a fresh candidate (at most 20, best first), or,
     * with none fresh, its single best device, whose candidate then need not be fresh.
     */
    fun foundingCiphersuite(
        candidatesByAccount: Map<HexKey, Collection<Event>>,
        preferred: List<Int>,
        nowSeconds: Long = TimeUtils.now(),
        compatible: (MlsKeyPackage) -> Boolean = { true },
    ): Int {
        val order = preferred.filter { MlsCiphersuite.fromId(it)?.engine != null }.ifEmpty { listOf(MlsCiphersuite.DEFAULT.id) }
        val needs =
            candidatesByAccount.map { (author, events) ->
                val ranked = rankedCandidates(events, author, nowSeconds) { order.contains(it.cipherSuite) && compatible(it) }
                val devices = logicalDevices(ranked)
                val fresh = devices.filterValues { list -> list.any { nowSeconds - it.event.createdAt <= FRESH_SECONDS } }
                if (fresh.isNotEmpty()) {
                    // A device counts by its best candidate, as ranking does.
                    val chosen = fresh.entries.sortedBy { (_, list) -> ranked.indexOf(list.first()) }.take(MAX_PER_ACCOUNT)
                    chosen.map { (_, list) -> list.filter { nowSeconds - it.event.createdAt <= FRESH_SECONDS }.map { it.ciphersuite }.toSet() }
                } else {
                    devices.entries
                        .minByOrNull { (_, list) -> ranked.indexOf(list.first()) }
                        ?.let { (_, list) -> listOf(list.map { it.ciphersuite }.toSet()) }
                        .orEmpty()
                }
            }
        return order.firstOrNull { suite -> needs.all { account -> account.all { suite in it } } } ?: MlsCiphersuite.DEFAULT.id
    }

    private fun newestValid(
        candidates: List<PublishedKeyPackage>,
        nowSeconds: Long,
    ): PublishedKeyPackage? =
        candidates
            .sortedWith(compareByDescending<PublishedKeyPackage> { it.createdAt }.thenBy { it.id })
            .firstOrNull { isCryptographicallyValid(it, nowSeconds) }

    /**
     * Validates a KeyPackage event has required fields and proper encoding.
     *
     * Performs the same strict tag-level MIP-00 checks used by MDK so that
     * malformed or adversarial events are rejected at parse time:
     *  - `d` tag is exactly 64 lowercase hex characters (32-byte slot ID);
     *    kind 30443 only — a legacy kind 443 has no `d` and may not claim
     *    the current profile
     *  - `mls_protocol_version` is exactly "1.0"
     *  - `mls_ciphersuite` is "0x0001" on a MIP-era package, and a suite the engine
     *    runs on a current-profile one
     *  - `mls_extensions` contains both "0xf2ee" (NostrGroupData) and
     *    "0x000a" (LastResort)
     *  - `mls_proposals` contains "0x000a" (SelfRemove)
     *  - `encoding` is "base64" and content is non-empty
     *  - `i` (keyPackageRef) tag is non-empty (optional on kind 443)
     *
     * For deep cryptographic checks (KeyPackageRef hash match, credential
     * identity == event.pubkey) call [isCryptographicallyValid].
     */
    fun isValid(event: PublishedKeyPackage): Boolean {
        when (event) {
            is KeyPackageEvent -> {
                // d tag: exactly 64 hex chars per MIP-00
                val dTag = event.dTag()
                if (dTag.length != 64 || !dTag.all { it.isHexChar() }) return false
            }

            is LegacyKeyPackageEvent -> {
                // MIP-00 "Validation differences": the d tag MUST NOT be
                // required for kind 443, and every other rule applies equally.
                // Kind 443 predates the current profile, which defines its
                // KeyPackages as kind 30443 only, so a 443 claiming that
                // profile is not one any conformant client produced.
                if (event.isCurrentProfile()) return false
            }
        }

        // mls_protocol_version == "1.0"
        if (event.mlsProtocolVersion() != MlsProtocolVersionTag.CURRENT_VERSION) return false

        // A MIP-era package is 0x0001 only; a current-profile one names any suite the engine runs
        // (`foundation/key-packages.md`, secondary suite slots).
        if (event.isCurrentProfile()) {
            if (MlsCiphersuite.fromCode(event.mlsCiphersuite() ?: return false)?.engine == null) return false
        } else if (event.mlsCiphersuite() != MlsCiphersuiteTag.DEFAULT_CIPHERSUITE) {
            return false
        }

        val extensions = event.mlsExtensions()?.map { it.lowercase() }?.toSet() ?: return false
        val proposals = event.mlsProposals()?.map { it.lowercase() }?.toSet() ?: return false

        if (event.isCurrentProfile()) {
            // Current profile: app_data_dictionary + app_data_update, and an
            // app_components tag naming 0x8009. Last resort moved from
            // extension 0x000a to a KeyPackage component, so it is NOT
            // advertised here any more.
            if (!extensions.contains(KeyPackageEvent.CURRENT_PROFILE_EXTENSION)) return false
            if (!proposals.contains(KeyPackageEvent.APP_DATA_UPDATE_PROPOSAL)) return false
            if (!proposals.contains(MlsProposalsTag.SELF_REMOVE)) return false
            // The current profile forbids the encoding tag outright: a
            // receiver must decode by the rule that defines each field, never
            // by a negotiated marker.
            if (event.encoding() != null) return false
            // ...and does not repeat relays; discovery is the author's NIP-65
            // write set.
            if (event.allRelays() != null) return false
        } else {
            // MIP-era shape, kept so groups already on disk stay readable.
            if (!extensions.contains("0xf2ee") || !extensions.contains("0x000a")) return false
            if (!proposals.contains("0x000a")) return false
            if (event.encoding() != EncodingTag.BASE64) return false
        }

        if (event.content.isEmpty()) return false

        // i (KeyPackageRef) tag MUST be present on kind 30443. MIP-00 lets a
        // legacy 443 omit it ("compute it from event content if missing"), and
        // isCryptographicallyValid checks it against the content when present.
        if (event is KeyPackageEvent && event.keyPackageRef().isNullOrEmpty()) return false

        return true
    }

    /**
     * Deep MIP-00 validation: decodes the KeyPackage content and verifies:
     *  - `i` tag matches the computed `KeyPackageRef` (RFC 9420 §5.2)
     *  - Credential identity (BasicCredential) equals the event's `pubkey`
     *    (32-byte x-only Nostr pubkey)
     *  - KeyPackage signature over KeyPackageTBS is valid
     *
     * Returns true only if [isValid] also holds and every cryptographic check
     * passes. Requires [isValid] to be true as a precondition — it is called
     * internally.
     */
    @OptIn(ExperimentalEncodingApi::class)
    fun isCryptographicallyValid(
        event: PublishedKeyPackage,
        nowSeconds: Long = TimeUtils.now(),
    ): Boolean {
        if (!isValid(event)) return false

        val keyPackage =
            try {
                decodeKeyPackage(Base64.decode(event.content))
            } catch (_: Throwable) {
                return false
            }

        // i tag MUST equal the computed KeyPackageRef. isValid already made it
        // mandatory on kind 30443; a legacy 443 without one is checked against
        // nothing, which is what MIP-00 allows ("compute it from event content").
        val iTag = event.keyPackageRef()
        if (iTag != null && keyPackage.reference().toHexKey() != iTag.lowercase()) return false

        // The `mls_ciphersuite` tag repeats the KeyPackage's own suite and must not disagree with it.
        if (AppComponentIds.toHex(keyPackage.cipherSuite) != event.mlsCiphersuite()) return false

        // Credential identity MUST equal the event's pubkey (32-byte x-only).
        // MIP-00 requires BasicCredential with the raw 32-byte Nostr pubkey.
        val credential = keyPackage.leafNode.credential
        if (credential !is Credential.Basic) return false
        if (credential.identity.size != 32) return false
        if (credential.identity.toHexKey().lowercase() != event.pubKey.lowercase()) return false

        // KeyPackage signature MUST verify against the LeafNode's signatureKey.
        if (!keyPackage.verifySignature()) return false

        if (!hasValidLifetime(keyPackage, nowSeconds)) return false

        // `nostr-welcome-wrap-key-v1.md` "Validation": a malformed or unsupported wrap key, or a leaf
        // advertising 0x8014 with no entry, rejects the candidate (fail closed, no kind 444 downgrade).
        if (NostrWelcomeWrapKeyV1.presenceIn(keyPackage) is NostrWelcomeWrapKeyV1.Presence.Invalid) return false

        // `app-components/README.md` "Which rules apply" and `account-identity-proof-v2.md`
        // "Validation" (marmot#563, marmot#564): a non-empty last_resort marker, or an account proof in
        // the KeyPackage's own dictionary instead of its leaf, excludes the candidate.
        if (ComponentReceiverRules.keyPackageSelectionProblem(keyPackage.extensions) != null) return false

        // Current profile: the embedded LeafNode must actually advertise and
        // carry the account identity proof. The app_components TAG is only an
        // advertisement — a producer can write anything there, so the decoded
        // bytes are what decide.
        if (event.isCurrentProfile() && !hasValidAccountIdentityProof(keyPackage, credential.identity)) {
            return false
        }

        return true
    }

    /**
     * The MLS `Lifetime` extension is part of KeyPackage validity
     * (`foundation/key-packages.md`).
     *
     * A candidate MUST carry one, MUST be current at validation time, and MUST
     * span at most [MAX_LIFETIME_SECONDS]. A last-resort KeyPackage does NOT
     * relax the span limit — reuse is about the init key, not about staying
     * valid forever.
     */
    fun hasValidLifetime(
        keyPackage: MlsKeyPackage,
        nowSeconds: Long = TimeUtils.now(),
    ): Boolean {
        val lifetime = keyPackage.leafNode.lifetime ?: return false
        if (lifetime.notBefore == 0L && lifetime.notAfter == 0L) return false
        if (nowSeconds < lifetime.notBefore) return false
        if (nowSeconds > lifetime.notAfter) return false
        val span = lifetime.notAfter - lifetime.notBefore
        if (span <= 0L || span > MAX_LIFETIME_SECONDS) return false
        return true
    }

    /**
     * Validate the LeafNode's account identity proofs against that same leaf's credential and
     * signature key, in local scope (`account-identity-proof-v3.md`): the leaf advertises `0x8009`,
     * carries it, and every proof it carries verifies, so a KeyPackage with a malformed `0x8011` or
     * one advertised without its entry is refused before this device invites it.
     */
    fun hasValidAccountIdentityProof(
        keyPackage: MlsKeyPackage,
        credentialIdentity: ByteArray,
    ): Boolean {
        val dictionary = AppDataDictionary.fromExtensions(keyPackage.leafNode.extensions) ?: return false

        val supported = dictionary[ComponentsList.APP_COMPONENTS_ID]?.let { ComponentsList.decode(it) } ?: return false
        if (!supported.contains(AppComponentIds.ACCOUNT_IDENTITY_PROOF_V2)) return false

        val ciphersuite = MlsCiphersuite.fromId(keyPackage.cipherSuite) ?: return false
        val identity = (keyPackage.leafNode.credential as? Credential.Basic)?.identity ?: return false
        if (!identity.contentEquals(credentialIdentity)) return false
        return AccountIdentityProofs.leafProblem(
            keyPackage.leafNode,
            ciphersuite,
            AccountIdentityProofs.ProofSet.V2_ONLY,
            AccountIdentityProofs.Scope.LOCAL,
        ) == null
    }

    private fun Char.isHexChar(): Boolean = this in '0'..'9' || this in 'a'..'f' || this in 'A'..'F'

    /**
     * Builds a rotated KeyPackage for the same d-tag slot.
     *
     * After joining a group (processing a Welcome), a member MUST rotate their
     * KeyPackage to prevent reuse of the consumed init_key material.
     *
     * @param newKeyPackageBase64 the new MLS KeyPackage content
     * @param dTagSlot the d-tag slot to rotate (reuses the same slot)
     * @param newKeyPackageRef the KeyPackageRef of the new KeyPackage
     * @param relays relay URLs where this KeyPackage should be published
     * @param ciphersuite MLS ciphersuite identifier
     * @param clientName optional client name
     * @return a new KeyPackageEvent that replaces the old one at the same d-tag
     */
    fun buildRotation(
        newKeyPackageBase64: String,
        dTagSlot: String,
        newKeyPackageRef: HexKey,
        relays: List<NormalizedRelayUrl>,
        ciphersuite: String = "0x0001",
        clientName: String? = null,
    ): EventTemplate<KeyPackageEvent> =
        KeyPackageEvent.build(
            keyPackageBase64 = newKeyPackageBase64,
            dTagSlot = dTagSlot,
            keyPackageRef = newKeyPackageRef,
            relays = relays,
            ciphersuite = ciphersuite,
            clientName = clientName,
        )

    /**
     * Checks whether an event is a KeyPackage (either legacy kind:443 or current kind:30443).
     * Used during the migration period.
     */
    fun isKeyPackageKind(event: Event): Boolean = event.kind == CURRENT_KIND || event.kind == LEGACY_KIND

    /**
     * Returns the list of kinds to query during migration (both legacy and current).
     */
    fun migrationKinds(): List<Int> = listOf(CURRENT_KIND, LEGACY_KIND)
}
