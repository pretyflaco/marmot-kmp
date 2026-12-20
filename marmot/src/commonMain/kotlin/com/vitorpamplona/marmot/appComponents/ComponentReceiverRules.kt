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
package com.vitorpamplona.marmot.appComponents

import com.vitorpamplona.marmot.appComponents.accountIdentityProof.AccountIdentityProofs
import com.vitorpamplona.mls.codec.TlsReader
import com.vitorpamplona.mls.components.AppDataDictionary
import com.vitorpamplona.mls.components.ComponentsList
import com.vitorpamplona.mls.group.GroupView
import com.vitorpamplona.mls.group.MlsGroup
import com.vitorpamplona.mls.group.PendingProposal
import com.vitorpamplona.mls.messages.Proposal
import com.vitorpamplona.mls.tree.Extension

/**
 * The receiver rules every member applies to app component data whatever it supports
 * (`app-components/README.md`, "Unknown Data", marmot#563; `account-identity-proof-v2.md` and
 * `-v3.md`, placement, marmot#564), so that members with and without a feature take the same
 * decision on one authenticated Commit, Welcome or KeyPackage.
 *
 * What a component's own document adds on top (its encoding, its activation and its state while
 * required) stays with that component ([GroupContextComponents], [AccountDevicesV1],
 * [DeviceRosterRules], [AccountIdentityProofs]). This object holds the rules that are about the
 * dictionary itself:
 *
 * - per Commit, at most one `AppDataUpdate` per component id; a `remove` deletes an entry that
 *   exists; the `app_components` list (`0x0001`) is never removed; GroupContext state stays while
 *   its component is required, except the opaque entry an activation Commit clears for a component
 *   that holds no GroupContext data (`0x800d`, `0x8011`);
 * - a GroupContextExtensions proposal does not touch `app_data_dictionary` while the current or
 *   proposed GroupContext requires `app_data_update`: that state changes only through
 *   `AppDataUpdate`, where the rules above apply;
 * - no `AppEphemeral` proposal (`0x0009`) in this profile;
 * - no GroupContext requires a reserved or upstream marker id (`0x0000`, `0x0003`, `0x0004`,
 *   `0x0005`) or the withdrawn `0x800a`;
 * - in a KeyPackage's own dictionary, `last_resort` (`0x0004`) is an empty marker, and the account
 *   proofs belong in the leaf: an outer `0x8009` excludes the KeyPackage from selection, and once
 *   a group requires `0x8011` an outer `0x8009` or `0x8011` rejects the Add;
 * - a Welcome's GroupInfo carries no `0x8009` data, nor `0x8011` data once `0x8011` is required.
 *
 * Every other entry, a known id's while unrequired included where its document says so, is opaque:
 * preserved byte for byte and replaced whole by an admin's `AppDataUpdate`.
 */
object ComponentReceiverRules {
    /** `app_ephemeral`, the MLS extensions draft proposal this profile rejects. */
    const val APP_EPHEMERAL_PROPOSAL_TYPE = 0x0009

    /** The unregistered `0x800a` (multi-device join), which the spec says no group may require. */
    private const val UNREGISTERED_MULTI_DEVICE_JOIN = 0x800a

    /** Ids no GroupContext may require here (the never-required LeafNode ids are checked beside them). */
    val UNREQUIRABLE: Set<Int> =
        setOf(
            0x0000,
            CONTENT_MEDIA_TYPES,
            AppComponentIds.LAST_RESORT_KEY_PACKAGE,
            APP_ACK,
            UNREGISTERED_MULTI_DEVICE_JOIN,
        )

    /**
     * Components that hold no GroupContext data while required: the Commit activating one removes
     * any opaque entry an earlier admin wrote under its id, and that removal is not a removal of
     * required state.
     */
    private val STATELESS_WHEN_REQUIRED: Set<Int> =
        setOf(AppComponentIds.ACCOUNT_DEVICES_V1, AppComponentIds.ACCOUNT_IDENTITY_PROOF_V3)

    private const val CONTENT_MEDIA_TYPES = 0x0003
    private const val APP_ACK = 0x0005

    /**
     * The proposal-list rules, against the candidate [parent]. Throws [IllegalStateException] when
     * the Commit is invalid.
     */
    fun validateProposals(
        parent: GroupView,
        proposals: List<PendingProposal>,
    ) {
        for (pending in proposals) {
            check(pending.proposal.proposalTypeValue != APP_EPHEMERAL_PROPOSAL_TYPE) {
                "invalid_encoding: this profile defines no AppEphemeral payloads"
            }
        }
        val gce = proposals.firstNotNullOfOrNull { it.proposal as? Proposal.GroupContextExtensions }
        if (gce != null && (requiresAppDataUpdate(parent.extensions) || requiresAppDataUpdate(gce.extensions))) {
            check(dictionaryBytes(parent.extensions).contentEquals(dictionaryBytes(gce.extensions))) {
                "invalid_encoding: a GroupContextExtensions proposal may not change app_data_dictionary where AppDataUpdate is required"
            }
        }
        val updates = proposals.mapNotNull { it.proposal as? Proposal.AppDataUpdate }
        if (updates.isEmpty()) return
        val seen = HashSet<Int>()
        for (update in updates) {
            check(seen.add(update.componentId)) {
                "invalid_encoding: two AppDataUpdate operations on ${AppComponentIds.toHex(update.componentId)} in one Commit"
            }
        }
        // The dictionary the updates apply to: a GroupContextExtensions in the same Commit runs first.
        val base = AppDataDictionary.fromExtensionsOrEmpty(gce?.extensions ?: parent.extensions)
        for (update in updates) {
            if (update.operation != Proposal.AppDataUpdate.Operation.Remove) continue
            check(update.componentId != ComponentsList.APP_COMPONENTS_ID) { "invalid_encoding: app_components (0x0001) is never removed" }
            check(base.contains(update.componentId)) {
                "invalid_encoding: an AppDataUpdate removes ${AppComponentIds.toHex(update.componentId)}, which the GroupContext does not hold"
            }
        }
    }

    /** The rules on the complete resulting state of a Commit with [proposals] over [parentExtensions]. */
    fun validateResultingState(
        parentExtensions: List<Extension>,
        proposals: List<PendingProposal>,
        resultingExtensions: List<Extension>,
    ) {
        rejectUnrequirable(resultingExtensions)
        val parentRequired = required(parentExtensions)
        val resultingRequired = required(resultingExtensions)
        for (pending in proposals) {
            val update = pending.proposal as? Proposal.AppDataUpdate ?: continue
            if (update.operation != Proposal.AppDataUpdate.Operation.Remove) continue
            val id = update.componentId
            if (id !in resultingRequired) continue
            val activationCleanup = id in STATELESS_WHEN_REQUIRED && id !in parentRequired
            check(activationCleanup) { "invalid_encoding: a Commit removes the state of ${AppComponentIds.toHex(id)}, which stays required" }
        }
        val v3Required = AccountIdentityProofs.requiredBy(resultingExtensions).v3
        for (pending in proposals) {
            val add = pending.proposal as? Proposal.Add ?: continue
            keyPackageDictionaryProblem(add.keyPackage.extensions, v3Required)?.let { throw IllegalStateException("Add proposal: $it") }
        }
    }

    /** The rules on a GroupContext a Welcome installs, and on that Welcome's GroupInfo. */
    fun validateJoinedState(
        groupExtensions: List<Extension>,
        groupInfoExtensions: List<Extension>,
    ) {
        rejectUnrequirable(groupExtensions)
        val groupInfo = AppDataDictionary.fromExtensionsOrEmpty(groupInfoExtensions)
        check(!groupInfo.contains(AppComponentIds.ACCOUNT_IDENTITY_PROOF_V2)) { "invalid_encoding: the GroupInfo carries leaf-only 0x8009 data" }
        if (AccountIdentityProofs.requiredBy(groupExtensions).v3) {
            check(!groupInfo.contains(AppComponentIds.ACCOUNT_IDENTITY_PROOF_V3)) { "invalid_encoding: the GroupInfo carries leaf-only 0x8011 data" }
        }
    }

    /**
     * Why a KeyPackage's own [extensions] make it invalid in an Add, or null: a non-empty
     * `last_resort` marker, and, when [v3Required], account proof data outside the leaf.
     * While only `0x8009` is required an outer proof entry is opaque.
     */
    fun keyPackageDictionaryProblem(
        extensions: List<Extension>,
        v3Required: Boolean,
    ): String? {
        val dictionary = AppDataDictionary.fromExtensionsOrEmpty(extensions)
        dictionary[AppComponentIds.LAST_RESORT_KEY_PACKAGE]?.let { if (it.isNotEmpty()) return "the KeyPackage's last_resort marker 0x0004 is not empty" }
        if (v3Required) {
            if (dictionary.contains(AppComponentIds.ACCOUNT_IDENTITY_PROOF_V2)) return "the KeyPackage carries 0x8009 outside its leaf"
            if (dictionary.contains(AppComponentIds.ACCOUNT_IDENTITY_PROOF_V3)) return "the KeyPackage carries 0x8011 outside its leaf"
        }
        return null
    }

    /**
     * Why this device may not select a KeyPackage with own [extensions] for an invitation, a link
     * or a ReInit, or null: [keyPackageDictionaryProblem] as for a group that requires `0x8011`,
     * so an outer proof entry always excludes the candidate.
     */
    fun keyPackageSelectionProblem(extensions: List<Extension>): String? = keyPackageDictionaryProblem(extensions, v3Required = true)

    private fun rejectUnrequirable(extensions: List<Extension>) {
        val bad = required(extensions).firstOrNull { it in UNREQUIRABLE }
        check(bad == null) { "invalid_encoding: a GroupContext may not require ${AppComponentIds.toHex(bad ?: 0)}" }
    }

    private fun required(extensions: List<Extension>): List<Int> = ComponentsList.supportedOrRequired(AppDataDictionary.fromExtensionsOrEmpty(extensions))

    private fun dictionaryBytes(extensions: List<Extension>): ByteArray? = extensions.firstOrNull { it.extensionType == AppDataDictionary.EXTENSION_TYPE }?.extensionData

    /** Whether the MLS `required_capabilities` among [extensions] list the `app_data_update` proposal. */
    fun requiresAppDataUpdate(extensions: List<Extension>): Boolean {
        val required = extensions.firstOrNull { it.extensionType == MlsGroup.REQUIRED_CAPABILITIES_EXTENSION_TYPE } ?: return false
        val reader = TlsReader(required.extensionData)
        reader.readOpaqueVarInt() // extension types
        val proposals = TlsReader(reader.readOpaqueVarInt())
        while (proposals.hasRemaining) {
            if (proposals.readUint16() == MlsGroup.APP_DATA_UPDATE_PROPOSAL_TYPE) return true
        }
        return false
    }
}
