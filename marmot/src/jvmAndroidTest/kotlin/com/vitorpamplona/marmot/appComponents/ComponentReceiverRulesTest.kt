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
@file:OptIn(InternalMlsApi::class)

package com.vitorpamplona.marmot.appComponents

import com.vitorpamplona.marmot.appComponents.accountIdentityProof.AccountIdentityProofs
import com.vitorpamplona.marmot.groups.MarmotCapabilities
import com.vitorpamplona.marmot.groups.MarmotGroupPolicy
import com.vitorpamplona.mls.InternalMlsApi
import com.vitorpamplona.mls.components.AppDataDictionary
import com.vitorpamplona.mls.components.ComponentData
import com.vitorpamplona.mls.components.ComponentsList
import com.vitorpamplona.mls.crypto.SignatureKeyPair
import com.vitorpamplona.mls.group.GroupView
import com.vitorpamplona.mls.group.MlsGroup
import com.vitorpamplona.mls.group.PendingProposal
import com.vitorpamplona.mls.messages.Proposal
import com.vitorpamplona.mls.tree.Extension
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * The receiver rules of `app-components/README.md`, "Unknown Data" (marmot#563) and the account
 * proof placement rules of marmot#564, on real current-profile groups where a Commit is involved:
 * the spec's conformance cases that this client can produce.
 */
class ComponentReceiverRulesTest {
    private val aliceKeys = TestAccount()
    private val bobKeys = TestAccount()
    private val aliceAccount = aliceKeys.identity
    private val bobAccount = bobKeys.identity

    private val opaque = byteArrayOf(0x00, 0xff.toByte(), 0x80.toByte())

    /** A group created on the current profile: its GroupContext requires app_data_update from the start. */
    private fun aliceGroup(): MlsGroup {
        val leaf = aliceKeys.provenLeaf()
        val dictionary =
            MarmotGroupState.buildDictionary(
                adminPolicy = AdminPolicyV1.of(listOf(aliceAccount)),
                routing = NostrRoutingV1.of(ByteArray(32) { 0x5a }, listOf("wss://relay.example")),
                profile = GroupProfileV1("Interop", ""),
            )
        return MlsGroup.create(
            aliceAccount,
            signingKey = leaf.signatureKeyPair.privateKey,
            initialExtensions = listOf(dictionary.toExtension()),
            leafExtensions = leaf.leafExtensions,
            policy = MarmotGroupPolicy,
            capabilities = MarmotCapabilities.currentProfileLeaf(),
            requiredCapabilities = MarmotCapabilities.currentProfileRequired(),
        )
    }

    private fun MlsGroup.bobKeyPackage() =
        bobKeys.provenLeaf().let { leaf ->
            createKeyPackage(bobAccount, ByteArray(0), leafSignatureKeyPair = SignatureKeyPair(leaf.signatureKeyPair.privateKey, leaf.signatureKeyPair.publicKey), leafExtensions = leaf.leafExtensions, capabilities = MarmotCapabilities.currentProfileLeaf())
        }

    /** Alice and Bob in one group, Bob joined through Alice's Welcome. */
    private fun withBob(): Pair<MlsGroup, MlsGroup> {
        val alice = aliceGroup()
        val bundle = alice.bobKeyPackage()
        val add = alice.addMember(bundle.keyPackage.toTlsBytes())
        return alice to MlsGroup.processWelcome(add.welcomeBytes!!, bundle, policy = MarmotGroupPolicy)
    }

    private fun MlsGroup.write(
        componentId: Int,
        data: ByteArray?,
    ): ByteArray {
        if (data == null) proposeAppDataRemoval(componentId) else proposeAppDataUpdate(componentId, data)
        return commit().framedCommitBytes
    }

    @Test
    fun anAdminReplacesAndRemovesOpaqueEntriesWholeAndBothMembersAgree() {
        val ids =
            listOf(0xf301, 0x0000, 0x0003, 0x0004, 0x0005, 0x0a0a, 0x800a, 0x800d, 0x800e, 0x8011, 0x8013, 0x8014)
        for (id in ids) {
            val (alice, bob) = withBob()
            bob.processFramedCommit(alice.write(id, opaque))
            assertContentEquals(opaque, bob.appDataDictionary()[id], "update ${AppComponentIds.toHex(id)}")

            bob.processFramedCommit(alice.write(id, byteArrayOf(0x00)))
            assertContentEquals(byteArrayOf(0x00), bob.appDataDictionary()[id], "replacement ${AppComponentIds.toHex(id)}")

            // An unrelated Commit between writes preserves the entry.
            bob.processFramedCommit(alice.write(AppComponentIds.GROUP_PROFILE_V1, GroupProfileV1("Renamed", "").encode()))
            assertContentEquals(byteArrayOf(0x00), bob.appDataDictionary()[id], "kept ${AppComponentIds.toHex(id)}")

            bob.processFramedCommit(alice.write(id, null))
            assertNull(bob.appDataDictionary()[id], "removal ${AppComponentIds.toHex(id)}")
            assertEquals(alice.epoch, bob.epoch)
        }
    }

    @Test
    fun aRemovalOfAnAbsentEntryIsRefused() {
        val alice = aliceGroup()
        alice.proposeAppDataRemoval(0xf301)
        assertFailsWith<IllegalStateException> { alice.commit() }
    }

    @Test
    fun twoOperationsOnOneIdAreRefused() {
        val alice = aliceGroup()
        alice.proposeAppDataUpdate(0xf301, opaque)
        alice.proposeAppDataUpdate(0xf301, byteArrayOf(0x00))
        assertFailsWith<IllegalStateException> { alice.commit() }
    }

    @Test
    fun theRequiredListIsNeverRemoved() {
        val alice = aliceGroup()
        alice.proposeAppDataRemoval(ComponentsList.APP_COMPONENTS_ID)
        assertFailsWith<IllegalStateException> { alice.commit() }
    }

    @Test
    fun requiredStateIsNotRemovedWhileRequired() {
        val alice = aliceGroup()
        alice.proposeAppDataRemoval(AppComponentIds.NOSTR_ROUTING_V1)
        assertFailsWith<IllegalStateException> { alice.commit() }
    }

    @Test
    fun aGroupContextExtensionsProposalMayNotRewriteTheDictionaryWhereAppDataUpdateIsRequired() {
        val alice = aliceGroup()
        val changed = alice.appDataDictionary().with(0xf301, opaque).toExtension()
        val extensions = alice.extensions.map { if (it.extensionType == AppDataDictionary.EXTENSION_TYPE) changed else it }
        alice.proposeGroupContextExtensions(extensions)
        assertFailsWith<IllegalStateException> { alice.commit() }
    }

    @Test
    fun aNonAdminWriteOfAnOpaqueIdIsRefused() {
        val (_, bob) = withBob()
        bob.proposeAppDataUpdate(0xf301, opaque)
        assertFailsWith<IllegalStateException> { bob.commit() }
    }

    @Test
    fun anAppEphemeralProposalIsRefused() {
        val alice = aliceGroup()
        val view = GroupView(alice.extensions, 1, 0, { null }, { null })
        val proposal = PendingProposal(Proposal.Custom(ComponentReceiverRules.APP_EPHEMERAL_PROPOSAL_TYPE, ByteArray(0)), 0)
        assertFailsWith<IllegalStateException> { ComponentReceiverRules.validateProposals(view, listOf(proposal)) }
    }

    @Test
    fun noGroupContextRequiresAReservedOrWithdrawnId() {
        for (id in listOf(0x0000, 0x0003, 0x0004, 0x0005, 0x800a)) {
            val dictionary = AppDataDictionary(listOf(ComponentData(ComponentsList.APP_COMPONENTS_ID, ComponentsList.encode(listOf(AppComponentIds.ACCOUNT_IDENTITY_PROOF_V2, id)))))
            assertFailsWith<IllegalStateException>(AppComponentIds.toHex(id)) {
                ComponentReceiverRules.validateJoinedState(listOf(dictionary.toExtension()), emptyList())
            }
        }
    }

    @Test
    fun aGroupInfoCarriesNoV2ProofAndNoV3ProofOnceV3IsRequired() {
        val v2Only = AppDataDictionary(listOf(ComponentData(ComponentsList.APP_COMPONENTS_ID, ComponentsList.encode(listOf(AppComponentIds.ACCOUNT_IDENTITY_PROOF_V2))))).toExtension()
        val v3 = AppDataDictionary(listOf(ComponentData(ComponentsList.APP_COMPONENTS_ID, ComponentsList.encode(listOf(AppComponentIds.ACCOUNT_IDENTITY_PROOF_V3))))).toExtension()
        val groupInfoV2 = listOf(AppDataDictionary(listOf(ComponentData(AppComponentIds.ACCOUNT_IDENTITY_PROOF_V2, opaque))).toExtension())
        val groupInfoV3 = listOf(AppDataDictionary(listOf(ComponentData(AppComponentIds.ACCOUNT_IDENTITY_PROOF_V3, opaque))).toExtension())

        assertFailsWith<IllegalStateException> { ComponentReceiverRules.validateJoinedState(listOf(v2Only), groupInfoV2) }
        assertFailsWith<IllegalStateException> { ComponentReceiverRules.validateJoinedState(listOf(v3), groupInfoV2) }
        // Opaque while only v2 is required; leaf-only once v3 is.
        ComponentReceiverRules.validateJoinedState(listOf(v2Only), groupInfoV3)
        assertFailsWith<IllegalStateException> { ComponentReceiverRules.validateJoinedState(listOf(v3), groupInfoV3) }
    }

    @Test
    fun aKeyPackagesOwnDictionaryRules() {
        fun outer(vararg entries: Pair<Int, ByteArray>): List<Extension> = listOf(AppDataDictionary(entries.map { ComponentData(it.first, it.second) }).toExtension())

        // last_resort is an empty marker; a one-byte 00 is invalid there.
        assertNull(ComponentReceiverRules.keyPackageDictionaryProblem(outer(AppComponentIds.LAST_RESORT_KEY_PACKAGE to ByteArray(0)), v3Required = false))
        assertNotNull(ComponentReceiverRules.keyPackageDictionaryProblem(outer(AppComponentIds.LAST_RESORT_KEY_PACKAGE to byteArrayOf(0)), v3Required = false))
        // An outer 0x8009 or 0x8011 is opaque while only v2 is required, and rejects the Add once v3 is.
        for (id in listOf(AppComponentIds.ACCOUNT_IDENTITY_PROOF_V2, AppComponentIds.ACCOUNT_IDENTITY_PROOF_V3)) {
            assertNull(ComponentReceiverRules.keyPackageDictionaryProblem(outer(id to opaque), v3Required = false))
            assertNotNull(ComponentReceiverRules.keyPackageDictionaryProblem(outer(id to opaque), v3Required = true))
            // This device never selects such a candidate.
            assertNotNull(ComponentReceiverRules.keyPackageSelectionProblem(outer(id to opaque)))
        }
        assertNull(ComponentReceiverRules.keyPackageSelectionProblem(emptyList()))
    }

    @Test
    fun anAddInAV2OnlyGroupKeepsAnOuterV2EntryOpaque() {
        val alice = aliceGroup()
        assertFalse(AccountIdentityProofs.requiredBy(alice.extensions).v3)
        val leaf = bobKeys.provenLeaf()
        val bundle =
            alice.createKeyPackage(
                bobAccount,
                ByteArray(0),
                leafSignatureKeyPair = SignatureKeyPair(leaf.signatureKeyPair.privateKey, leaf.signatureKeyPair.publicKey),
                leafExtensions = leaf.leafExtensions,
                capabilities = MarmotCapabilities.currentProfileLeaf(),
                keyPackageExtensions = listOf(AppDataDictionary(listOf(ComponentData(AppComponentIds.ACCOUNT_IDENTITY_PROOF_V2, opaque))).toExtension()),
            )
        val add = alice.addMember(bundle.keyPackage.toTlsBytes())
        assertTrue(add.welcomeBytes != null)
    }
}
