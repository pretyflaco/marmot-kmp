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

import com.vitorpamplona.marmot.GroupEventResult
import com.vitorpamplona.marmot.MarmotInboundProcessor
import com.vitorpamplona.marmot.MarmotMissingProposalException
import com.vitorpamplona.marmot.appComponents.GroupProfileV1
import com.vitorpamplona.marmot.mip03GroupMessages.GroupEventEncryption
import com.vitorpamplona.marmot.protocolCore.GroupLifecycleState
import com.vitorpamplona.marmot.protocolCore.MarmotConvergenceEngine
import com.vitorpamplona.quartz.marmot.mip03GroupMessages.GroupEvent
import com.vitorpamplona.quartz.nip01Core.crypto.KeyPair
import com.vitorpamplona.quartz.nip01Core.signers.NostrSignerInternal
import com.vitorpamplona.quartz.nip01Core.signers.NostrSignerSync
import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs

class MarmotRetrySafeIngestTest {
    private val now = 1_800_000_000L
    private val relays = listOf("wss://relay.invalid")

    private class Member(
        keys: KeyPair = KeyPair(),
    ) {
        val signer = NostrSignerInternal(keys)
        val messageStore = SnapshotMessageStore()
        val manager =
            MarmotManager(
                signer,
                SnapshotStateStore(),
                messageStore,
                SnapshotBundleStore(),
                publisher = ACCEPTING_RELAY,
            )

        fun receiver() = MarmotReceiver(manager) { _, _ -> }

        suspend fun keyPackage() = manager.generateKeyPackageEvent(relays = emptyList())
    }

    @Test
    fun `refused by lifecycle does not poison processedMessageIds and applies after repair`() =
        runBlocking<Unit> {
            val alice = Member()
            val bob = Member()
            val groupId = "a".repeat(64)

            alice.manager.createCurrentProfileGroup(groupId, relays, GroupProfileV1("lifecycle-retry", ""))
            val (_, bobWelcome) = alice.manager.addMember(groupId, bob.keyPackage(), emptyList())
            assertIs<MarmotIngestResult.JoinedGroup>(bob.manager.ingest(bobWelcome!!.giftWrapEvent))

            val convergence = MarmotConvergenceEngine(bob.manager.groupManager)
            val processor =
                MarmotInboundProcessor(
                    bob.manager.groupManager,
                    bob.manager.keyPackageRotationManager,
                    convergence,
                )

            val lateMessage =
                alice.manager
                    .buildTextMessage(groupId, "should apply")
                    .outbound.signedEvent
            convergence.markUnrecoverable(groupId)
            val refused = assertIs<GroupEventResult.RefusedByLifecycle>(processor.processGroupEvent(lateMessage))
            assertEquals(GroupLifecycleState.UNRECOVERABLE, refused.lifecycle)

            // Repairing the group allows the exact same message to be processed rather than dropped as Duplicate.
            convergence.markRepaired(groupId)
            val applied = assertIs<GroupEventResult.ApplicationMessage>(processor.processGroupEvent(lateMessage))
            assertEquals("should apply", applied.innerEvent?.content)
            assertIs<GroupEventResult.Duplicate>(processor.processGroupEvent(lateMessage))
        }

    @Test
    fun `missing proposal stays retryable and permanent error is re-evaluated while applied events deduplicate`() =
        runBlocking<Unit> {
            val alice = Member()
            val bob = Member()
            val carol = Member()
            val groupId = "b".repeat(64)

            alice.manager.createCurrentProfileGroup(groupId, relays, GroupProfileV1("missing-proposal", ""))
            val (_, bobWelcome) = alice.manager.addMember(groupId, bob.keyPackage(), emptyList())
            assertIs<MarmotIngestResult.JoinedGroup>(bob.manager.ingest(bobWelcome!!.giftWrapEvent))

            val (carolCommit, carolWelcome) = alice.manager.addMember(groupId, carol.keyPackage(), emptyList())
            assertIs<MarmotIngestResult.JoinedGroup>(carol.manager.ingest(carolWelcome!!.giftWrapEvent))
            bob.manager.ingest(carolCommit!!.signedEvent)

            // Deliver Commit referencing an unseen SelfRemove proposal first, then the proposal -> single-path replay.
            val selfRemoveProposal = carol.manager.leaveGroup(groupId).signedEvent
            val aliceReceiver = alice.receiver()
            assertIs<MarmotIngestResult.ProposalStaged>(aliceReceiver.receive(selfRemoveProposal))
            val removeCommit = aliceReceiver.commitStagedProposals().getValue(groupId).signedEvent

            val bobReceiver = bob.receiver()
            val failure = assertIs<MarmotIngestResult.Failure>(bobReceiver.receive(removeCommit))
            assertIs<MarmotMissingProposalException>(failure.cause)
            assertEquals(1, bobReceiver.pendingCount(groupId))

            assertIs<MarmotIngestResult.ProposalStaged>(bobReceiver.receive(selfRemoveProposal))
            assertEquals(0, bobReceiver.pendingCount(groupId))
            assertEquals(2, bob.manager.memberCount(groupId))

            // Applied commit and applied application message both deduplicate cleanly.
            assertEquals(MarmotIngestResult.Ignored("already merged"), bob.manager.ingest(removeCommit))
            val text =
                alice.manager
                    .buildTextMessage(groupId, "post-commit")
                    .outbound.signedEvent
            val firstMsg = assertIs<MarmotIngestResult.Message>(bob.manager.ingest(text))
            assertEquals("post-commit", firstMsg.inner.innerEvent?.content)
            assertEquals(MarmotIngestResult.Ignored("already merged"), bob.manager.ingest(text))

            // An Error after outer decryption (malformed MLS bytes) stays non-deduplicated rather than returning Duplicate.
            val bobExporter = bob.manager.groupManager.exporterSecret(groupId)
            val badInnerEvent =
                NostrSignerSync(KeyPair()).signNormal<GroupEvent>(
                    createdAt = now,
                    kind = GroupEvent.KIND,
                    tags = arrayOf(arrayOf("h", groupId)),
                    content = GroupEventEncryption.encrypt(byteArrayOf(0x01, 0x02), bobExporter),
                )
            assertIs<MarmotIngestResult.Failure>(bob.manager.ingest(badInnerEvent))
            assertIs<MarmotIngestResult.Failure>(bob.manager.ingest(badInnerEvent))
        }
}
