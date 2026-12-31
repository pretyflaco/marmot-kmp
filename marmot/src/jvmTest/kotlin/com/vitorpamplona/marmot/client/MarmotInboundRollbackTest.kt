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

import com.vitorpamplona.crypto.sha2.sha256
import com.vitorpamplona.marmot.GroupEventResult
import com.vitorpamplona.marmot.MarmotInboundProcessor
import com.vitorpamplona.marmot.MarmotOutboundProcessor
import com.vitorpamplona.marmot.WelcomeResult
import com.vitorpamplona.marmot.appComponents.CurrentProfileGroupFactory
import com.vitorpamplona.marmot.appComponents.GroupProfileV1
import com.vitorpamplona.marmot.groups.MlsGroupManager
import com.vitorpamplona.marmot.mip00KeyPackages.KeyPackageRotationManager
import com.vitorpamplona.marmot.mip01Groups.MarmotGroupData
import com.vitorpamplona.marmot.mip03GroupMessages.GroupEventEncryption
import com.vitorpamplona.marmot.protocolCore.ConvergencePolicy
import com.vitorpamplona.marmot.protocolCore.GroupLifecycleState
import com.vitorpamplona.marmot.protocolCore.MarmotConvergenceEngine
import com.vitorpamplona.mls.group.MlsGroupState
import com.vitorpamplona.quartz.marmot.mip03GroupMessages.GroupEvent
import com.vitorpamplona.quartz.nip01Core.core.toHexKey
import com.vitorpamplona.quartz.nip01Core.crypto.EventHasher
import com.vitorpamplona.quartz.nip01Core.crypto.KeyPair
import com.vitorpamplona.quartz.nip01Core.relay.normalizer.RelayUrlNormalizer
import com.vitorpamplona.quartz.nip01Core.signers.NostrSignerInternal
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.yield
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class MarmotInboundRollbackTest {
    private val groupA = "a".repeat(64)
    private val groupB = "b".repeat(64)
    private val groupC = "c".repeat(64)
    private val disbandedGroupId = "d".repeat(64)
    private val unrecoverableGroupId = "e".repeat(64)
    private val relays = listOf("wss://relay.invalid")
    private val normalizedRelays = listOfNotNull(RelayUrlNormalizer.normalizeOrNull("wss://relay.invalid/"))

    private fun account(seed: Byte) = ByteArray(32) { seed }

    private fun innerEventJson(
        authorHex: String,
        content: String = "hi",
    ) = """{"id":"${EventHasher.hashId(authorHex, 1, 9, emptyArray(), content)}","pubkey":"$authorHex","created_at":1,"kind":9,""" +
        """"tags":[],"content":"$content","sig":"${"0".repeat(128)}"}"""

    private class GroupSetup(
        val observerMgr: MlsGroupManager,
        val preAppState: MlsGroupState,
        val appEvent: GroupEvent,
        val secondAppEvent: GroupEvent,
        val commitEvent: GroupEvent,
    )

    private class ForkSetup(
        val observerState: MlsGroupState,
        val commit1: GroupEvent,
        val commit2: GroupEvent,
    )

    private class DisbandedSetup(
        val preDisbandState: MlsGroupState,
        val preDisbandAppEvent: GroupEvent,
        val framedDisbandBytes: ByteArray,
        val preDisbandEpoch: Long,
        val postDisbandState: MlsGroupState,
    )

    private fun newManager() =
        MarmotManager(
            signer = NostrSignerInternal(KeyPair()),
            store = SnapshotStateStore(),
            messageStore = SnapshotMessageStore(),
            keyPackageStore = SnapshotBundleStore(),
            publisher = ACCEPTING_RELAY,
        )

    private suspend fun buildLinearGroup(groupId: String): GroupSetup {
        val aliceMgr = MlsGroupManager(SnapshotStateStore(), CurrentProfileGroupFactory.SUPPORTED_COMPONENTS)
        val bobMgr = MlsGroupManager(SnapshotStateStore(), CurrentProfileGroupFactory.SUPPORTED_COMPONENTS)
        val alicePub = account(0x0a).toHexKey()

        aliceMgr.createGroup(groupId, account(0x0a))
        aliceMgr.updateGroupExtensions(
            groupId,
            listOf(MarmotGroupData(nostrGroupId = groupId, adminPubkeys = listOf(alicePub)).toExtension()),
        )

        val bobBundle = aliceMgr.getGroup(groupId)!!.createKeyPackage(account(0x0b), ByteArray(0))
        val addBob = aliceMgr.addMember(groupId, bobBundle.keyPackage.toTlsBytes())
        bobMgr.processWelcome(addBob.welcomeBytes!!, bobBundle)

        val preAppState = bobMgr.snapshot(groupId)!!
        val outbound = MarmotOutboundProcessor(aliceMgr)
        val appEvent =
            outbound
                .buildGroupEventFromBytes(
                    groupId,
                    innerEventJson(alicePub, "rollback-me").encodeToByteArray(),
                ).signedEvent
        val secondAppEvent =
            outbound
                .buildGroupEventFromBytes(
                    groupId,
                    innerEventJson(alicePub, "second-msg").encodeToByteArray(),
                ).signedEvent

        val carolBundle = aliceMgr.getGroup(groupId)!!.createKeyPackage(account(0x0c), ByteArray(0))
        val addCarol = aliceMgr.addMember(groupId, carolBundle.keyPackage.toTlsBytes())
        val commitEvent =
            outbound
                .buildCommitEvent(groupId, addCarol.framedCommitBytes, addCarol.preCommitExporterSecret)
                .signedEvent

        return GroupSetup(
            observerMgr = bobMgr,
            preAppState = preAppState,
            appEvent = appEvent,
            secondAppEvent = secondAppEvent,
            commitEvent = commitEvent,
        )
    }

    private suspend fun buildFork(groupId: String): ForkSetup {
        val aliceMgr = MlsGroupManager(SnapshotStateStore())
        val bobMgr = MlsGroupManager(SnapshotStateStore())
        val carolMgr = MlsGroupManager(SnapshotStateStore())
        val outbound = MarmotOutboundProcessor(aliceMgr)

        aliceMgr.createGroup(groupId, account(0x1a))
        val groupExt =
            MarmotGroupData(
                nostrGroupId = groupId,
                adminPubkeys = listOf(account(0x1a).toHexKey(), account(0x1b).toHexKey()),
            ).toExtension()
        aliceMgr.updateGroupExtensions(groupId, listOf(groupExt))

        val bobBundle = aliceMgr.getGroup(groupId)!!.createKeyPackage(account(0x1b), ByteArray(0))
        val addBob = aliceMgr.addMember(groupId, bobBundle.keyPackage.toTlsBytes())
        bobMgr.processWelcome(addBob.welcomeBytes!!, bobBundle)

        val carolBundle = aliceMgr.getGroup(groupId)!!.createKeyPackage(account(0x1c), ByteArray(0))
        val addCarol = aliceMgr.addMember(groupId, carolBundle.keyPackage.toTlsBytes())
        bobMgr.processFramedCommit(groupId, addCarol.framedCommitBytes)
        carolMgr.processWelcome(addCarol.welcomeBytes!!, carolBundle)

        val daveBundle = aliceMgr.getGroup(groupId)!!.createKeyPackage(account(0x1d), ByteArray(32) { 3 })
        val eveBundle = bobMgr.getGroup(groupId)!!.createKeyPackage(account(0x1e), ByteArray(32) { 4 })
        val aliceCommit = aliceMgr.addMember(groupId, daveBundle.keyPackage.toTlsBytes())
        val bobCommit = bobMgr.addMember(groupId, eveBundle.keyPackage.toTlsBytes())

        val commit1 =
            outbound
                .buildCommitEvent(groupId, aliceCommit.framedCommitBytes, aliceCommit.preCommitExporterSecret)
                .signedEvent
        val commit2 =
            outbound
                .buildCommitEvent(groupId, bobCommit.framedCommitBytes, bobCommit.preCommitExporterSecret)
                .signedEvent
        return ForkSetup(
            observerState = carolMgr.snapshot(groupId)!!,
            commit1 = commit1,
            commit2 = commit2,
        )
    }

    private suspend fun buildDisbandedEvents(groupId: String): DisbandedSetup {
        val alice = newManager()
        alice.createCurrentProfileGroup(groupId, relays, GroupProfileV1("disbanded", ""))
        val preDisbandState = alice.groupManager.snapshot(groupId)!!
        val preDisbandAppEvent = alice.buildTextMessage(groupId, "before-disband").outbound.signedEvent

        val disband = alice.groupManager.stageDisband(groupId)
        return DisbandedSetup(
            preDisbandState = preDisbandState,
            preDisbandAppEvent = preDisbandAppEvent,
            framedDisbandBytes = disband.result.framedCommitBytes,
            preDisbandEpoch = disband.priorState.groupContext.epoch,
            postDisbandState = disband.pendingState,
        )
    }

    private fun marmotMessageId(
        event: GroupEvent,
        manager: MlsGroupManager,
        groupId: String,
    ): String {
        val keys = listOf(manager.exporterSecret(groupId)) + manager.retainedExporterSecrets(groupId)
        for (key in keys) {
            try {
                return sha256(GroupEventEncryption.decrypt(event.content, key)).toHexKey()
            } catch (_: Exception) {
                // try next key
            }
        }
        error("could not decrypt group event")
    }

    @Test
    fun forgetGroupDropsTargetConvergenceAndDedupWithoutTouchingOtherGroups() =
        runBlocking<Unit> {
            val mgr = MlsGroupManager(SnapshotStateStore(), CurrentProfileGroupFactory.SUPPORTED_COMPONENTS)
            val convergence = MarmotConvergenceEngine(mgr, ConvergencePolicy.V1)
            val inbound = MarmotInboundProcessor(mgr, KeyPackageRotationManager(), convergence)

            val forkA = buildFork(groupA)
            val forkB = buildFork(groupB)
            val settledForkId = "f".repeat(64)
            val settledFork = buildFork(settledForkId)
            val disbanded = buildDisbandedEvents(disbandedGroupId)
            val unrec = buildLinearGroup(unrecoverableGroupId)

            mgr.installState(groupA, forkA.observerState)
            mgr.installState(groupB, forkB.observerState)
            mgr.installState(settledForkId, settledFork.observerState)
            mgr.installState(disbandedGroupId, disbanded.postDisbandState)
            mgr.installState(unrecoverableGroupId, unrec.preAppState)

            inbound.trackGroup(groupA)
            inbound.trackGroup(groupB)
            inbound.trackGroup(settledForkId)
            inbound.trackGroup(disbandedGroupId)
            inbound.trackGroup(unrecoverableGroupId)

            assertIs<GroupEventResult.CommitProcessed>(inbound.processGroupEvent(forkA.commit1))
            assertIs<GroupEventResult.CommitPending>(inbound.processGroupEvent(forkA.commit2))

            assertIs<GroupEventResult.CommitProcessed>(inbound.processGroupEvent(forkB.commit1))
            assertIs<GroupEventResult.CommitPending>(inbound.processGroupEvent(forkB.commit2))

            assertIs<GroupEventResult.CommitProcessed>(inbound.processGroupEvent(settledFork.commit1))
            assertIs<GroupEventResult.CommitPending>(inbound.processGroupEvent(settledFork.commit2))
            assertNotNull(inbound.resolveConvergence(settledForkId))
            assertNotNull(inbound.lastContestedResolution(settledForkId))

            inbound.recordLocalCommit(
                disbandedGroupId,
                disbanded.framedDisbandBytes,
                disbanded.preDisbandEpoch,
                disbanded.preDisbandState,
            )
            inbound.resolveConvergence(disbandedGroupId)
            assertEquals(GroupLifecycleState.DISBANDED, inbound.groupLifecycle(disbandedGroupId))

            assertIs<GroupEventResult.ApplicationMessage>(inbound.processGroupEvent(unrec.appEvent))
            convergence.markUnrecoverable(unrecoverableGroupId)
            assertEquals(GroupLifecycleState.UNRECOVERABLE, inbound.groupLifecycle(unrecoverableGroupId))

            inbound.forgetGroup(groupA)

            assertTrue(groupA !in inbound.openConvergencePasses())
            assertTrue(groupB in inbound.openConvergencePasses())
            assertNotNull(inbound.lastContestedResolution(settledForkId))
            assertEquals(GroupLifecycleState.DISBANDED, inbound.groupLifecycle(disbandedGroupId))
            assertEquals(GroupLifecycleState.UNRECOVERABLE, inbound.groupLifecycle(unrecoverableGroupId))

            assertIs<GroupEventResult.Duplicate>(inbound.processGroupEvent(forkB.commit1))
            assertIs<GroupEventResult.Duplicate>(inbound.processGroupEvent(settledFork.commit1))

            assertIs<GroupEventResult.RefusedByLifecycle>(inbound.processGroupEvent(disbanded.preDisbandAppEvent))
            assertIs<GroupEventResult.RefusedByLifecycle>(inbound.processGroupEvent(unrec.commitEvent))

            mgr.installState(groupA, forkA.observerState)
            inbound.trackGroup(groupA)
            assertIs<GroupEventResult.CommitProcessed>(inbound.processGroupEvent(forkA.commit1))

            // Forgetting settled/terminal groups clears their own lifecycle and contested resolution.
            inbound.forgetGroup(disbandedGroupId)
            assertEquals(GroupLifecycleState.STABLE, inbound.groupLifecycle(disbandedGroupId))

            inbound.forgetGroup(unrecoverableGroupId)
            assertEquals(GroupLifecycleState.STABLE, inbound.groupLifecycle(unrecoverableGroupId))

            inbound.forgetGroup(settledForkId)
            assertNull(inbound.lastContestedResolution(settledForkId))
        }

    @Test
    fun rolledBackApplicationAloneReplaysAfterResetGroup() =
        runBlocking<Unit> {
            val setup = buildLinearGroup(groupA)
            val inbound = MarmotInboundProcessor(setup.observerMgr, KeyPackageRotationManager())
            inbound.trackGroup(groupA)
            assertIs<GroupEventResult.ApplicationMessage>(inbound.processGroupEvent(setup.appEvent))
            assertIs<GroupEventResult.Duplicate>(inbound.processGroupEvent(setup.appEvent))

            inbound.resetGroup(groupA) { setup.observerMgr.reloadState(groupA, setup.preAppState) }

            val replayed = assertIs<GroupEventResult.ApplicationMessage>(inbound.processGroupEvent(setup.appEvent))
            assertTrue(replayed.innerEventJson.contains("rollback-me"))
        }

    @Test
    fun reloadStatePreservesRetainedEpochsWhenRollingBackApplicationAlone() =
        runBlocking<Unit> {
            val store = SnapshotStateStore()
            val aliceMgr = MlsGroupManager(SnapshotStateStore(), CurrentProfileGroupFactory.SUPPORTED_COMPONENTS)
            val bobMgr = MlsGroupManager(store, CurrentProfileGroupFactory.SUPPORTED_COMPONENTS)
            val alicePub = account(0x2a).toHexKey()

            aliceMgr.createGroup(groupA, account(0x2a))
            aliceMgr.updateGroupExtensions(
                groupA,
                listOf(MarmotGroupData(nostrGroupId = groupA, adminPubkeys = listOf(alicePub)).toExtension()),
            )
            val bobBundle = aliceMgr.getGroup(groupA)!!.createKeyPackage(account(0x2b), ByteArray(0))
            val addBob = aliceMgr.addMember(groupA, bobBundle.keyPackage.toTlsBytes())
            bobMgr.processWelcome(addBob.welcomeBytes!!, bobBundle)

            // Advance Bob by one epoch so retainedEpochs is non-empty before the application message.
            val carolBundle = aliceMgr.getGroup(groupA)!!.createKeyPackage(account(0x2c), ByteArray(0))
            val addCarol = aliceMgr.addMember(groupA, carolBundle.keyPackage.toTlsBytes())
            bobMgr.processFramedCommit(groupA, addCarol.framedCommitBytes)
            assertEquals(1, bobMgr.retainedExporterSecrets(groupA).size)
            assertEquals(1, store.loadRetainedEpochs(groupA).size)

            val preAppState = bobMgr.snapshot(groupA)!!
            val outbound = MarmotOutboundProcessor(aliceMgr)
            val appEvent =
                outbound
                    .buildGroupEventFromBytes(
                        groupA,
                        innerEventJson(alicePub, "keep-retained").encodeToByteArray(),
                    ).signedEvent

            val inbound = MarmotInboundProcessor(bobMgr, KeyPackageRotationManager())
            inbound.trackGroup(groupA)
            assertIs<GroupEventResult.ApplicationMessage>(inbound.processGroupEvent(appEvent))

            inbound.resetGroup(groupA) { bobMgr.reloadState(groupA, preAppState) }

            assertEquals(1, bobMgr.retainedExporterSecrets(groupA).size, "reloadState must preserve in-memory retained epochs")
            assertEquals(1, store.loadRetainedEpochs(groupA).size, "reloadState must preserve stored retained epochs")
            val replayed = assertIs<GroupEventResult.ApplicationMessage>(inbound.processGroupEvent(appEvent))
            assertTrue(replayed.innerEventJson.contains("keep-retained"))
        }

    @Test
    fun rolledBackApplicationAndCommitReplayAfterResetGroup() =
        runBlocking<Unit> {
            val setup = buildLinearGroup(groupA)
            val inbound = MarmotInboundProcessor(setup.observerMgr, KeyPackageRotationManager())
            inbound.trackGroup(groupA)

            assertIs<GroupEventResult.ApplicationMessage>(inbound.processGroupEvent(setup.appEvent))
            assertIs<GroupEventResult.CommitProcessed>(inbound.processGroupEvent(setup.commitEvent))

            assertIs<GroupEventResult.Duplicate>(inbound.processGroupEvent(setup.appEvent))
            assertIs<GroupEventResult.Duplicate>(inbound.processGroupEvent(setup.commitEvent))

            inbound.resetGroup(groupA) {
                setup.observerMgr.reloadState(groupA, setup.preAppState)
            }

            val replayedApp = assertIs<GroupEventResult.ApplicationMessage>(inbound.processGroupEvent(setup.appEvent))
            assertTrue(replayedApp.innerEventJson.contains("rollback-me"))
            assertIs<GroupEventResult.CommitProcessed>(inbound.processGroupEvent(setup.commitEvent))
        }

    @Test
    fun resetGroupSerializesConcurrentDivergentCommitAcrossForgetAndReseed() =
        runBlocking<Unit> {
            val fork = buildFork(groupA)
            val store = SnapshotStateStore()
            val mgr = MlsGroupManager(store, CurrentProfileGroupFactory.SUPPORTED_COMPONENTS)
            val inbound = MarmotInboundProcessor(mgr, KeyPackageRotationManager())

            mgr.installState(groupA, fork.observerState)
            inbound.trackGroup(groupA)
            assertIs<GroupEventResult.CommitProcessed>(inbound.processGroupEvent(fork.commit1))
            val committedState = mgr.snapshot(groupA)!!

            val enteredReset = CompletableDeferred<Unit>()
            val releaseReset = CompletableDeferred<Unit>()
            val resetJob =
                async(start = CoroutineStart.UNDISPATCHED) {
                    inbound.resetGroup(groupA) {
                        enteredReset.complete(Unit)
                        releaseReset.await()
                        mgr.installState(groupA, committedState)
                    }
                }

            assertTrue(enteredReset.isCompleted)

            val concurrentIngest =
                async(start = CoroutineStart.UNDISPATCHED) {
                    inbound.processGroupEvent(fork.commit2)
                }
            assertFalse(
                concurrentIngest.isCompleted,
                "processGroupEvent must block behind resetGroup's ingest lock until reseed completes",
            )

            releaseReset.complete(Unit)
            resetJob.await()

            val concurrentResult = assertIs<GroupEventResult.CommitPending>(concurrentIngest.await())
            assertTrue(concurrentResult.forkDetected, "divergent commit must detect the fork rather than return Duplicate")
            assertTrue(groupA in inbound.openConvergencePasses())
        }

    @Test
    fun resetGroupSerializesConcurrentRecordLocalCommitAcrossForgetAndReseed() =
        runBlocking<Unit> {
            val fork = buildFork(groupA)
            val store = SnapshotStateStore()
            val mgr = MlsGroupManager(store, CurrentProfileGroupFactory.SUPPORTED_COMPONENTS)
            val inbound = MarmotInboundProcessor(mgr, KeyPackageRotationManager())

            mgr.installState(groupA, fork.observerState)
            inbound.trackGroup(groupA)
            assertIs<GroupEventResult.CommitProcessed>(inbound.processGroupEvent(fork.commit1))
            val committedState = mgr.snapshot(groupA)!!
            val staged = mgr.stageCommit(groupA)

            val enteredReset = CompletableDeferred<Unit>()
            val releaseReset = CompletableDeferred<Unit>()
            val resetJob =
                async(start = CoroutineStart.UNDISPATCHED) {
                    inbound.resetGroup(groupA) {
                        enteredReset.complete(Unit)
                        releaseReset.await()
                        mgr.installState(groupA, committedState)
                    }
                }

            assertTrue(enteredReset.isCompleted)

            val concurrentRecord =
                async(start = CoroutineStart.UNDISPATCHED) {
                    inbound.recordLocalCommit(
                        groupA,
                        staged.result.framedCommitBytes,
                        staged.priorState.groupContext.epoch,
                        staged.priorState,
                    )
                }
            assertFalse(
                concurrentRecord.isCompleted,
                "recordLocalCommit must block behind resetGroup's ingest lock until reseed completes",
            )

            releaseReset.complete(Unit)
            resetJob.await()
            concurrentRecord.await()

            // If recordLocalCommit had seeded before resetGroup's trackGroup ran, the persisted
            // fork.observerState window would have been skipped and fork.commit2 would drop as Duplicate.
            val forkResult = assertIs<GroupEventResult.CommitPending>(inbound.processGroupEvent(fork.commit2))
            assertTrue(forkResult.forkDetected)
            assertTrue(groupA in inbound.openConvergencePasses())
        }

    @Test
    fun resetGroupSerializesConcurrentWelcomeJoinAcrossStateReload() =
        runBlocking<Unit> {
            val aliceMgr = MlsGroupManager(SnapshotStateStore(), CurrentProfileGroupFactory.SUPPORTED_COMPONENTS)
            val bobMgr = MlsGroupManager(SnapshotStateStore(), CurrentProfileGroupFactory.SUPPORTED_COMPONENTS)
            val alicePub = account(0x3a).toHexKey()

            aliceMgr.createGroup(groupA, account(0x3a))
            aliceMgr.updateGroupExtensions(
                groupA,
                listOf(MarmotGroupData(nostrGroupId = groupA, adminPubkeys = listOf(alicePub)).toExtension()),
            )
            val bobBundle = aliceMgr.getGroup(groupA)!!.createKeyPackage(account(0x3b), ByteArray(0))
            val addBob = aliceMgr.addMember(groupA, bobBundle.keyPackage.toTlsBytes())
            val welcomeBytes = addBob.welcomeBytes!!

            bobMgr.processWelcome(welcomeBytes, bobBundle)
            val carolBundle = aliceMgr.getGroup(groupA)!!.createKeyPackage(account(0x3c), ByteArray(0))
            val addCarol = aliceMgr.addMember(groupA, carolBundle.keyPackage.toTlsBytes())
            bobMgr.processFramedCommit(groupA, addCarol.framedCommitBytes)
            val bobAdvancedState = bobMgr.snapshot(groupA)!!

            val inbound = MarmotInboundProcessor(bobMgr, KeyPackageRotationManager())
            inbound.trackGroup(groupA)

            val enteredReset = CompletableDeferred<Unit>()
            val releaseReset = CompletableDeferred<Unit>()
            val resetJob =
                async(start = CoroutineStart.UNDISPATCHED) {
                    inbound.resetGroup(groupA) {
                        bobMgr.removeGroupState(groupA)
                        enteredReset.complete(Unit)
                        releaseReset.await()
                        bobMgr.installState(groupA, bobAdvancedState)
                    }
                }

            assertTrue(enteredReset.isCompleted)
            assertNull(bobMgr.getGroup(groupA))

            val concurrentJoin =
                async(start = CoroutineStart.UNDISPATCHED) {
                    inbound.joinWithBundle(welcomeBytes, bobBundle)
                }
            assertFalse(
                concurrentJoin.isCompleted,
                "Welcome join must remain blocked while resetGroup holds welcomeResetLock",
            )

            releaseReset.complete(Unit)
            resetJob.await()

            assertIs<WelcomeResult.AlreadyJoined>(concurrentJoin.await())
            assertTrue(
                bobMgr
                    .snapshot(groupA)!!
                    .groupContext
                    .toTlsBytes()
                    .contentEquals(bobAdvancedState.groupContext.toTlsBytes()),
                "reloaded advanced epoch state must not be overwritten by concurrent Welcome",
            )
        }

    @Test
    fun resetGroupSerializesAgainstConfirmedCommitAndPublish() =
        runBlocking<Unit> {
            var gateNextPublish = false
            val publishEntered = CompletableDeferred<Unit>()
            val releasePublish = CompletableDeferred<Unit>()
            val alice =
                MarmotManager(
                    signer = NostrSignerInternal(KeyPair()),
                    store = SnapshotStateStore(),
                    messageStore = SnapshotMessageStore(),
                    keyPackageStore = SnapshotBundleStore(),
                    publisher = { _, _ ->
                        if (gateNextPublish) {
                            gateNextPublish = false
                            publishEntered.complete(Unit)
                            releasePublish.await()
                        }
                        true
                    },
                )
            val bob = newManager()
            val charlie = newManager()

            alice.createCurrentProfileGroup(groupA, relays, GroupProfileV1("group-a", ""))
            val (_, welcomeBob) = alice.addMember(groupA, bob.generateKeyPackageEvent(emptyList()), emptyList())
            assertIs<MarmotIngestResult.JoinedGroup>(bob.ingest(welcomeBob!!.giftWrapEvent))
            val aliceSnapEpoch1 = alice.groupManager.snapshot(groupA)!!
            val charlieKp = charlie.generateKeyPackageEvent(emptyList())

            gateNextPublish = true
            val commitJob =
                async(start = CoroutineStart.UNDISPATCHED) {
                    alice.addMember(groupA, charlieKp, emptyList())
                }
            assertTrue(publishEntered.isCompleted)

            val enteredReset = CompletableDeferred<Unit>()
            val releaseReset = CompletableDeferred<Unit>()
            val resetJob =
                async(start = CoroutineStart.UNDISPATCHED) {
                    alice.inboundProcessor.resetGroup(groupA) {
                        enteredReset.complete(Unit)
                        releaseReset.await()
                        alice.groupManager.installState(groupA, aliceSnapEpoch1)
                    }
                }
            assertTrue(enteredReset.isCompleted)

            releasePublish.complete(Unit)
            yield()
            assertFalse(
                commitJob.isCompleted,
                "confirmed commitAndPublish must fence behind resetGroup across state installation and dedup/record follow-through",
            )

            releaseReset.complete(Unit)
            resetJob.await()

            val (commitOutbound, _) = commitJob.await()
            val publishedCommit = assertNotNull(commitOutbound)
            assertEquals(aliceSnapEpoch1.groupContext.epoch + 1, alice.groupManager.getGroup(groupA)!!.epoch)
            assertIs<GroupEventResult.Duplicate>(alice.inboundProcessor.processGroupEvent(publishedCommit.signedEvent))
        }

    @Test
    fun forgetGroupSerializesConcurrentWelcomeJoinAcrossStateRemoval() =
        runBlocking<Unit> {
            val aliceMgr = MlsGroupManager(SnapshotStateStore(), CurrentProfileGroupFactory.SUPPORTED_COMPONENTS)
            val bobMgr = MlsGroupManager(SnapshotStateStore(), CurrentProfileGroupFactory.SUPPORTED_COMPONENTS)
            val carolMgr = MlsGroupManager(SnapshotStateStore(), CurrentProfileGroupFactory.SUPPORTED_COMPONENTS)
            val alicePub = account(0x4a).toHexKey()
            val carolPub = account(0x4c).toHexKey()

            aliceMgr.createGroup(groupA, account(0x4a))
            aliceMgr.updateGroupExtensions(
                groupA,
                listOf(MarmotGroupData(nostrGroupId = groupA, adminPubkeys = listOf(alicePub, carolPub)).toExtension()),
            )
            val carolBundle = aliceMgr.getGroup(groupA)!!.createKeyPackage(account(0x4c), ByteArray(0))
            val addCarol = aliceMgr.addMember(groupA, carolBundle.keyPackage.toTlsBytes())
            carolMgr.processWelcome(addCarol.welcomeBytes!!, carolBundle)

            // Bob's initial join (to be torn down) and a fresh Welcome for the same group.
            val bobBundle = aliceMgr.getGroup(groupA)!!.createKeyPackage(account(0x4b), ByteArray(0))
            val addBob = aliceMgr.addMember(groupA, bobBundle.keyPackage.toTlsBytes())
            carolMgr.processFramedCommit(groupA, addBob.framedCommitBytes)
            val welcomeBytes = addBob.welcomeBytes!!
            bobMgr.processWelcome(welcomeBytes, bobBundle)

            // Competing commits authored from the epoch Bob's Welcome joins at: Bob detects the
            // fork only if the Welcome's freshly seeded convergence state survives forgetGroup.
            val outbound = MarmotOutboundProcessor(aliceMgr)
            val daveBundle = aliceMgr.getGroup(groupA)!!.createKeyPackage(account(0x4d), ByteArray(32) { 5 })
            val eveBundle = carolMgr.getGroup(groupA)!!.createKeyPackage(account(0x4e), ByteArray(32) { 6 })
            val aliceCommit = aliceMgr.addMember(groupA, daveBundle.keyPackage.toTlsBytes())
            val carolCommit = carolMgr.addMember(groupA, eveBundle.keyPackage.toTlsBytes())
            val commit1 = outbound.buildCommitEvent(groupA, aliceCommit.framedCommitBytes, aliceCommit.preCommitExporterSecret).signedEvent
            val commit2 = outbound.buildCommitEvent(groupA, carolCommit.framedCommitBytes, carolCommit.preCommitExporterSecret).signedEvent

            val inbound = MarmotInboundProcessor(bobMgr, KeyPackageRotationManager())
            inbound.trackGroup(groupA)

            val enteredForget = CompletableDeferred<Unit>()
            val releaseForget = CompletableDeferred<Unit>()
            val forgetJob =
                async(start = CoroutineStart.UNDISPATCHED) {
                    inbound.forgetGroup(groupA) {
                        bobMgr.removeGroupState(groupA)
                        enteredForget.complete(Unit)
                        releaseForget.await()
                    }
                }

            assertTrue(enteredForget.isCompleted)
            assertNull(bobMgr.getGroup(groupA))

            val concurrentJoin =
                async(start = CoroutineStart.UNDISPATCHED) {
                    inbound.joinWithBundle(welcomeBytes, bobBundle)
                }
            assertFalse(
                concurrentJoin.isCompleted,
                "Welcome join must remain blocked while forgetGroup holds welcomeResetLock across state removal",
            )

            releaseForget.complete(Unit)
            forgetJob.await()

            val joined = assertIs<WelcomeResult.Joined>(concurrentJoin.await())
            assertEquals(groupA, joined.nostrGroupId)

            assertIs<GroupEventResult.CommitProcessed>(inbound.processGroupEvent(commit1))
            val forkResult = assertIs<GroupEventResult.CommitPending>(inbound.processGroupEvent(commit2))
            assertTrue(forkResult.forkDetected, "freshly joined Welcome convergence state must survive concurrent forgetGroup")
            assertTrue(groupA in inbound.openConvergencePasses())
        }

    @Test
    fun forgetProcessedMessageClearsSingleEntryWithoutTouchingGroupOrOtherGroups() =
        runBlocking<Unit> {
            val setupA = buildLinearGroup(groupA)
            val setupB = buildLinearGroup(groupB)
            val mgr = setupA.observerMgr
            mgr.installState(groupB, setupB.preAppState)

            val inbound = MarmotInboundProcessor(mgr, KeyPackageRotationManager())
            inbound.trackGroup(groupA)
            inbound.trackGroup(groupB)

            val msg1Id = marmotMessageId(setupA.appEvent, mgr, groupA)
            assertIs<GroupEventResult.ApplicationMessage>(inbound.processGroupEvent(setupA.appEvent))
            assertIs<GroupEventResult.ApplicationMessage>(inbound.processGroupEvent(setupA.secondAppEvent))
            assertIs<GroupEventResult.ApplicationMessage>(inbound.processGroupEvent(setupB.appEvent))

            // Reload pre-app MLS state (restoring secret-tree ratchet without deleting stored/retained state):
            // while msg1Id stays cached, replay still hits Duplicate.
            mgr.reloadState(groupA, setupA.preAppState)
            assertIs<GroupEventResult.Duplicate>(inbound.processGroupEvent(setupA.appEvent))

            inbound.forgetProcessedMessage(groupA, msg1Id)

            assertIs<GroupEventResult.ApplicationMessage>(inbound.processGroupEvent(setupA.appEvent))
            assertIs<GroupEventResult.Duplicate>(inbound.processGroupEvent(setupA.secondAppEvent))
            assertIs<GroupEventResult.Duplicate>(inbound.processGroupEvent(setupB.appEvent))
        }

    @Test
    fun marmotManagerResetLeaveAndDiscardDropInboundConvergenceAndDedupPerGroup() =
        runBlocking<Unit> {
            val alice = newManager()
            val bob = newManager()
            val charlie = newManager()

            alice.createCurrentProfileGroup(groupA, relays, GroupProfileV1("group-a", ""))
            alice.createCurrentProfileGroup(groupB, relays, GroupProfileV1("group-b", ""))
            alice.createCurrentProfileGroup(groupC, relays, GroupProfileV1("group-c", ""))

            val (_, welcomeA) = alice.addMember(groupA, bob.generateKeyPackageEvent(emptyList()), emptyList())
            val (_, welcomeB) = alice.addMember(groupB, bob.generateKeyPackageEvent(emptyList()), emptyList())
            val (_, welcomeC) = alice.addMember(groupC, bob.generateKeyPackageEvent(emptyList()), emptyList())
            assertIs<MarmotIngestResult.JoinedGroup>(bob.ingest(welcomeA!!.giftWrapEvent))
            assertIs<MarmotIngestResult.JoinedGroup>(bob.ingest(welcomeB!!.giftWrapEvent))
            assertIs<MarmotIngestResult.JoinedGroup>(bob.ingest(welcomeC!!.giftWrapEvent))

            val snapshotA = bob.groupManager.snapshot(groupA)!!
            val snapshotC = bob.groupManager.snapshot(groupC)!!
            val aliceSnapBeforeSentA = alice.groupManager.snapshot(groupA)!!

            val sentA = alice.buildTextMessage(groupA, "a1").outbound.signedEvent
            val sentB = alice.buildTextMessage(groupB, "b1").outbound.signedEvent
            val sentC = alice.buildTextMessage(groupC, "c1").outbound.signedEvent

            // Alice's own published message and non-founding add commit are tracked with groupA ownership.
            val (aliceCommitOutbound, _) = alice.addMember(groupA, charlie.generateKeyPackageEvent(emptyList()), emptyList())
            val aliceCommitA = assertNotNull(aliceCommitOutbound).signedEvent
            assertIs<GroupEventResult.Duplicate>(alice.inboundProcessor.processGroupEvent(sentA))
            assertIs<GroupEventResult.Duplicate>(alice.inboundProcessor.processGroupEvent(sentB))
            assertIs<GroupEventResult.Duplicate>(alice.inboundProcessor.processGroupEvent(aliceCommitA))

            alice.discardDeviceGroup(groupA)
            assertNull(alice.groupManager.getGroup(groupA))
            assertIs<GroupEventResult.Duplicate>(alice.inboundProcessor.processGroupEvent(sentB))

            // Restore epoch-1 state (before sentA/aliceCommitA) so outer ChaCha20 decryption succeeds and only cleared dedup is tested.
            alice.groupManager.installState(groupA, aliceSnapBeforeSentA)
            alice.inboundProcessor.trackGroup(groupA)
            val sentReplay = alice.inboundProcessor.processGroupEvent(sentA)
            val commitReplay = alice.inboundProcessor.processGroupEvent(aliceCommitA)
            assertFalse(sentReplay is GroupEventResult.Duplicate, "sentA dedup entry must be cleared by discardDeviceGroup")
            assertFalse(sentReplay is GroupEventResult.UndecryptableOuterLayer, "sentA outer layer must peel at restored epoch")
            assertFalse(commitReplay is GroupEventResult.Duplicate, "aliceCommitA dedup entry must be cleared by discardDeviceGroup")
            assertFalse(commitReplay is GroupEventResult.UndecryptableOuterLayer, "aliceCommitA outer layer must peel at restored epoch")

            // Bob's inbound copies: resetOutOfSyncGroup drops only groupA; leave drops only groupC.
            assertIs<GroupEventResult.ApplicationMessage>(bob.inboundProcessor.processGroupEvent(sentA))
            assertIs<GroupEventResult.ApplicationMessage>(bob.inboundProcessor.processGroupEvent(sentB))
            assertIs<GroupEventResult.ApplicationMessage>(bob.inboundProcessor.processGroupEvent(sentC))

            assertIs<GroupEventResult.Duplicate>(bob.inboundProcessor.processGroupEvent(sentA))
            assertIs<GroupEventResult.Duplicate>(bob.inboundProcessor.processGroupEvent(sentB))
            assertIs<GroupEventResult.Duplicate>(bob.inboundProcessor.processGroupEvent(sentC))

            bob.resetOutOfSyncGroup(groupA)
            assertIs<GroupEventResult.Duplicate>(bob.inboundProcessor.processGroupEvent(sentB))

            bob.groupManager.installState(groupA, snapshotA)
            bob.inboundProcessor.trackGroup(groupA)
            assertIs<GroupEventResult.ApplicationMessage>(bob.inboundProcessor.processGroupEvent(sentA))

            bob.leave(groupC, normalizedRelays)
            assertNull(bob.groupManager.getGroup(groupC))
            assertIs<GroupEventResult.Duplicate>(bob.inboundProcessor.processGroupEvent(sentB))

            bob.groupManager.installState(groupC, snapshotC)
            bob.inboundProcessor.trackGroup(groupC)
            assertIs<GroupEventResult.ApplicationMessage>(bob.inboundProcessor.processGroupEvent(sentC))
        }
}
