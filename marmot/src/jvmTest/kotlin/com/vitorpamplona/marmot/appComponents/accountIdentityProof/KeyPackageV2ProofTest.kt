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
package com.vitorpamplona.marmot.appComponents.accountIdentityProof

import com.vitorpamplona.marmot.appComponents.AppComponentIds
import com.vitorpamplona.marmot.client.ACCEPTING_RELAY
import com.vitorpamplona.marmot.client.MarmotManager
import com.vitorpamplona.marmot.client.SnapshotBundleStore
import com.vitorpamplona.marmot.client.SnapshotMessageStore
import com.vitorpamplona.marmot.client.SnapshotStateStore
import com.vitorpamplona.marmot.mip00KeyPackages.KeyPackageUtils
import com.vitorpamplona.marmot.mip01Groups.MlsCiphersuite
import com.vitorpamplona.mls.components.AppDataDictionary
import com.vitorpamplona.mls.components.ComponentsList
import com.vitorpamplona.mls.tree.LeafNode
import com.vitorpamplona.quartz.nip01Core.crypto.KeyPair
import com.vitorpamplona.quartz.nip01Core.signers.NostrSignerInternal
import kotlinx.coroutines.runBlocking
import kotlin.io.encoding.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull

/**
 * `account-identity-proof-v2.md`, "Negotiation and presence" (marmot#564, mdk#4295): every
 * current-profile KeyPackage advertises `0x8009` and carries a valid v2 proof, even for a group that
 * requires only `0x8011`. Update leaves may still go without it.
 */
class KeyPackageV2ProofTest {
    private fun keyPackageLeaf(suite: MlsCiphersuite): LeafNode =
        runBlocking {
            val signer = NostrSignerInternal(KeyPair())
            val manager =
                MarmotManager(signer, SnapshotStateStore(), SnapshotMessageStore(), SnapshotBundleStore(), publisher = ACCEPTING_RELAY).also {
                    it.supportedCiphersuites = listOf(MlsCiphersuite.DEFAULT.id, MlsCiphersuite.PQ.id)
                    it.pqIdentity = AccountPqIdentity(InMemoryAccountPqSeedStore(), signer.pubKey)
                }
            val events = listOf(manager.generateKeyPackageEvent(relays = emptyList())) + manager.replaceStaleKeyPackages(emptyList())
            val event = events.first { it.mlsCiphersuite() == suite.code }
            KeyPackageUtils.decodeKeyPackage(Base64.decode(event.content)).leafNode
        }

    /** [leaf] with `0x8009` taken out of its advertisement and its data. */
    private fun withoutV2(leaf: LeafNode): LeafNode {
        val dictionary = AppDataDictionary.fromExtensions(leaf.extensions)!!
        val advertised = ComponentsList.supportedOrRequired(dictionary) - AppComponentIds.ACCOUNT_IDENTITY_PROOF_V2
        val stripped =
            dictionary
                .without(AppComponentIds.ACCOUNT_IDENTITY_PROOF_V2)
                .with(ComponentsList.APP_COMPONENTS_ID, ComponentsList.encode(advertised))
        return leaf.copy(extensions = leaf.extensions.filterNot { it.extensionType == AppDataDictionary.EXTENSION_TYPE } + stripped.toExtension())
    }

    @Test
    fun everySlotOfOursCarriesTheV2Proof() {
        for (suite in listOf(MlsCiphersuite.DEFAULT, MlsCiphersuite.PQ)) {
            val leaf = keyPackageLeaf(suite)
            for (required in listOf(AccountIdentityProofs.ProofSet.V2_ONLY, AccountIdentityProofs.ProofSet.BOTH, AccountIdentityProofs.ProofSet.V3_ONLY)) {
                assertNull(AccountIdentityProofs.keyPackageProblem(leaf, suite, required), "${suite.code} for $required")
            }
        }
    }

    @Test
    fun aKeyPackageWithoutV2IsRefusedEvenWhereOnly0x8011IsRequired() {
        val leaf = withoutV2(keyPackageLeaf(MlsCiphersuite.PQ))
        // A v3-only leaf meets the group's requirement as a leaf...
        assertNull(AccountIdentityProofs.leafProblem(leaf, MlsCiphersuite.PQ, AccountIdentityProofs.ProofSet.V3_ONLY))
        // ...but not as a KeyPackage.
        val problem = assertNotNull(AccountIdentityProofs.keyPackageProblem(leaf, MlsCiphersuite.PQ, AccountIdentityProofs.ProofSet.V3_ONLY))
        assertEquals("the KeyPackage does not advertise the v2 account proof 0x8009", problem)
        assertNotNull(AccountIdentityProofs.keyPackageProblem(leaf, MlsCiphersuite.PQ, AccountIdentityProofs.ProofSet.NONE, AccountIdentityProofs.Scope.LOCAL))
    }
}
