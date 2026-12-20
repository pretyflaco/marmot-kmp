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

import com.vitorpamplona.crypto.sha2.sha256
import com.vitorpamplona.marmot.mip01Groups.MlsCiphersuite
import com.vitorpamplona.quartz.nip01Core.core.HexKey
import com.vitorpamplona.quartz.nip01Core.core.hexToByteArray
import com.vitorpamplona.quartz.nip01Core.core.toHexKey

/**
 * `foundation/key-packages.md`, "Devices and publication slots": a device publishes its `0x0001`
 * KeyPackage into its random primary slot `d_primary` and each other ciphersuite `cs` it supports
 * into the deterministic secondary slot `derive_suite_slot(d_primary, cs)`, so an inviter can tell
 * that both belong to one logical device.
 */
object KeyPackageSlots {
    private val DOMAIN = "marmot-kp-slot-suite".encodeToByteArray()

    /** `SHA-256("marmot-kp-slot-suite" || d_primary || u16_be(ciphersuite))`. */
    fun deriveSuiteSlot(
        primarySlot: ByteArray,
        ciphersuite: Int,
    ): ByteArray {
        require(primarySlot.size == 32) { "a primary slot id is 32 bytes" }
        require(ciphersuite in 0..0xFFFF) { "a ciphersuite id is 16 bits" }
        return sha256(DOMAIN + primarySlot + byteArrayOf((ciphersuite ushr 8).toByte(), ciphersuite.toByte()))
    }

    /** [deriveSuiteSlot] over and to lowercase hex, as a kind 30443 `d` tag carries slots. */
    fun deriveSuiteSlotHex(
        primarySlotHex: HexKey,
        ciphersuite: Int,
    ): HexKey = deriveSuiteSlot(primarySlotHex.hexToByteArray(), ciphersuite).toHexKey()

    /** The slot a device publishes its [ciphersuite] KeyPackage in: [primarySlotHex] itself for `0x0001`. */
    fun slotFor(
        primarySlotHex: HexKey,
        ciphersuite: Int,
    ): HexKey = if (ciphersuite == MlsCiphersuite.DEFAULT.id) primarySlotHex else deriveSuiteSlotHex(primarySlotHex, ciphersuite)

    /**
     * Whether [secondarySlotHex], holding a [ciphersuite] KeyPackage, pairs with the primary slot
     * [primarySlotHex] whose `0x0001` KeyPackage advertises [primaryAdvertised] (step 1 of
     * "Selection and lifecycle"): both the slot derivation and the advertisement must hold.
     */
    fun pairs(
        primarySlotHex: HexKey,
        primaryAdvertised: Collection<Int>,
        secondarySlotHex: HexKey,
        ciphersuite: Int,
    ): Boolean =
        ciphersuite != MlsCiphersuite.DEFAULT.id &&
            primarySlotHex != secondarySlotHex &&
            ciphersuite in primaryAdvertised &&
            primarySlotHex.length == 64 &&
            deriveSuiteSlotHex(primarySlotHex, ciphersuite).equals(secondarySlotHex, ignoreCase = true)
}
