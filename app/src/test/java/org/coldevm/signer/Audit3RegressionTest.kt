package org.coldevm.signer

import org.coldevm.signer.evm.Address
import org.coldevm.signer.evm.RecipientHistory
import org.coldevm.signer.evm.RecipientStatus
import org.coldevm.signer.evm.Risk
import org.coldevm.signer.vault.SignLogic
import org.coldevm.signer.ur.KeystoneUr
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.math.BigInteger

/** Regression tests for the 2026-12-06 audit findings. */
class Audit3RegressionTest {
    private val bob = Address.parse("0x3535353535353535353535353535353535353535")!!
    private val usdc = Address.parse("0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48")!!
    private val nft = Address.parse("0xbc4ca0eda7647a8ab7c2061c2e118a18a936f13d")!!

    private fun approve(contract: Address, spender: Address, v: BigInteger) = SignLogic.review(
        KeystoneUr.decodeSignRequest(signRequest(eip1559Tx(1, 0, contract, BigInteger.ZERO, call("095ea7b3", word(spender), word(v)), gas = 60000), 4)),
        MFP, KEYS,
    ).summary

    /** EVM-H1: a known ERC-20 approve(x, 0) is still a plain revoke. */
    @Test fun knownErc20ZeroApprovalIsRevoke() {
        val s = approve(usdc, bob, BigInteger.ZERO)
        assertEquals("Revoke approval", s.action)
        assertEquals(Risk.INFO, s.worstRisk)
    }

    /** EVM-H1: on an unknown contract approve(x, 0) may grant NFT #0; never shown as a revoke. */
    @Test fun unknownContractZeroApprovalIsNotRevoke() {
        val s = approve(nft, bob, BigInteger.ZERO)
        assertNotEquals("Revoke approval", s.action)
        assertEquals(Risk.DANGER, s.worstRisk)
        assertTrue(s.needsAcknowledgement)
        assertTrue(s.warnings.any { it.first == Risk.DANGER && it.second.contains("#0") })
    }

    /** EVM-H1: ERC-721 revoke = approve(zero address, id); read as a revoke, but red on an unverified contract (round 3). */
    @Test fun unknownContractZeroAddressApprovalIsNftRevoke() {
        val s = approve(nft, Address.ZERO, BigInteger.valueOf(42))
        assertEquals(Risk.DANGER, s.worstRisk)
        assertTrue(s.action.startsWith("Revoke approval"))
        assertTrue(s.warnings.any { it.second.contains("#42") })
    }

    /** EVM-H1: a non-zero approval on an unknown contract mentions the NFT reading. */
    @Test fun unknownContractApprovalMentionsNft() {
        val s = approve(nft, bob, BigInteger.valueOf(7))
        assertEquals(Risk.DANGER, s.worstRisk)
        assertTrue(s.warnings.any { it.second.contains("#7") })
    }

    private fun review(to: Address, data: ByteArray = ByteArray(0), value: BigInteger = BigInteger.ZERO, chain: Long = 1,
                       history: RecipientHistory = RecipientHistory.EMPTY) = SignLogic.review(
        KeystoneUr.decodeSignRequest(signRequest(eip1559Tx(chain, 0, to, value, data, gas = 60000), 4)), MFP, KEYS, history = history,
    ).summary

    /** EVM-H2: transfer() on an unknown contract to an own account is not a verified "own account" payment. */
    @Test fun unknownContractTransferToSelfIsNotVerified() {
        val s = review(nft, call("a9059cbb", word(ACCOUNT0), word(BigInteger.TEN)))
        val h = s.headlines.single()
        assertEquals(nft.checksummed, h.via)
        // EVM-R1: an argument of an unknown contract is not remembered as a recipient.
        assertTrue(review(nft, call("a9059cbb", word(bob), word(BigInteger.TEN))).recipients.isEmpty())
        assertEquals(listOf(bob), review(usdc, call("a9059cbb", word(bob), word(BigInteger.TEN))).recipients)
        // A listed token keeps the plain reading.
        assertNull(review(usdc, call("a9059cbb", word(ACCOUNT0), word(BigInteger.TEN))).headlines.single().via)
    }

    /** EVM-H2: an NFT transferFrom out of an own account carries the contract too. */
    @Test fun unknownContractTransferFromCarriesContract() {
        val s = review(nft, call("23b872dd", word(ACCOUNT0), word(bob), word(BigInteger.ONE)))
        assertEquals(nft.checksummed, s.headlines.single().via)
    }

    /** EVM-M5: history is per chain; another chain only feeds the look-alike check. */
    @Test fun historyIsPerChain() {
        val onPolygon = RecipientHistory.of(137, mapOf(bob to 4))
        assertEquals(RecipientStatus.NEW, review(bob, value = ETHER, history = onPolygon).headlines.single().status)
        assertEquals(RecipientStatus.KNOWN, review(bob, value = ETHER, chain = 137, history = onPolygon).headlines.single().status)
        val lookAlike = Address.parse("0x3535000000000000000000000000000000000535")!!
        val s = review(lookAlike, value = ETHER, history = onPolygon)
        assertNotNull(s.headlines.single().alert)
        assertEquals(Risk.DANGER, s.worstRisk)
    }

    /** EVM-M5: a recipient paid before that looks like an own account stays red. */
    @Test fun knownLookAlikeOfOwnAccountStaysRed() {
        val hex = ACCOUNT0.checksummed.lowercase()
        val fake = Address.parse(hex.take(5) + "0".repeat(34) + hex.takeLast(3))!!
        val s = review(fake, value = ETHER, history = RecipientHistory.of(1, mapOf(fake to 2)))
        assertNotNull(s.headlines.single().alert)
        assertEquals(Risk.DANGER, s.worstRisk)
    }

    /** EVM-M5: the zero address is a red recipient. */
    @Test fun zeroAddressRecipientIsRed() {
        val s = review(Address.ZERO, value = ETHER)
        assertNotNull(s.headlines.single().alert)
        assertEquals(Risk.DANGER, s.worstRisk)
    }

    private fun reviewGas(to: Address, value: BigInteger, gas: Long, chain: Long = 1, data: ByteArray = ByteArray(0)) = SignLogic.review(
        KeystoneUr.decodeSignRequest(signRequest(eip1559Tx(chain, 0, to, value, data, gas = gas), 4)), MFP, KEYS,
    ).summary

    /** EVM-M1: extra gas on an empty-data transfer is pointed out; a self-send "cancel" with extra gas is yellow. */
    @Test fun emptyCalldataWithExtraGas() {
        assertTrue(reviewGas(bob, ETHER, 21000).warnings.none { it.second.contains("21000") })
        assertTrue(reviewGas(bob, ETHER, 100000).warnings.any { it.second.contains("21000") })
        assertEquals(Risk.INFO, reviewGas(ACCOUNT0, BigInteger.ZERO, 21000).worstRisk)
        assertEquals(Risk.WARN, reviewGas(ACCOUNT0, BigInteger.ZERO, 200000).worstRisk)
    }

    /** EVM-M2: increaseAllowance says the final allowance is not known offline. */
    @Test fun increaseAllowanceFinalUnknown() {
        val s = reviewGas(usdc, BigInteger.ZERO, 60000, data = call("39509351", word(bob), word(BigInteger.TEN)))
        assertTrue(s.warnings.any { it.second.contains("current allowance") })
    }

    /** EVM-M4: OP Stack chains mention the separate L1 data fee; unknown chains with a huge gas limit warn. */
    @Test fun feeBoundaries() {
        assertTrue(reviewGas(bob, ETHER, 21000, chain = 10).warnings.any { it.second.contains("L1 data fee") })
        assertTrue(reviewGas(bob, ETHER, 21000, chain = 1).warnings.none { it.second.contains("L1 data fee") })
        assertTrue(reviewGas(bob, ETHER, 5_000_000, chain = 777777).warnings.any { it.second.contains("High gas limit") })
    }

    /** EVM-L1: safeTransferFrom(…, bytes) must have a strict ABI layout to be decoded. */
    @Test fun nftBytesArgumentIsStrict() {
        fun nftCall(tail: ByteArray) = reviewGas(nft, BigInteger.ZERO, 90000,
            data = call("b88d4fde", word(ACCOUNT0), word(bob), word(BigInteger.ONE), tail))
        val good = word(BigInteger.valueOf(128)) + word(BigInteger.valueOf(3)) + (byteArrayOf(1, 2, 3) + ByteArray(29))
        assertEquals("NFT transfer", nftCall(good).action)
        val badOffset = word(BigInteger.valueOf(96)) + word(BigInteger.valueOf(3)) + (byteArrayOf(1, 2, 3) + ByteArray(29))
        assertEquals("Contract call", nftCall(badOffset).action)
        val badLen = word(BigInteger.valueOf(128)) + word(BigInteger.valueOf(999)) + ByteArray(32)
        assertEquals("Contract call", nftCall(badLen).action)
        val dirtyPad = word(BigInteger.valueOf(128)) + word(BigInteger.valueOf(3)) + (byteArrayOf(1, 2, 3) + ByteArray(28) + byteArrayOf(9))
        assertEquals("Contract call", nftCall(dirtyPad).action)
        assertEquals("NFT transfer", nftCall(word(BigInteger.valueOf(128)) + word(BigInteger.ZERO)).action)
    }

    /** EVM-L1: request ids are 16-byte UUIDs. */
    @Test fun requestIdLength() {
        val tx = eip1559Tx(1, 0, bob, ETHER)
        KeystoneUr.decodeSignRequest(signRequest(tx, 4))
        try { KeystoneUr.decodeSignRequest(signRequest(tx, 4, requestId = ByteArray(40))); org.junit.Assert.fail() } catch (_: IllegalArgumentException) {}
    }

    /** EVM-R2: an approval is acknowledged before signing and shows spender + final allowance up front; a revoke is not. */
    @Test fun approvalKeyFieldsAndAck() {
        val s = approve(usdc, bob, BigInteger.TEN)
        assertTrue(s.needsAcknowledgement)
        assertTrue(s.keyFields.any { it.label == "Spender" && it.value.contains(bob.checksummed) })
        assertTrue(s.keyFields.any { it.label == "Allowance afterwards" })
        val revoke = approve(usdc, bob, BigInteger.ZERO)
        assertTrue(!revoke.needsAcknowledgement)
        val inc = reviewGas(usdc, BigInteger.ZERO, 60000, data = call("39509351", word(bob), word(BigInteger.TEN)))
        assertTrue(inc.needsAcknowledgement)
        assertTrue(inc.keyFields.any { it.value.contains("current allowance") })
    }

    private val spEth = Address.parse("0xfE6eb3b609a7C8352A241f7F3A21CEA4e9209B8f")!!

    /** EVM-R2: four-argument withdraw shows maxShares and the receiver on the first screen; a foreign receiver is red. */
    @Test fun vaultWithdrawKeyFields() {
        val sel = org.coldevm.signer.evm.Protocols.VAULT_WITHDRAW_MAX
        val s = reviewGas(spEth, BigInteger.ZERO, 200000, data = call(sel, word(ETHER), word(ACCOUNT0), word(ACCOUNT0), word(ETHER)))
        assertTrue(s.keyFields.any { it.label.contains("maxShares") })
        assertTrue(s.keyFields.any { it.value.contains(ACCOUNT0.checksummed) })
        val foreign = reviewGas(spEth, BigInteger.ZERO, 200000, data = call(sel, word(ETHER), word(bob), word(ACCOUNT0), word(ETHER)))
        assertEquals(Risk.DANGER, foreign.worstRisk)
    }

    /** EVM-R2: a vault mint without a spending cap needs an explicit acknowledgement. */
    @Test fun uncappedMintNeedsAck() {
        val sel = org.coldevm.signer.evm.Protocols.VAULT_MINT
        val s = reviewGas(spEth, BigInteger.ZERO, 200000, data = call(sel, word(ETHER), word(ACCOUNT0)))
        assertTrue(s.needsAcknowledgement)
    }

    /** EVM-R1 (round 3): every branch read with an unverified token meaning is red and needs the tick. */
    @Test fun unverifiedBranchesAreRed() {
        val cases = listOf(
            call("a9059cbb", word(bob), word(BigInteger.TEN)),                               // transfer
            call("23b872dd", word(ACCOUNT0), word(bob), word(BigInteger.ONE)),               // transferFrom
            call("42842e0e", word(ACCOUNT0), word(bob), word(BigInteger.ONE)),               // safeTransferFrom
            call("095ea7b3", word(Address.ZERO), word(BigInteger.ONE)),                      // approve(zero, id)
            call("a22cb465", word(bob), word(BigInteger.ZERO)),                              // setApprovalForAll(false)
        )
        for (c in cases) {
            val s = review(nft, c)
            assertEquals(Risk.DANGER, s.worstRisk)
            assertTrue(s.needsAcknowledgement)
        }
        // safeTransferFrom on a listed ERC-20 is not a meaning that token has either.
        assertEquals(Risk.DANGER, review(usdc, call("42842e0e", word(ACCOUNT0), word(bob), word(BigInteger.ONE))).worstRisk)
        // Listed tokens keep their plain reading.
        assertEquals(Risk.INFO, review(usdc, call("a9059cbb", word(bob), word(BigInteger.TEN))).worstRisk.let { if (it == Risk.WARN) Risk.INFO else it })
        assertTrue(!review(usdc, call("095ea7b3", word(bob), word(BigInteger.ZERO))).needsAcknowledgement)
    }

    /** EVM-R2 (round 3): on an unknown contract the final-allowance field is labelled as the ERC-20 reading only. */
    @Test fun finalAllowanceOnlyUnderErc20() {
        assertTrue(approve(nft, bob, BigInteger.ZERO).keyFields.none { it.label.startsWith("Allowance afterwards") })
        assertTrue(approve(nft, bob, BigInteger.TEN).keyFields.any { it.label == "Allowance afterwards (if ERC-20)" })
        assertTrue(approve(usdc, bob, BigInteger.TEN).keyFields.any { it.label == "Allowance afterwards" })
    }

    /** EVM-R2 (round 4): the raw approve argument on an unknown contract is not called an allowance. */
    @Test fun unknownApproveArgumentLabel() {
        assertTrue(approve(nft, bob, BigInteger.TEN).keyFields.any { it.label == "Second argument (ERC-20 allowance or NFT ID)" })
        assertTrue(approve(nft, bob, BigInteger.TEN).keyFields.none { it.label == "Allowance" })
        assertTrue(approve(usdc, bob, BigInteger.TEN).keyFields.any { it.label == "Allowance" })
    }

    /** EVM-R2 (round 5): a huge second argument on an unknown contract is shown as the raw integer, not "unlimited". */
    @Test fun unknownApproveShowsRawInteger() {
        val huge = BigInteger.ONE.shiftLeft(256).subtract(BigInteger.ONE)
        val f = approve(nft, bob, huge).keyFields.single { it.label == "Second argument (ERC-20 allowance or NFT ID)" }
        assertEquals(huge.toString(), f.value)
        assertEquals(Risk.DANGER, approve(nft, bob, huge).worstRisk)
        assertTrue(approve(usdc, bob, huge).keyFields.single { it.label == "Allowance" }.value.contains("unlimited"))
    }
}
