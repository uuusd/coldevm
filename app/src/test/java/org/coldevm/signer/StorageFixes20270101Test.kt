package org.coldevm.signer

import org.coldevm.signer.vault.EthKeys
import org.coldevm.signer.vault.WalletStore
import org.coldevm.signer.vault.recordChecksum
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** Storage hardening of 0.5.3. */
class StorageFixes20270101Test {
    @Test fun walletIdInUseIsNeverReused() {
        val ids = listOf("aaaaaaaa", "bbbbbbbb", "aaaaaaaa", "cccccccc").iterator()
        assertEquals("cccccccc", WalletStore.freshId({ ids.next() }) { it in setOf("aaaaaaaa", "bbbbbbbb") })
    }

    @Test fun checksumCoversEveryPartOfTheRecord() {
        val parts = listOf("0a0b0c0d", "73c5da0a", "keys")
        val sum = recordChecksum(*parts.toTypedArray())
        assertEquals(sum, recordChecksum(*parts.toTypedArray()))
        for (i in parts.indices) assertNotEquals(sum, recordChecksum(*parts.mapIndexed { j, p -> if (i == j) p.dropLast(1) + "f" else p }.toTypedArray()))
    }

    @Test fun damagedKeyRecordsAreRefused() {
        val good = EthKeys.derive(ByteArray(64) { it.toByte() }).serialize()
        assertEquals(good, EthKeys.deserialize(good).serialize())
        val (fp, nodes) = good.split(";"); val list = nodes.split(","); val (key, chain) = list[0].split(":")
        fun with(first: String) = "$fp;" + (listOf(first) + list.drop(1)).joinToString(",")
        assertEquals(good, with("$key:$chain"))
        for (bad in listOf("", fp, "$fp;" + list.drop(1).joinToString(","), with("${key.drop(2)}:$chain"), with("$key:${chain.dropLast(2)}"),
            with("05${key.drop(2)}:$chain"), with("02${"ff".repeat(32)}:$chain"), with("zz${key.drop(2)}:$chain")))
            assertTrue(bad.take(80), runCatching { EthKeys.deserialize(bad) }.isFailure)
    }
}
