package org.coldevm.signer

import org.bouncycastle.crypto.digests.SHA512Digest
import org.bouncycastle.crypto.generators.PKCS5S2ParametersGenerator
import org.bouncycastle.crypto.params.KeyParameter
import org.coldevm.signer.crypto.Bip39
import org.coldevm.signer.crypto.SecretHmac
import org.coldevm.signer.crypto.toHex
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.text.Normalizer
import java.util.Random
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/** Security review of 2026-12-16: clearable HMAC / PBKDF2. */
class AuditFixes20261216Test {
    private val rnd = Random(20261216)
    private fun bytes(n: Int) = ByteArray(n).also { rnd.nextBytes(it) }

    @Test fun hmacMatchesJce() {
        // Key lengths around the SHA-512 block size (128), where HMAC hashes the key first.
        for (len in listOf(1, 12, 32, 64, 127, 128, 129, 300)) {
            val key = bytes(len)
            val data = bytes(rnd.nextInt(200))
            val jce = Mac.getInstance("HmacSHA512").run { init(SecretKeySpec(key, "HmacSHA512")); doFinal(data) }
            assertEquals("key length $len", jce.toHex(), SecretHmac.sha512(key, data).toHex())
        }
    }

    @Test fun keyArgumentIsNotModified() {
        val key = bytes(64)
        val copy = key.copyOf()
        SecretHmac.sha512(key, bytes(10))
        SecretHmac.pbkdf2Sha512(key, bytes(10), 3)
        assertArrayEquals(copy, key)
    }

    @Test fun pbkdf2MatchesBouncyCastle() {
        val passphrases = listOf("", "TREZOR", "pässwörd", "\u5bc6\u7801 with spaces", "x".repeat(1024))
        for (pass in passphrases) {
            for (words in listOf(ABANDON, List(24) { "zoo" })) {
                val mnemonic = Normalizer.normalize(words.joinToString(" "), Normalizer.Form.NFKD).toByteArray()
                val salt = Normalizer.normalize("mnemonic$pass", Normalizer.Form.NFKD).toByteArray()
                val ref = PKCS5S2ParametersGenerator(SHA512Digest()).run {
                    init(mnemonic, salt, 2048)
                    (generateDerivedParameters(512) as KeyParameter).key
                }
                assertEquals(pass.take(10), ref.toHex(), Bip39.toSeed(words, pass).toHex())
            }
        }
    }

    @Test fun validateStillWorks() {
        assertNull(bip39.validate(ABANDON))
        assertTrue(bip39.validate(List(12) { "abandon" }) != null)
        assertEquals(24, bip39.generate().size)
    }
}
