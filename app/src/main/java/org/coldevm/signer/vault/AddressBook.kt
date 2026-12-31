package org.coldevm.signer.vault

import android.content.Context
import org.coldevm.signer.evm.Address
import org.coldevm.signer.evm.RecipientHistory

/**
 * Addresses this device has signed transfers to, with a count per chain ("<chainId>:<address>" keys). Used to tell a
 * first-time recipient from a known one and to flag look-alike (address-poisoning) recipients. Public data only.
 * Entries saved before 0.4.2 have no chain: they only feed the look-alike check.
 */
class AddressBook(context: Context) {
    private val prefs = context.getSharedPreferences("recipients", Context.MODE_PRIVATE)

    fun history(): RecipientHistory {
        val counts = mutableMapOf<Long, MutableMap<Address, Int>>()
        val legacy = mutableSetOf<Address>()
        prefs.all.forEach { (k, v) ->
            val n = v as? Int ?: return@forEach
            val i = k.indexOf(':')
            if (i < 0) { Address.parse(k)?.let { legacy += it }; return@forEach }
            val chain = k.substring(0, i).toLongOrNull() ?: return@forEach
            val a = Address.parse(k.substring(i + 1)) ?: return@forEach
            counts.getOrPut(chain) { mutableMapOf() }[a] = n
        }
        return RecipientHistory(counts, legacy)
    }

    /** Records the recipients of a signed transaction. Returns false when the write did not reach the disk. */
    fun remember(chainId: Long, recipients: List<Address>): Boolean {
        if (recipients.isEmpty()) return true
        return prefs.saved {
            recipients.distinct().forEach { a ->
                val key = "$chainId:${a.checksummed.lowercase()}"
                putInt(key, prefs.getInt(key, 0) + 1)
            }
        }
    }

    /** False when the records could not be cleared; they are then still shown. */
    fun clear(): Boolean = prefs.saved { clear() }

    val size: Int get() = prefs.all.size
}
