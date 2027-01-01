package org.coldevm.signer.evm

import java.math.BigInteger

/** An unsigned EVM transaction, decoded from exactly the bytes that will be hashed and signed. */
class EvmTx(
    /** 0 = legacy (EIP-155), 2 = EIP-1559. */
    val type: Int,
    val chainId: Long,
    val nonce: BigInteger,
    val gasLimit: BigInteger,
    /** Legacy gas price; null for EIP-1559. */
    val gasPrice: BigInteger?,
    val maxFeePerGas: BigInteger?,
    val maxPriorityFeePerGas: BigInteger?,
    /** Null means contract creation. */
    val to: Address?,
    val value: BigInteger,
    val data: ByteArray,
    /** Access list entries: address and the number of storage keys. */
    val accessList: List<Pair<Address, Int>>,
) {
    /** The most the sender can pay in fees, in wei. */
    val maxFeeWei: BigInteger get() = gasLimit.multiply(maxFeePerGas ?: gasPrice!!)

    companion object {
        /** Data types of a Keystone eth-sign-request. */
        const val DATA_LEGACY = 1
        const val DATA_TYPED_DATA = 2
        const val DATA_PERSONAL_MESSAGE = 3
        const val DATA_TYPED_TRANSACTION = 4

        /** Chain ids above this cannot be represented exactly by many wallets (JavaScript numbers). */
        private val MAX_CHAIN_ID = BigInteger.valueOf(1L shl 53)

        fun parse(dataType: Int, data: ByteArray): EvmTx = when (dataType) {
            DATA_LEGACY -> parseLegacy(data)
            DATA_TYPED_TRANSACTION -> {
                require(data.isNotEmpty()) { "The transaction data is empty" }
                when (val t = data[0].toInt() and 0xff) {
                    0x02 -> parse1559(data)
                    0x04 -> throw UnsupportedTx("This is an EIP-7702 authorization transaction (it delegates your account to a contract, which can be used to take all assets). This wallet always refuses to sign it.")
                    0x01 -> throw UnsupportedTx("EIP-2930 (type 1) transactions are not supported")
                    0x03 -> throw UnsupportedTx("Blob (type 3) transactions are not supported")
                    else -> throw UnsupportedTx("Unknown transaction type 0x%02x".format(t))
                }
            }
            DATA_TYPED_DATA, DATA_PERSONAL_MESSAGE -> throw UnsupportedTx("This is a message signing request (${if (dataType == DATA_TYPED_DATA) "EIP-712 typed data" else "personal_sign"}). This version signs only transactions. Refused.")
            else -> throw UnsupportedTx("Unknown sign data type $dataType")
        }

        private fun parseLegacy(data: ByteArray): EvmTx {
            val items = Rlp.decode(data).list("the transaction")
            if (items.size == 6) throw UnsupportedTx("Legacy transaction without a chain ID (no EIP-155 replay protection: it could be replayed on any chain). Refusing to sign")
            require(items.size == 9) { "A legacy transaction should have 9 fields, but has ${items.size}" }
            require(items[7].uint("r").signum() == 0 && items[8].uint("s").signum() == 0) { "The last two fields of an unsigned EIP-155 transaction must be 0" }
            return EvmTx(
                type = 0,
                chainId = chainId(items[6]),
                nonce = items[0].uint("nonce"),
                gasPrice = items[1].uint("gasPrice"),
                gasLimit = items[2].uint("gasLimit"),
                maxFeePerGas = null, maxPriorityFeePerGas = null,
                to = to(items[3]),
                value = items[4].uint("value"),
                data = items[5].bytes("data"),
                accessList = emptyList(),
            )
        }

        private fun parse1559(data: ByteArray): EvmTx {
            val items = Rlp.decode(data, 1).list("the transaction")
            require(items.size == 9) { "An EIP-1559 transaction should have 9 fields, but has ${items.size}" }
            val maxPriority = items[2].uint("maxPriorityFeePerGas")
            val maxFee = items[3].uint("maxFeePerGas")
            require(maxPriority <= maxFee) { "maxPriorityFeePerGas is greater than maxFeePerGas (invalid transaction)" }
            return EvmTx(
                type = 2,
                chainId = chainId(items[0]),
                nonce = items[1].uint("nonce"),
                maxPriorityFeePerGas = maxPriority,
                maxFeePerGas = maxFee,
                gasPrice = null,
                gasLimit = items[4].uint("gasLimit"),
                to = to(items[5]),
                value = items[6].uint("value"),
                data = items[7].bytes("data"),
                accessList = items[8].list("accessList").map { e ->
                    val pair = e.list("accessList entry")
                    require(pair.size == 2) { "Malformed accessList entry" }
                    val keys = pair[1].list("storageKeys")
                    keys.forEach { require(it.bytes("storageKey").size == 32) { "A storageKey should be 32 bytes" } }
                    Address(pair[0].bytes("accessList address").also { require(it.size == 20) { "An accessList address should be 20 bytes" } }) to keys.size
                },
            )
        }

        private fun chainId(item: Rlp): Long {
            val v = item.uint("chainId")
            require(v.signum() > 0 && v < MAX_CHAIN_ID) { "Invalid chain ID: $v" }
            return v.toLong()
        }

        private fun to(item: Rlp): Address? {
            val b = item.bytes("to")
            if (b.isEmpty()) return null
            require(b.size == 20) { "The recipient address should be 20 bytes" }
            return Address(b)
        }
    }
}

/** A well-formed request this wallet refuses on principle (as opposed to malformed data). */
class UnsupportedTx(message: String) : Exception(message)
