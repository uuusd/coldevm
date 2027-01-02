package org.coldevm.signer.evm

import org.coldevm.signer.crypto.toHex
import java.math.BigDecimal
import java.math.BigInteger

enum class Risk { INFO, WARN, DANGER }

/** [key] fields decide what the transaction does and are shown on the first screen, not only in the details. */
class Field(val label: String, val value: String, val highlight: Boolean = false, val key: Boolean = false)

enum class RecipientStatus {
    /** One of this device's own accounts. */
    SELF,
    /** Signed a transfer to this exact address before. */
    KNOWN,
    /** First transfer to this address. */
    NEW,
    /** A lending / savings contract recognised by chain and address (see [Protocols]). */
    PROTOCOL,
}

/** One "what leaves the wallet" line at the top of the review screen. */
class Headline(
    val amount: String,
    val to: String,
    val status: RecipientStatus,
    val ownLabel: String? = null,
    val timesBefore: Int = 0,
    /** A red, unmissable reason the recipient looks wrong (look-alike address, token contract itself, …). */
    val alert: String? = null,
    /**
     * Set when amount and recipient are only arguments of a call to this contract, which is not known offline:
     * what really happens depends on its code, so the recipient must not be shown as verified.
     */
    val via: String? = null,
)

class TxSummary(
    /** Short name of what the transaction does, e.g. "Transfer USDT" or "Approve (approve)". */
    val action: String,
    val chainLabel: String,
    val headlines: List<Headline>,
    /** Non-payment effect shown in large type when there is no headline (approvals, contract calls). */
    val effect: String?,
    val fields: List<Field>,
    val warnings: List<Pair<Risk, String>>,
    val maxFee: String,
    /** How alarming the fee is on its own (also listed in [warnings]). */
    val feeRisk: Risk,
    val nonce: BigInteger,
    /** Recipients of transfers, remembered after signing to flag look-alike addresses later. */
    val recipients: List<Address>,
    /** Not red, but too consequential to sign on a glance (approvals, uncapped vault mints). */
    val extraAck: Boolean = false,
) {
    val keyFields: List<Field> get() = fields.filter { it.key }

    val worstRisk: Risk get() = warnings.maxOfOrNull { it.first } ?: Risk.INFO

    /** A red item needs an explicit "I understand" tick before the sign button works. */
    val needsAcknowledgement: Boolean get() = worstRisk == Risk.DANGER || extraAck
}

/**
 * Turns a decoded transaction into what the user must see before signing.
 *
 * @param own labels for every address this device controls (all wallets).
 * @param history how many transfers were signed to each address before, on this transaction's chain.
 * @param seen every address paid before on any chain (look-alike check only).
 */
class Describer(
    private val own: Map<Address, String>,
    private val history: Map<Address, Int>,
    private val seen: Set<Address> = history.keys,
    /** The account signing this transaction; funds credited to another own account are pointed out. */
    private val signer: Address? = null,
) {

    private var extraAck = false

    fun describe(tx: EvmTx): TxSummary {
        extraAck = false
        val chain = Chains.find(tx.chainId)
        val symbol = chain?.symbol ?: "native coin"
        val warnings = mutableListOf<Pair<Risk, String>>()
        val fields = mutableListOf<Field>()
        val headlines = mutableListOf<Headline>()
        val recipients = mutableListOf<Address>()
        var effect: String? = null
        val action: String

        if (chain == null) warnings += Risk.WARN to "Unknown chain ID ${tx.chainId}: the name and decimals of the native coin cannot be confirmed offline (shown with 18 decimals). Check the network selected in OKX."
        if (chain?.testnet == true) warnings += Risk.INFO to "Testnet transaction"
        if (tx.accessList.isNotEmpty()) warnings += Risk.WARN to "The transaction has an access list (${tx.accessList.size} address(es)), which a normal transfer does not need"
        val unitPrice = tx.maxFeePerGas ?: tx.gasPrice!!
        val fee = BigDecimal(tx.maxFeeWei, 18)
        val feeText = "${fee.stripTrailingZeros().toPlainString()} $symbol"
        // Legacy gas price and the EIP-1559 priority fee are really paid, so an inflated fee is a real loss.
        var feeRisk = Risk.INFO
        if (chain != null) {
            if (fee > chain.feeWarn.multiply(BigDecimal.TEN)) {
                feeRisk = Risk.DANGER
                warnings += Risk.DANGER to "Fee limit $feeText, far above the normal level (gas limit ${tx.gasLimit} × price ${gwei(unitPrice)} gwei). The online device may be compromised. Set the fee again in OKX/Rabby."
            } else if (fee > chain.feeWarn) {
                feeRisk = Risk.WARN
                warnings += Risk.WARN to "Fee limit $feeText, higher than usual; please check it"
            }
        } else if (unitPrice > GWEI.multiply(BigInteger.valueOf(5000))) {
            feeRisk = Risk.WARN
            warnings += Risk.WARN to "The gas price is abnormally high (${gwei(unitPrice)} gwei); check the fee"
        }
        if (chain?.l1DataFee == true) {
            warnings += Risk.INFO to "${chain.name} also charges an L1 data fee, which is not included in the fee limit below (the chain decides the amount, usually very small)"
        }
        if (chain == null && tx.gasLimit > BigInteger.valueOf(UNKNOWN_CHAIN_GAS_WARN)) {
            if (feeRisk == Risk.INFO) feeRisk = Risk.WARN
            warnings += Risk.WARN to "High gas limit on an unknown chain (${tx.gasLimit}); the fee limit is about $feeText, please check it"
        }
        if (tx.data.isEmpty() && tx.value.signum() > 0 && tx.maxFeeWei > tx.value && (chain == null || fee > chain.feeWarn.divide(BigDecimal.TEN))) {
            if (feeRisk == Risk.INFO) feeRisk = Risk.WARN
            warnings += Risk.WARN to "The fee limit ($feeText) is higher than the amount sent"
        }

        fun pay(amount: String, to: Address, via: Address? = null) {
            headlines += headline(amount, to, tx.chainId, via)
            // An argument of an unknown contract is not a payment this device made: it never enters the history.
            if (to !in own && via == null) recipients += to
        }

        /** Funds going into a recognised protocol contract: shown with its name, not added to the recipient history. */
        fun deposit(amount: String, p: ProtocolContract) {
            headlines += Headline(amount, p.address.checksummed, RecipientStatus.PROTOCOL, ownLabel = Protocols.label(p))
        }

        val to = tx.to
        val data = tx.data
        when {
            to == null -> {
                action = "Deploy contract"
                effect = "Deploy a new contract"
                warnings += Risk.DANGER to "This transaction deploys a contract (it has no recipient); normal users almost never need this"
                if (tx.value.signum() > 0) warnings += Risk.DANGER to "It also transfers ${amount(tx.value, 18)} $symbol to the new contract"
                fields += Field("Code size", "${data.size} bytes")
            }
            data.isEmpty() -> {
                action = "Transfer $symbol"
                // A plain transfer needs exactly 21000 gas. More means the recipient may run code: a contract's
                // receive/fallback or an account with EIP-7702 delegated code, which this device cannot see.
                val extraGas = tx.gasLimit > BigInteger.valueOf(PLAIN_TRANSFER_GAS)
                if (tx.value.signum() == 0 && to in own) {
                    effect = "Send 0 to yourself"
                    warnings += if (extraGas) Risk.WARN to "A 0-amount transaction to yourself, but its gas limit (${tx.gasLimit}) is higher than the 21000 needed to cancel a transaction: if this account has EIP-7702 delegated code, this transaction runs that code"
                    else Risk.INFO to "A 0-amount transaction to yourself, normally used to cancel or speed up an unconfirmed transaction (nonce ${tx.nonce})"
                } else {
                    if (extraGas) warnings += Risk.INFO to "The gas limit ${tx.gasLimit} is higher than the 21000 of a normal transfer: the recipient may be a contract or an account with EIP-7702 delegated code, whose code runs on the transfer; this cannot be confirmed offline"
                    pay("${amount(tx.value, 18)} $symbol", to)
                    if (tx.value.signum() == 0) warnings += Risk.WARN to "The amount is 0"
                }
            }
            else -> {
                val (h0, r0, w0) = Triple(headlines.size, recipients.size, warnings.size)
                val call = runCatching {
                    Protocols.find(tx.chainId, to)?.let { decodeProtocol(tx, it, symbol, warnings, fields, ::deposit) }
                        ?: decodeCall(tx, to, symbol, warnings, fields) { a, r, v -> pay(a, r, v) }
                }.getOrElse { e ->
                    // Nothing a half-finished decode produced may stay on screen: no "deposit into …" line with a
                    // green tick next to a call whose arguments turned out to be malformed.
                    fields.clear()
                    headlines.subList(h0, headlines.size).clear()
                    recipients.subList(r0, recipients.size).clear()
                    warnings.subList(w0, warnings.size).clear()
                    warnings += Risk.DANGER to "The contract call arguments are malformed (${e.message}) and cannot be decoded: this is blind signing"
                    null
                }
                if (call != null) {
                    action = call.first; effect = call.second
                } else {
                    action = "Contract call"
                    effect = "Contract call (cannot be decoded)"
                }
                if (call == null || call.third) {
                    fields += Field("Contract", to.checksummed, highlight = true)
                    fields += Field("Function selector", "0x" + data.copyOfRange(0, minOf(4, data.size)).toHex())
                    fields += Field("Call data", "${data.size} bytes")
                    if (tx.value.signum() > 0) pay("${amount(tx.value, 18)} $symbol", to)
                }
            }
        }

        // A recipient alert (look-alike address, token contract as recipient) is red like any other danger: it must
        // colour the summary and require the explicit acknowledgement, not only show as text under the address.
        headlines.mapNotNull { it.alert }.distinct().forEach { warnings += Risk.DANGER to it }

        fields += Field("Chain", chainLabel(tx.chainId))
        fields += Field("Nonce", tx.nonce.toString())
        fields += Field("Gas limit", tx.gasLimit.toString())
        if (tx.type == 2) {
            fields += Field("Max fee", "${gwei(tx.maxFeePerGas!!)} gwei")
            fields += Field("Priority fee", "${gwei(tx.maxPriorityFeePerGas!!)} gwei")
        } else {
            fields += Field("Gas price", "${gwei(tx.gasPrice!!)} gwei")
        }
        fields += Field("Transaction type", if (tx.type == 2) "EIP-1559" else "Legacy (EIP-155)")

        return TxSummary(
            action = action,
            chainLabel = chainLabel(tx.chainId),
            headlines = headlines,
            effect = effect,
            fields = fields,
            warnings = warnings,
            maxFee = feeText,
            feeRisk = feeRisk,
            nonce = tx.nonce,
            recipients = recipients,
            extraAck = extraAck,
        )
    }

    /**
     * Decodes the few calls a cold wallet should understand. Returns (action, effect, unknown) where unknown means
     * the call was not recognised (blind signing); throws on malformed arguments.
     */
    private fun decodeCall(
        tx: EvmTx, contract: Address, symbol: String,
        warnings: MutableList<Pair<Risk, String>>, fields: MutableList<Field>,
        pay: (String, Address, Address?) -> Unit,
    ): Triple<String, String?, Boolean> {
        val data = tx.data
        require(data.size >= 4) { "The call data is shorter than 4 bytes" }
        val sel = data.copyOfRange(0, 4).toHex()
        val args = Args(data)
        val token = Tokens.find(tx.chainId, contract)
        val tokenName = token?.symbol ?: "unknown token"
        fun tokenAmount(v: BigInteger) = if (token != null) "${amount(v, token.decimals)} ${token.symbol}" else "$v (raw amount, decimals unknown)"
        fun tokenFields() {
            fields += Field("Token contract", contract.checksummed + (token?.let { " (${it.symbol})" } ?: ""), highlight = token == null, key = true)
            if (token == null) warnings += Risk.WARN to "Unknown token contract: its name and decimals cannot be confirmed offline, and the amount is shown as a raw integer. A fake token can use any name."
        }
        val nativeWithCall = tx.value.signum() > 0
        // The call is read with a token standard's meaning that nothing offline confirms for this contract.
        var unverified = token == null

        val result: Triple<String, String?, Boolean> = when (sel) {
            SEL_TRANSFER -> {
                args.expect(2)
                val to = args.address(0); val v = args.uint(1)
                tokenFields()
                pay(tokenAmount(v), to, if (token == null) contract else null)
                // A listed token contract as recipient is already flagged by the headline alert.
                if (to == contract && token == null) warnings += Risk.DANGER to "The recipient is the token contract itself; tokens sent there can usually not be recovered"
                Triple("Transfer $tokenName", null, false)
            }
            SEL_APPROVE, SEL_INCREASE_ALLOWANCE -> {
                args.expect(2)
                val spender = args.address(0); val v = args.uint(1)
                tokenFields()
                val protocol = Protocols.find(tx.chainId, spender)
                fields += Field("Spender", spender.checksummed + (own[spender]?.let { " ($it)" } ?: protocol?.let { " (${Protocols.label(it)})" } ?: ""), highlight = true, key = true)
                val unlimited = v >= UNLIMITED
                // Finite but absurd: more than 10^12 whole tokens (or ≥ 2^96 raw units of an unknown token).
                val huge = !unlimited && v > (token?.let { BigInteger.TEN.pow(it.decimals + 12) } ?: HUGE_RAW)
                val amountText = if (unlimited) "unlimited" else tokenAmount(v)
                // On an unknown contract the second word may be an NFT id (ERC-721 approve): say so in the label.
                val amountLabel = when {
                    sel == SEL_APPROVE && token == null -> "Second argument (ERC-20 allowance or NFT ID)"
                    sel == SEL_APPROVE -> "Allowance"
                    else -> "Increase by"
                }
                // The ERC-20 formatting ("unlimited", decimals) applies only where the ERC-20 reading is confirmed.
                fields += Field(amountLabel, if (sel == SEL_APPROVE && token == null) v.toString() else amountText, highlight = true, key = true)
                // ERC-721 shares approve(address,uint256): there the second word is a token ID and revoking means
                // approving the zero address. Only a contract known offline to be ERC-20 gets the ERC-20 reading.
                if (sel == SEL_APPROVE && token == null && spender == Address.ZERO) {
                    warnings += Risk.WARN to "The spender is the zero address: on an NFT (ERC-721) contract this revokes the approval of NFT #$v; on an ERC-20 contract it approves the zero address. The contract type cannot be confirmed offline."
                    Triple("Revoke approval (approve zero address)", "Revoke the approval of NFT #$v (if this is an NFT contract)", false)
                } else if (sel == SEL_APPROVE && token == null && v.signum() == 0) {
                    warnings += Risk.DANGER to "approve(${spender.checksummed}, 0) on an unknown contract: on an ERC-20 contract this revokes an approval, but on an NFT (ERC-721) contract it lets the spender take NFT #0! The contract type cannot be confirmed offline. Do not sign this as a revocation."
                    Triple("Approve or revoke (approve)", "ERC-20: revoke approval / NFT: let the spender take NFT #0", false)
                } else if (sel == SEL_APPROVE && v.signum() == 0) {
                    Triple("Revoke approval", "Revoke the approval of ${spender.short()} for $tokenName", false)
                } else {
                    // Only meaningful under the ERC-20 reading, which is confirmed offline for listed tokens only.
                    fields += Field(if (token == null) "Allowance afterwards (if ERC-20)" else "Allowance afterwards",
                        if (sel == SEL_APPROVE) "$amountText (set directly, whatever the current allowance is)" else "current allowance + $amountText (the current allowance cannot be confirmed offline)", key = true)
                    // An approval lets the spender move funds later without another signature: never signed on a glance.
                    extraAck = true
                    if (sel == SEL_APPROVE && token == null)
                        warnings += Risk.DANGER to "The contract type cannot be confirmed offline: if this is an NFT (ERC-721) contract, this lets the spender take NFT #$v."
                    if (protocol != null && !unlimited && !huge) {
                        // Approving exactly the amount about to be deposited into a recognised protocol is routine.
                        warnings += Risk.WARN to "Allows ${Protocols.label(protocol)} to use your $tokenName ($amountText), usually the step before a deposit. The contract address was checked offline."
                    } else {
                        warnings += Risk.DANGER to "Allows ${spender.checksummed} to use your $tokenName ($amountText). The spender can then move these tokens without another signature from you. Approve only contracts you have verified."
                    }
                    if (unlimited) warnings += Risk.DANGER to "Unlimited approval: the spender can take the whole balance of this token (including what you receive later)" +
                        (protocol?.let { ". Even for ${it.name}, approve only the amount you deposit now" } ?: "")
                    else if (huge) warnings += Risk.DANGER to "The allowance is extremely large ($amountText), in effect unlimited" +
                        (protocol?.let { ". Even for ${it.name}, approve only the amount you deposit now" } ?: "")
                    if (sel == SEL_INCREASE_ALLOWANCE) warnings += Risk.WARN to "increaseAllowance adds to the current on-chain allowance: final allowance = current allowance + $amountText; the current allowance cannot be confirmed offline"
                    val target = protocol?.name ?: tokenName
                    Triple(if (sel == SEL_APPROVE) "Approve (approve)" else "Increase approval (increaseAllowance)", if (protocol != null) "Allow ${protocol.name} to use $tokenName: $amountText" else "Approve $target: $amountText", false)
                }
            }
            SEL_SET_APPROVAL_FOR_ALL -> {
                args.expect(2)
                val operator = args.address(0); val approved = args.bool(1)
                fields += Field("NFT contract", contract.checksummed, highlight = true, key = true)
                fields += Field("Operator", operator.checksummed, highlight = true, key = true)
                if (approved) {
                    warnings += Risk.DANGER to "setApprovalForAll: allows ${operator.checksummed} to take all your NFTs/assets in this contract. This is one of the most common phishing methods."
                    Triple("Approve everything (setApprovalForAll)", "Let the operator take all NFTs", false)
                } else {
                    Triple("Revoke full approval", "Revoke the full approval of ${operator.short()}", false)
                }
            }
            SEL_TRANSFER_FROM, SEL_SAFE_TRANSFER_FROM, SEL_SAFE_TRANSFER_FROM_DATA -> {
                if (sel == SEL_SAFE_TRANSFER_FROM_DATA) args.dynamicBytes(3) else args.expect(3)
                val from = args.address(0); val to = args.address(1); val v = args.uint(2)
                fields += Field("Contract", contract.checksummed + (token?.let { " (${it.symbol})" } ?: ""), highlight = true)
                fields += Field("From", from.checksummed + (own[from]?.let { " ($it)" } ?: ""))
                val isToken = token != null && sel == SEL_TRANSFER_FROM
                if (!isToken) unverified = true
                val what = if (isToken) tokenAmount(v) else "NFT #$v (or amount $v)"
                if (from in own) pay(what, to, if (isToken) null else contract) else {
                    fields += Field("To", to.checksummed, highlight = true)
                    fields += Field("Amount / ID", what)
                    warnings += Risk.WARN to "The sender is not an account of this wallet (a transfer that uses an approval someone gave you)"
                }
                if (!isToken) warnings += Risk.WARN to "Transfer of an NFT / unknown contract; the meaning of the ID or amount cannot be confirmed offline"
                if (sel == SEL_SAFE_TRANSFER_FROM_DATA) warnings += Risk.WARN to "Extra data is attached and passed to the receiving contract"
                Triple(if (isToken) "Transfer $tokenName (transferFrom)" else "NFT transfer", null, false)
            }
            else -> {
                warnings += Risk.DANGER to "Unknown contract call (function 0x$sel): what it does cannot be decoded offline, so this is blind signing. Sign only if you fully trust the DApp and the contract."
                Triple("Contract call", "Call contract ${contract.short()}", true)
            }
        }
        // Decoded but not verified: the arguments are shown, but every such branch is red and needs the tick.
        if (unverified && !result.third)
            warnings += Risk.DANGER to "The contract ${contract.checksummed} is not in the built-in list of verified contracts: the arguments decoded above by the standard interface are only a guess. The real effect depends on the contract code and cannot be confirmed offline."
        if (nativeWithCall && !result.third) {
            warnings += Risk.DANGER to "This call also transfers ${amount(tx.value, 18)} $symbol to the contract, which a normal token operation does not need"
            pay("${amount(tx.value, 18)} $symbol", contract, null)
        }
        return result
    }

    /**
     * Calls into a recognised lending / savings contract. Returns null for functions it does not decode (borrow,
     * liquidation, share transfers, …), which then go through [decodeCall] like any other contract call.
     * Every parameter that decides who receives funds or shares must be one of this device's accounts.
     */
    private fun decodeProtocol(
        tx: EvmTx, p: ProtocolContract, symbol: String,
        warnings: MutableList<Pair<Risk, String>>, fields: MutableList<Field>,
        deposit: (String, ProtocolContract) -> Unit,
    ): Triple<String, String?, Boolean>? {
        val data = tx.data
        require(data.size >= 4) { "The call data is shorter than 4 bytes" }
        val sel = data.copyOfRange(0, 4).toHex()
        val args = Args(data)
        val label = Protocols.label(p)
        var payable = false
        fun mustBeOwn(a: Address, role: String) {
            val mine = own[a]
            fields += Field(role, a.checksummed + (mine?.let { " ($it)" } ?: ""), highlight = mine == null, key = true)
            if (mine == null) warnings += Risk.DANGER to "The $role is not an account on this device: ${a.checksummed}. The funds or shares will belong to someone else!"
            else if (signer != null && a != signer) warnings += Risk.WARN to "The $role is another account on this device ($mine), not the account that signs"
        }
        fun assetAmount(asset: Address, v: BigInteger): String {
            val t = Tokens.find(tx.chainId, asset)
            // "all" has no number to compare, so the asset itself has to be read: name and contract on the first screen.
            if (v == MAX_UINT && t != null) {
                fields += Field("Asset contract", "${asset.checksummed} (${t.symbol})", key = true)
                return "all ${t.symbol}"
            }
            if (t == null) {
                fields += Field("Asset contract", asset.checksummed, highlight = true, key = true)
                warnings += Risk.WARN to "The asset ${asset.checksummed} is not in the built-in token list; the amount is shown as a raw integer"
                return if (v == MAX_UINT) "all of an unknown token" else "$v (raw amount)"
            }
            return "${amount(v, t.decimals)} ${t.symbol}"
        }
        fun units(v: BigInteger, decimals: Int, sym: String?) = "${if (v == MAX_UINT) "all" else amount(v, decimals)} ${sym ?: ""}".trim()
        // Aave V3's WrappedTokenGatewayV3 ignores this argument and always uses the pool fixed when it was deployed;
        // it is shown as what it is, an argument, and an unrecognised value is still treated as suspicious.
        fun poolMatches(pool: Address) {
            val target = Protocols.find(tx.chainId, pool)
            fields += Field("Lending pool in the call arguments (the gateway really uses the pool fixed at deployment)", pool.checksummed + (target?.let { " (${it.name})" } ?: ""), highlight = target == null, key = target == null)
            if (target?.kind != ProtocolKind.AAVE_POOL) warnings += Risk.DANGER to "The lending pool argument of the native coin gateway is the unknown address ${pool.checksummed}; a normal DApp would not do this"
        }
        fields += Field("Protocol contract", "${p.address.checksummed} ($label)")

        val result: Triple<String, String?, Boolean> = when (p.kind) {
            ProtocolKind.AAVE_POOL -> when (sel) {
                Protocols.AAVE_SUPPLY, Protocols.AAVE_DEPOSIT -> {
                    args.expect(4)
                    deposit(assetAmount(args.address(0), args.uint(1)), p)
                    mustBeOwn(args.address(2), "account credited with the deposit (onBehalfOf)")
                    Triple("Deposit into ${p.name}", null, false)
                }
                Protocols.AAVE_WITHDRAW -> {
                    args.expect(3)
                    val amt = assetAmount(args.address(0), args.uint(1))
                    mustBeOwn(args.address(2), "recipient of the withdrawal (to)")
                    Triple("Withdraw from ${p.name}", "Withdraw $amt from $label", false)
                }
                else -> return null
            }
            ProtocolKind.AAVE_GATEWAY -> when (sel) {
                Protocols.GATEWAY_DEPOSIT -> {
                    args.expect(3)
                    poolMatches(args.address(0))
                    mustBeOwn(args.address(1), "account credited with the deposit (onBehalfOf)")
                    payable = true
                    if (tx.value.signum() == 0) warnings += Risk.WARN to "The deposit amount is 0"
                    deposit("${amount(tx.value, 18)} $symbol", p)
                    Triple("Deposit $symbol (${p.name.removeSuffix(" native coin gateway")})", null, false)
                }
                Protocols.GATEWAY_WITHDRAW -> {
                    args.expect(3)
                    poolMatches(args.address(0))
                    val v = args.uint(1)
                    mustBeOwn(args.address(2), "recipient of the withdrawal (to)")
                    Triple("Withdraw $symbol", "Withdraw ${units(v, 18, symbol)} from $label", false)
                }
                else -> return null
            }
            ProtocolKind.VAULT -> when (sel) {
                Protocols.VAULT_DEPOSIT, Protocols.VAULT_DEPOSIT_REF, Protocols.VAULT_DEPOSIT_MIN_REF -> {
                    args.expect(when (sel) { Protocols.VAULT_DEPOSIT -> 2; Protocols.VAULT_DEPOSIT_REF -> 3; else -> 4 })
                    deposit(units(args.uint(0), p.assetDecimals, p.assetSymbol), p)
                    mustBeOwn(args.address(1), "account that receives the shares (receiver)")
                    if (sel == Protocols.VAULT_DEPOSIT_MIN_REF) fields += Field("Minimum shares", units(args.uint(2), p.shareDecimals, p.shareSymbol), key = true)
                    else warnings += Risk.INFO to "This deposit sets no minimum number of shares; the real number depends on the on-chain rate after signing"
                    Triple("Deposit into ${p.name}", null, false)
                }
                Protocols.VAULT_MINT, Protocols.VAULT_MINT_REF, Protocols.VAULT_MINT_MAX_REF -> {
                    args.expect(when (sel) { Protocols.VAULT_MINT -> 2; Protocols.VAULT_MINT_REF -> 3; else -> 4 })
                    val shares = units(args.uint(0), p.shareDecimals, p.shareSymbol)
                    val max = if (sel == Protocols.VAULT_MINT_MAX_REF) " (at most ${units(args.uint(2), p.assetDecimals, p.assetSymbol)})" else ""
                    deposit("the ${p.assetSymbol} needed for $shares$max", p)
                    if (sel != Protocols.VAULT_MINT_MAX_REF) extraAck = true
                    if (sel != Protocols.VAULT_MINT_MAX_REF) warnings += Risk.WARN to "mint sets no maximum for the assets paid: how much ${p.assetSymbol} is taken depends on the on-chain rate, limited only by your approval for this contract"
                    mustBeOwn(args.address(1), "account that receives the shares (receiver)")
                    Triple("Deposit into ${p.name}", null, false)
                }
                Protocols.VAULT_WITHDRAW, Protocols.VAULT_WITHDRAW_MAX -> {
                    args.expect(if (sel == Protocols.VAULT_WITHDRAW) 3 else 4)
                    val amt = units(args.uint(0), p.assetDecimals, p.assetSymbol)
                    if (sel == Protocols.VAULT_WITHDRAW_MAX) fields += Field("Maximum shares used (maxShares)", units(args.uint(3), p.shareDecimals, p.shareSymbol), highlight = true, key = true)
                    mustBeOwn(args.address(1), "recipient of the withdrawal (receiver)")
                    mustBeOwn(args.address(2), "owner of the shares (owner)")
                    Triple("Withdraw from ${p.name}", "Withdraw $amt from $label", false)
                }
                Protocols.VAULT_REDEEM, Protocols.VAULT_REDEEM_MIN -> {
                    args.expect(if (sel == Protocols.VAULT_REDEEM) 3 else 4)
                    val shares = units(args.uint(0), p.shareDecimals, p.shareSymbol)
                    mustBeOwn(args.address(1), "recipient of the withdrawal (receiver)")
                    mustBeOwn(args.address(2), "owner of the shares (owner)")
                    if (sel == Protocols.VAULT_REDEEM_MIN) fields += Field("Minimum returned", units(args.uint(3), p.assetDecimals, p.assetSymbol), key = true)
                    Triple("Redeem from ${p.name}", "Redeem $shares from $label (for ${p.assetSymbol})", false)
                }
                else -> return null
            }
            ProtocolKind.BENQI_MARKET -> when (sel) {
                Protocols.BENQI_MINT_NATIVE -> {
                    args.expect(0)
                    if (!p.native) throw IllegalArgumentException("mint() is only for the qiAVAX market")
                    payable = true
                    deposit("${amount(tx.value, 18)} $symbol", p)
                    Triple("Deposit into ${p.name}", null, false)
                }
                Protocols.BENQI_MINT -> {
                    args.expect(1)
                    if (p.native) throw IllegalArgumentException("The qiAVAX market needs mint()")
                    deposit(units(args.uint(0), p.assetDecimals, p.assetSymbol), p)
                    Triple("Deposit into ${p.name}", null, false)
                }
                Protocols.BENQI_REDEEM -> {
                    args.expect(1)
                    Triple("Redeem from ${p.name}", "Redeem ${units(args.uint(0), p.shareDecimals, p.shareSymbol)} from $label (for ${p.assetSymbol}, to this account)", false)
                }
                Protocols.BENQI_REDEEM_UNDERLYING -> {
                    args.expect(1)
                    Triple("Withdraw from ${p.name}", "Withdraw ${units(args.uint(0), p.assetDecimals, p.assetSymbol)} from $label (to this account)", false)
                }
                else -> return null
            }
        }
        if (tx.value.signum() > 0 && !payable) {
            warnings += Risk.DANGER to "This call also transfers ${amount(tx.value, 18)} $symbol to the contract, which this operation does not need"
            deposit("${amount(tx.value, 18)} $symbol", p)
        }
        return result
    }

    private fun headline(amount: String, to: Address, chainId: Long, via: Address?): Headline {
        val viaText = via?.checksummed
        own[to]?.let { return Headline(amount, to.checksummed, RecipientStatus.SELF, ownLabel = it, via = viaText) }
        val count = history[to] ?: 0
        val alert = when {
            to == Address.ZERO -> "The recipient is the zero address: assets sent there are destroyed and cannot be recovered"
            Tokens.find(chainId, to) != null -> "The recipient is the token contract itself; assets sent there can usually not be recovered"
            // Look-alikes of own accounts are checked even for a known recipient: an address poisoned and paid
            // once must not turn green.
            else -> lookAlike(to, ownOnly = count > 0)?.let { "Possible address poisoning: same start and end as ${it.second} ${it.first.checksummed}, but not the same address!" }
        }
        return Headline(amount, to.checksummed, if (count > 0) RecipientStatus.KNOWN else RecipientStatus.NEW, timesBefore = count, alert = alert, via = viaText)
    }

    /** An own or previously paid address with the same first and last hex digits as [a], but different. */
    private fun lookAlike(a: Address, ownOnly: Boolean): Pair<Address, String>? {
        val hex = a.checksummed.lowercase()
        fun similar(b: Address) = b != a && b.checksummed.lowercase().let { it.substring(2, 2 + EDGE) == hex.substring(2, 2 + EDGE) && it.takeLast(EDGE) == hex.takeLast(EDGE) }
        own.keys.firstOrNull(::similar)?.let { return it to "the account on this device (${own[it]})" }
        if (ownOnly) return null
        seen.firstOrNull(::similar)?.let { return it to "the address you sent to before" }
        return null
    }

    /** ABI-encoded static arguments after the 4-byte selector, validated strictly. */
    private class Args(private val data: ByteArray) {
        private val words = (data.size - 4) / 32

        fun expect(n: Int) = require(data.size == 4 + 32 * n) { "The arguments should be ${32 * n} bytes, but are ${data.size - 4}" }
        fun atLeast(n: Int) = require((data.size - 4) % 32 == 0 && words >= n) { "Wrong argument length" }

        /**
         * Strict ABI layout of a call whose last argument (index [i]) is `bytes`: the offset points right after the
         * static head, the length fits, padding is zero and nothing follows.
         */
        fun dynamicBytes(i: Int) {
            atLeast(i + 2)
            val offset = uint(i)
            require(offset == BigInteger.valueOf(32L * (i + 1))) { "Abnormal offset of a dynamic argument" }
            val len = uint(i + 1)
            require(len <= BigInteger.valueOf((data.size - 4 - 32L * (i + 2)))) { "The length of a dynamic argument exceeds the data" }
            val padded = (len.toInt() + 31) / 32 * 32
            require(data.size == 4 + 32 * (i + 2) + padded) { "Extra data after a dynamic argument" }
            val end = 4 + 32 * (i + 2) + len.toInt()
            require((end until data.size).all { data[it] == 0.toByte() }) { "The padding of a dynamic argument is not 0" }
        }

        private fun word(i: Int) = data.copyOfRange(4 + 32 * i, 4 + 32 * i + 32)

        fun address(i: Int): Address {
            val w = word(i)
            require((0 until 12).all { w[it] == 0.toByte() }) { "The high bytes of an address argument are not 0" }
            return Address(w.copyOfRange(12, 32))
        }

        fun uint(i: Int): BigInteger = BigInteger(1, word(i))

        fun bool(i: Int): Boolean = when (uint(i)) {
            BigInteger.ZERO -> false
            BigInteger.ONE -> true
            else -> throw IllegalArgumentException("A boolean argument is not 0/1")
        }
    }

    companion object {
        const val SEL_TRANSFER = "a9059cbb"
        const val SEL_APPROVE = "095ea7b3"
        const val SEL_INCREASE_ALLOWANCE = "39509351"
        const val SEL_SET_APPROVAL_FOR_ALL = "a22cb465"
        const val SEL_TRANSFER_FROM = "23b872dd"
        const val SEL_SAFE_TRANSFER_FROM = "42842e0e"
        const val SEL_SAFE_TRANSFER_FROM_DATA = "b88d4fde"

        /** Gas used by a plain native transfer to an account without code. */
        private const val PLAIN_TRANSFER_GAS = 21_000L

        /** On an unknown chain a gas limit above this is pointed out (the fee check there only sees the price). */
        private const val UNKNOWN_CHAIN_GAS_WARN = 3_000_000L

        /** Number of leading and trailing hex digits compared for look-alike addresses. */
        private const val EDGE = 3

        private val GWEI = BigInteger.TEN.pow(9)

        private val MAX_UINT = BigInteger.ONE.shiftLeft(256).subtract(BigInteger.ONE)

        /** Treat ≥ 2^128 as "unlimited": real approvals of finite amounts never come near it. */
        private val UNLIMITED = BigInteger.ONE.shiftLeft(128)

        /** Approvals of an unknown token at or above this many raw units are treated as effectively unlimited. */
        private val HUGE_RAW = BigInteger.ONE.shiftLeft(96).subtract(BigInteger.ONE)

        fun amount(v: BigInteger, decimals: Int): String =
            BigDecimal(v, decimals).stripTrailingZeros().toPlainString()

        fun gwei(v: BigInteger): String = BigDecimal(v, 9).stripTrailingZeros().toPlainString()

        fun chainLabel(id: Long): String = Chains.find(id)?.let { "${it.name} (chainId $id)" } ?: "unknown chain (chainId $id)"

        private fun Address.short() = checksummed.let { "${it.take(6)}…${it.takeLast(4)}" }
    }
}
