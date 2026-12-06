package org.coldevm.signer.evm

/**
 * Addresses this device signed transfers to, per chain. The same address can be controlled by different parties on
 * different chains (counterfactual contracts, chain-specific deployments), so a recipient is "known" only on the
 * chain it was paid on. [everywhere] (all chains plus entries saved before chains were recorded) still feeds the
 * look-alike check.
 */
class RecipientHistory(
    private val counts: Map<Long, Map<Address, Int>> = emptyMap(),
    private val legacy: Set<Address> = emptySet(),
) {
    fun onChain(chainId: Long): Map<Address, Int> = counts[chainId] ?: emptyMap()

    val everywhere: Set<Address> get() = counts.values.flatMap { it.keys }.toSet() + legacy

    companion object {
        val EMPTY = RecipientHistory()

        fun of(chainId: Long, counts: Map<Address, Int>) = RecipientHistory(mapOf(chainId to counts))
    }
}
