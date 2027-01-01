package org.coldevm.signer.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.sparrowwallet.hummingbird.UR
import org.coldevm.signer.evm.Headline
import org.coldevm.signer.evm.RecipientStatus
import org.coldevm.signer.evm.Risk
import org.coldevm.signer.evm.TxSummary
import org.coldevm.signer.vault.Review
import kotlinx.coroutines.launch

private val SmallSize = 12.sp
private val AddressSize = 13.sp

/**
 * Compact review: network, what leaves the wallet, to whom, and every warning on one screen; the raw fields are one
 * tap away (opened automatically when something is red). Sign and reject stay fixed at the bottom; signing needs every
 * recipient and key value to have been on the screen (see [MustSee]).
 */
@Composable
fun ReviewScreen(review: Review, walletName: String, onReject: () -> Unit, onSign: () -> Unit) {
    var acknowledged by remember { mutableStateOf(false) }
    val mustSee = remember { MustSee() }
    val s = review.summary
    var details by remember { mutableStateOf(s.worstRisk == Risk.DANGER) }

    Page(
        "Review transaction",
        onReject,
        bottomBar = { SignBar(mustSee, s.worstRisk, s.needsAcknowledgement, acknowledged, { acknowledged = it }, onReject, onSign) },
    ) {
        InfoCard {
            Label("Network")
            Text(s.chainLabel, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
        }
        // Warnings first: below a long summary they would start off screen.
        RiskLines(s)
        SummaryCard(s, mustSee)
        Small("$walletName · ${review.account.label} · ${s.action} · nonce ${s.nonce}")
        review.origin?.let { Small("Request origin (declared by the online device, not trustworthy): ${visible(it)}") }

        TextButton(onClick = { details = !details }, modifier = Modifier.padding(0.dp)) {
            Text(if (details) "Hide details ▲" else "Show all details ▼", fontSize = 13.sp)
        }
        if (details) Details(review)
    }
}

@Composable
private fun Small(text: String) {
    Text(text, fontSize = SmallSize, color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.65f))
}

/** Fixed bottom bar: the acknowledgement (when needed) and side-by-side reject / sign buttons. */
@Composable
private fun ColumnScope.SignBar(
    mustSee: MustSee, risk: Risk, needsAck: Boolean, acknowledged: Boolean, onAck: (Boolean) -> Unit,
    onReject: () -> Unit, onSign: () -> Unit,
) {
    val scope = rememberCoroutineScope()
    HorizontalDivider()
    Column(Modifier.fillMaxWidth().background(MaterialTheme.colorScheme.background).padding(horizontal = 16.dp, vertical = 8.dp)) {
        if (needsAck) {
            Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.clickable { onAck(!acknowledged) }) {
                Checkbox(checked = acknowledged, onCheckedChange = onAck)
                Text("I have checked this and understand the warnings above", color = DangerColor, fontSize = 13.sp)
            }
        }
        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            OutlinedButton(onClick = onReject, modifier = Modifier.weight(1f)) { Text("Reject") }
            if (mustSee.left > 0) Button(onClick = { scope.launch { mustSee.showNext() } }, modifier = Modifier.weight(2f)) { Text("${mustSee.left} not seen yet, tap to view") }
            else Button(
                onClick = onSign,
                enabled = !needsAck || acknowledged,
                colors = if (risk == Risk.DANGER) ButtonDefaults.buttonColors(containerColor = DangerColor) else ButtonDefaults.buttonColors(),
                modifier = Modifier.weight(2f),
            ) { Text("Authenticate and sign") }
        }
    }
}

/** The few facts that matter most, in large type: amount, recipient and what we know about the recipient. */
@Composable
private fun SummaryCard(s: TxSummary, mustSee: MustSee) {
    val color = when (s.worstRisk) { Risk.DANGER -> DangerColor; Risk.WARN -> WarnColor; Risk.INFO -> Green }
    InfoCard(color = color.copy(alpha = 0.12f)) {
        if (s.headlines.isEmpty()) {
            Text(s.effect ?: s.action, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold,
                color = if (s.worstRisk == Risk.DANGER) DangerColor else MaterialTheme.colorScheme.onSurface)
            if (s.effect != null) Small(s.action)
        } else {
            s.effect?.let { Text(it, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold) }
            s.headlines.forEachIndexed { i, h -> if (i > 0) HorizontalDivider(); Payment(h, i, mustSee) }
        }
        // Spender, allowance, beneficiaries and limits decide the effect: on the first screen, never only in details.
        s.keyFields.forEachIndexed { i, f ->
            Label(f.label)
            Mono(f.value, f.highlight, fontSize = SmallSize, modifier = mustSee.mark("field $i"))
        }
        HorizontalDivider()
        val feeColor = when (s.feeRisk) { Risk.DANGER -> DangerColor; Risk.WARN -> WarnColor; Risk.INFO -> MaterialTheme.colorScheme.onSurface }
        Text("Maximum execution fee ${s.maxFee}", color = feeColor, fontWeight = if (s.feeRisk == Risk.INFO) FontWeight.Normal else FontWeight.Bold, fontSize = 15.sp)
    }
}

@Composable
private fun Payment(h: Headline, index: Int, mustSee: MustSee) {
    if (h.via != null) {
        Text("Amount in the call arguments ${h.amount}", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
        Small("Effect on assets unknown: it depends on the code of an unknown contract")
    } else Text("Send ${h.amount}", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
    Label(when { h.via != null -> "Recipient in the call arguments"; h.status == RecipientStatus.PROTOCOL -> "Deposit into contract"; else -> "Recipient address" })
    Mono(h.to, highlight = h.alert == null && h.via == null, fontSize = AddressSize, modifier = mustSee.mark("to $index"))
    if (h.via != null) {
        Label("Through an unknown contract")
        Mono(h.via, fontSize = SmallSize, modifier = mustSee.mark("via $index"))
    }
    when {
        h.alert != null -> Text(h.alert, color = DangerColor, fontWeight = FontWeight.Bold, fontSize = 13.sp)
        h.via != null -> Status("The recipient and amount are only arguments of a call to this unknown contract. The real effect depends on the contract code and cannot be confirmed offline" +
            (if (h.status == RecipientStatus.SELF) " (the address in the arguments is account ${h.ownLabel} on this device)" else ""), WarnColor)
        h.status == RecipientStatus.SELF -> Status("✓ An account on this device (${h.ownLabel})", Green)
        h.status == RecipientStatus.PROTOCOL -> Status("✓ Deposit into a known protocol contract: ${h.ownLabel} (address checked offline)", Green)
        h.status == RecipientStatus.KNOWN -> Status("✓ This device signed ${h.timesBefore} transfer(s) to this address on this chain before (signed does not mean received). Still check the complete address", Green)
        else -> Status("This device never signed a transfer to this address: check the complete address character by character, not only its start and end", WarnColor)
    }
}

@Composable
private fun Status(text: String, color: Color) {
    Text(text, color = color, fontSize = 13.sp)
}

/** Every warning, one short line each. The details are collapsed by default, so nothing important may live only there. */
@Composable
private fun RiskLines(s: TxSummary) {
    if (s.warnings.isEmpty()) return
    InfoCard {
        s.warnings.sortedByDescending { it.first }.forEach { (r, text) ->
            val (prefix, c) = when (r) { Risk.DANGER -> "⛔ " to DangerColor; Risk.WARN -> "⚠ " to WarnColor; Risk.INFO -> "ℹ " to Green }
            Text(formatAddresses(prefix + text, c), color = c, fontSize = 13.sp)
        }
    }
}

@Composable
private fun Details(review: Review) {
    InfoCard {
        Label("Signing account · ${review.account.path}")
        Mono(review.account.address.checksummed, fontSize = SmallSize)
    }
    InfoCard {
        review.summary.fields.forEach { f ->
            Label(f.label)
            Mono(f.value, f.highlight, fontSize = SmallSize)
        }
    }
}

/** Control and invisible formatting characters are made visible so a declared origin cannot disguise itself. */
private fun visible(text: String): String = buildString {
    for (ch in text.take(200)) {
        if (ch.isISOControl() || Character.getType(ch) == Character.FORMAT.toInt()) append("\\u%04x".format(ch.code)) else append(ch)
    }
}

@Composable
fun SignatureScreen(ur: UR, onDone: () -> Unit) {
    Page("Signed") {
        Text("In OKX Wallet tap “Get signature / Scan”, scan the QR code below, and OKX broadcasts the transaction.")
        AnimatedUrQr(ur)
        Button(onClick = onDone, modifier = Modifier.fillMaxWidth()) { Text("Done") }
    }
}
