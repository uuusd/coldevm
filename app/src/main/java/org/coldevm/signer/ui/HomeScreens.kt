package org.coldevm.signer.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.ui.draw.clip
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.coldevm.signer.BuildConfig
import org.coldevm.signer.vault.Account
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.material3.Button
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.LaunchedEffect
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import com.sparrowwallet.hummingbird.UR
import org.coldevm.signer.crypto.toHex
import org.coldevm.signer.evm.Risk
import org.coldevm.signer.ur.KeystoneUr
import org.coldevm.signer.vault.Scheme
import org.coldevm.signer.vault.DamagedRecord
import org.coldevm.signer.vault.Wallet

enum class Tab(val label: String) { WALLETS("Wallets"), SCAN("Scan"), SETTINGS("Settings") }

/** Bottom navigation, as in AirGap Vault: wallets, scan, settings. */
@Composable
fun TabBar(selected: Tab, onSelect: (Tab) -> Unit) {
    NavigationBar(containerColor = MaterialTheme.colorScheme.surfaceVariant) {
        Tab.entries.forEach { t ->
            val icon = when (t) { Tab.WALLETS -> ColdIcons.Wallet; Tab.SCAN -> ColdIcons.Scan; Tab.SETTINGS -> ColdIcons.Settings }
            NavigationBarItem(
                selected = t == selected,
                onClick = { onSelect(t) },
                icon = { Icon(icon, contentDescription = null) },
                label = { Text(t.label) },
            )
        }
    }
}

@Composable
fun WalletsTab(wallets: List<Wallet>, damaged: List<DamagedRecord>, onOpen: (Wallet) -> Unit, onAdd: () -> Unit, onDamaged: () -> Unit) {
    Page("Wallets", bottomInset = false, actions = {
        IconButton(onClick = onAdd) { Icon(ColdIcons.Add, contentDescription = "Add wallet") }
    }) {
        if (damaged.isNotEmpty()) {
            Banner(Risk.DANGER, "The local record of ${damaged.size} wallet(s) is damaged or incomplete. Its addresses are no longer shown, so that nothing is received at a wrong address. No data was deleted. First import the wallet again with its recovery words and check the address of account 1, then remove the damaged record.")
            OutlinedButton(onClick = onDamaged, modifier = Modifier.fillMaxWidth()) { Text("Remove damaged records") }
        }
        wallets.forEach { w ->
            ListCard {
                ListRow(
                    title = w.name,
                    subtitle = "EVM · ${shortAddress(w.accounts[0].address.checksummed)} · ${w.fingerprint.toHex()}",
                    onClick = { onOpen(w) },
                ) { WalletAvatar(w.name, w.fingerprint) }
            }
        }
        OutlinedButton(onClick = onAdd, modifier = Modifier.fillMaxWidth()) {
            Icon(ColdIcons.Add, contentDescription = null, modifier = Modifier.size(18.dp))
            Text("Add wallet", modifier = Modifier.padding(start = 6.dp))
        }
        Label("The wallet for signing is chosen by the master fingerprint in the request; you do not need to switch first.")
    }
}

@Composable
fun DamagedScreen(records: List<DamagedRecord>, onBack: () -> Unit, onRemove: (DamagedRecord) -> Unit) {
    Page("Damaged records", onBack) {
        Banner(Risk.DANGER, "Removing a record permanently erases its encrypted seed from this device; only the recovery words can restore it. First import the wallet again with its recovery words (and BIP39 passphrase, if any) and check the address of account 1.")
        records.forEach { r ->
            key(r.id) {
                var confirm by remember { mutableStateOf("") }
                InfoCard {
                    Text(r.name, fontWeight = FontWeight.SemiBold)
                    Label("Record ID ${r.id}")
                    Label("Type DELETE to confirm. If the seed can still be decrypted, you must authenticate.")
                    OutlinedTextField(confirm, { confirm = it }, singleLine = true, modifier = Modifier.fillMaxWidth())
                    OutlinedButton(onClick = { onRemove(r) }, enabled = isDeleteWord(confirm), modifier = Modifier.fillMaxWidth()) { Text("Remove this record") }
                }
            }
        }
    }
}

private fun isDeleteWord(s: String) = s.trim().let { it == "DELETE" }

@Composable
fun ScanTab(onScanned: (UR) -> Unit, onError: (String) -> Unit) {
    Page("Scan a signing request", bottomInset = false) {
        Label("Scan the animated QR code shown by OKX Wallet")
        UrScanner(onResult = onScanned, onError = onError)
    }
}

@Composable
fun SettingsTab(wallets: List<Wallet>, addressBookSize: Int, onClearAddressBook: () -> Unit) {
    Page("Settings", bottomInset = false) {
        Label("Recipient history")
        InfoCard {
            Text("$addressBookSize recipient address(es) remembered")
            Label("For every transfer you sign, the recipient address and the number of signatures are remembered (only these; signed but never broadcast transfers count too). Later reviews show “never signed” or “signed N times”, and warn in red about an address with the same start and end but a different middle (address poisoning).")
        }
        OutlinedButton(onClick = onClearAddressBook, enabled = addressBookSize > 0, modifier = Modifier.fillMaxWidth()) { Text("Clear history") }

        Label("About")
        InfoCard {
            Text("ColdEVM ${BuildConfig.VERSION_NAME}", fontWeight = FontWeight.SemiBold)
            Label("${wallets.size} wallet(s) · no network permission · signs transactions only, no messages")
            ProtectionSummary(wallets)
            Label("Name, unlock method and deletion of a wallet are behind the gear at the top right of its page.")
        }
    }
}

/** How the seeds on this device are really protected, as the Keystore reports it for each wallet. */
@Composable
private fun ProtectionSummary(wallets: List<Wallet>) {
    if (wallets.isEmpty()) return
    val levels = remember(wallets.map { it.id }) { wallets.map { it.seedStore.protection() } }
    val counts = levels.groupingBy { it }.eachCount()
    Label("Seed encryption: " + counts.entries.joinToString(", ") { (p, n) -> if (wallets.size == 1) p.label else "${p.label} ×$n" })
    if (levels.any { !it.hardware }) Text("The seed of at least one wallet has no confirmed hardware protection; see the wallet page.", color = DangerColor, fontSize = 13.sp, fontWeight = FontWeight.Bold)
}

@Composable
fun WalletScreen(
    wallet: Wallet,
    onBack: () -> Unit,
    onConnect: (ConnectTarget) -> Unit,
    onAccount: (Account) -> Unit,
    onSettings: () -> Unit,
) {
    Page(wallet.name, onBack, actions = {
        IconButton(onClick = onSettings) { Icon(ColdIcons.Settings, contentDescription = "Wallet settings") }
    }) {
        InfoCard {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(14.dp)) {
                WalletAvatar(wallet.name, wallet.fingerprint, 56.dp)
                Column {
                    Text(wallet.name, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                    Label("Master fingerprint ${wallet.fingerprint.toHex()}")
                    Label(if (wallet.pinOnly) "Screen lock only" else "Biometrics or screen lock")
                    val protection = remember(wallet.id) { wallet.seedStore.protection() }
                    if (protection.hardware) Label(protection.label)
                    else Text(protection.label, color = DangerColor, fontSize = 13.sp, fontWeight = FontWeight.Bold)
                }
            }
        }
        var lost by remember(wallet) { mutableStateOf(false) }
        LaunchedEffect(wallet) { lost = withContext(Dispatchers.IO) { wallet.seedStore.isLost() } }
        if (lost) Banner(Risk.DANGER, "The system key of this wallet is no longer valid (the screen lock may have been removed) or its encrypted seed file is damaged. It can no longer sign. Import the recovery words again to repair this wallet automatically. Do not receive funds here before that.")
        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            Button(onClick = { onConnect(ConnectTarget.OKX) }, modifier = Modifier.weight(1f)) {
                Icon(ColdIcons.Sync, contentDescription = null, modifier = Modifier.size(18.dp))
                Text("Connect OKX", modifier = Modifier.padding(start = 6.dp))
            }
            OutlinedButton(onClick = { onConnect(ConnectTarget.RABBY) }, modifier = Modifier.weight(1f)) {
                Icon(ColdIcons.Sync, contentDescription = null, modifier = Modifier.size(18.dp))
                Text("Connect Rabby", modifier = Modifier.padding(start = 6.dp))
            }
        }
        Label("Accounts (standard path m/44'/60'/0'/0/n, same address on all EVM chains)")
        ListCard {
            wallet.accounts.filter { it.scheme == Scheme.STANDARD }.forEachIndexed { i, a ->
                if (i > 0) HorizontalDivider(color = MaterialTheme.colorScheme.background)
                ListRow(title = a.label, subtitle = shortAddress(a.address.checksummed), monoSubtitle = true, onClick = { onAccount(a) }) { EvmBadge() }
            }
        }
        Label("Ledger Live path m/44'/60'/n'/0/0 (used when Ledger Live is selected in OKX)")
        ListCard {
            wallet.accounts.filter { it.scheme == Scheme.LEDGER_LIVE }.forEachIndexed { i, a ->
                if (i > 0) HorizontalDivider(color = MaterialTheme.colorScheme.background)
                ListRow(title = a.label, subtitle = shortAddress(a.address.checksummed), monoSubtitle = true, onClick = { onAccount(a) }) { EvmBadge() }
            }
        }
    }
}

@Composable
private fun EvmBadge() {
    Box(Modifier.size(36.dp).clip(CircleShape).background(Purple.copy(alpha = 0.2f)), contentAlignment = Alignment.Center) {
        Text("EVM", color = Purple, fontWeight = FontWeight.Bold, fontSize = 11.sp)
    }
}

/** One account's receive address, as a QR the online phone can scan and compare against OKX. */
@Composable
fun AccountScreen(wallet: Wallet, account: Account, onBack: () -> Unit) {
    Page("${wallet.name} · ${account.label}", onBack) {
        Box(Modifier.fillMaxWidth().padding(horizontal = 24.dp)) { StaticQr(account.address.checksummed) }
        InfoCard {
            Label("Receive address (same on all EVM chains)")
            Mono(account.address.checksummed)
            Label("Derivation path ${account.path}")
        }
        Label("This is a public receive address. Your online phone can scan it to check that OKX Wallet shows the same address.")
    }
}

/** Which online wallet the connect QR is for: they expect different Keystone export formats. */
enum class ConnectTarget(val title: String) { OKX("Connect OKX Wallet"), RABBY("Connect Rabby / MetaMask") }

@Composable
fun ConnectScreen(wallet: Wallet, target: ConnectTarget, onBack: () -> Unit) {
    val ur = remember(wallet.id, target) {
        when (target) {
            ConnectTarget.OKX -> UR(KeystoneUr.TYPE_MULTI_ACCOUNTS, KeystoneUr.encodeMultiAccounts(wallet.fingerprint, "coldevm-${wallet.id}", wallet.keys.syncKeys()))
            ConnectTarget.RABBY -> UR(KeystoneUr.TYPE_HDKEY, wallet.keys.standardHdKey(wallet.fingerprint, "Keystone"))
        }
    }
    Page(target.title, onBack) {
        Text(when (target) {
            ConnectTarget.OKX -> "${wallet.name}: in OKX Wallet on your online phone: Add wallet → Connect hardware wallet → Keystone, then scan the animated QR code below."
            ConnectTarget.RABBY -> "${wallet.name}: in Rabby: Add address → Hardware wallet → Keystone, then scan the QR code below with the computer's camera (MetaMask: Add hardware wallet → QR-based)."
        })
        AnimatedUrQr(ur)
        Label(when (target) {
            ConnectTarget.OKX -> "The QR code contains only extended public keys and derivation paths, nothing secret."
            ConnectTarget.RABBY -> "The QR code contains only the extended public key of the standard path m/44'/60'/0' (accounts m/44'/60'/0'/0/n), nothing secret. For Ledger Live paths use OKX."
        } + "After connecting, check the address of account 1: ${shortAddress(wallet.accounts[0].address.checksummed)}")
        Label("Privacy: the extended public key gives all account addresses of this group, so anyone who has it can link them (on all EVM chains) to one person. It cannot sign or transfer, but never reveal it together with the private key of any account.")
        if (target == ConnectTarget.RABBY) Banner(Risk.WARN, "This version signs only transactions. Message signing in Rabby / DApps (login, Permit, EIP-712) is refused.")
    }
}

@Composable
fun WalletSettingsScreen(
    wallet: Wallet,
    onBack: () -> Unit,
    onRename: (String) -> Unit,
    onChangeAuth: (pinOnly: Boolean) -> Unit,
    onDelete: () -> Unit,
) {
    var name by remember { mutableStateOf(wallet.name) }
    var confirmText by remember { mutableStateOf("") }
    Page("Wallet settings", onBack) {
        Label("Name")
        OutlinedTextField(name, { name = it.take(32) }, singleLine = true, modifier = Modifier.fillMaxWidth())
        OutlinedButton(onClick = { onRename(name.trim()) }, enabled = name.isNotBlank() && name.trim() != wallet.name, modifier = Modifier.fillMaxWidth()) {
            Text("Save name")
        }

        Label("Authentication for signing")
        InfoCard {
            Text(if (wallet.pinOnly) "Now: screen lock only (PIN, pattern or password)" else "Now: biometrics or screen lock")
            Label("Changing this creates a new key in the system keystore (StrongBox secure element if available, otherwise TEE) and encrypts the seed again. You need to authenticate twice.")
        }
        OutlinedButton(onClick = { onChangeAuth(!wallet.pinOnly) }, modifier = Modifier.fillMaxWidth()) {
            Text(if (wallet.pinOnly) "Allow biometrics" else "Use screen lock only")
        }

        Label("Delete wallet")
        Banner(Risk.DANGER, "Deleting erases the encrypted seed of this wallet from this device; only your backup can restore it. Other wallets are not affected.")
        BackupReminder(wallet)
        Label("Type DELETE and authenticate to confirm. A wallet with an invalid key or a damaged seed file cannot be authenticated and is deleted right away.")
        OutlinedTextField(confirmText, { confirmText = it }, singleLine = true, modifier = Modifier.fillMaxWidth())
        OutlinedButton(onClick = onDelete, enabled = isDeleteWord(confirmText), modifier = Modifier.fillMaxWidth()) {
            Text("Delete this wallet")
        }
    }
}

/**
 * What a restore needs. The app never stores the BIP39 passphrase or whether one was used, so it says what to check
 * instead: a different (or forgotten) passphrase silently gives another, empty wallet.
 */
@Composable
private fun BackupReminder(wallet: Wallet) {
    InfoCard {
        Text("Check your backup before deleting", fontWeight = FontWeight.SemiBold)
        Label("· Recovery words: all words, in the right order.")
        Label("· BIP39 passphrase (the “25th word”): if one was set, restoring needs exactly the same passphrase (case, spaces and symbols matter). A wrong or missing passphrase gives no error, but a different, empty wallet.")
        Label("· After restoring, compare:")
        Mono("Master fingerprint ${wallet.fingerprint.toHex()}\nAccount 1 ${wallet.accounts[0].address.checksummed}")
        Label("Only if they match is it the same wallet.")
    }
}
