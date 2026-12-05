@file:OptIn(ExperimentalMaterial3Api::class, ExperimentalTime::class)

package dev.peersudo.approver

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.PrimaryTabRow
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Tab
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import kotlin.time.Clock
import kotlin.time.ExperimentalTime
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.takeWhile
import kotlinx.coroutines.launch

private fun nowSeconds() = Clock.System.now().epochSeconds

/** [resumed] changes each time the app returns to the foreground, so the screens reconnect and fetch again. */
@Composable
fun App(keys: ApproverKeys, push: Push?, scanner: QrScanner?, deviceName: String, resumed: Int = 0) {
    val settings = remember { AppSettings() }
    val snackbar = remember { SnackbarHostState() }
    val scope = rememberCoroutineScope()
    val say: (String) -> Unit = { message -> scope.launch { snackbar.showSnackbar(message) } }
    var tab by rememberSaveable { mutableIntStateOf(0) }
    var pushEnabled by remember { mutableStateOf(false) }
    LaunchedEffect(Unit) { pushEnabled = push?.refresh() == true }
    MaterialTheme {
        Scaffold(
            snackbarHost = { SnackbarHost(snackbar) },
            topBar = {
                // Edge to edge, the status bar would cover the tabs and take their taps.
                PrimaryTabRow(selectedTabIndex = tab, modifier = Modifier.statusBarsPadding()) {
                    listOf("要求", "履歴", "設定").forEachIndexed { i, title ->
                        Tab(selected = tab == i, onClick = { tab = i }, text = { Text(title) })
                    }
                }
            },
        ) { padding ->
            Column(Modifier.padding(padding).padding(16.dp)) {
                when (tab) {
                    0 -> RequestsScreen(keys, settings, say, resumed)
                    1 -> HistoryScreen(settings, resumed)
                    else -> SetupScreen(keys, push, scanner, settings, pushEnabled, deviceName, say)
                }
            }
        }
    }
}

@Composable
private fun RequestsScreen(keys: ApproverKeys, settings: AppSettings, say: (String) -> Unit, resumed: Int) {
    var pending by remember { mutableStateOf(emptyList<Pending>()) }
    var error by remember { mutableStateOf<String?>(null) }
    var selected by remember { mutableStateOf<Pending?>(null) }
    var now by remember { mutableLongStateOf(nowSeconds()) }
    val scope = rememberCoroutineScope()
    // Only the countdowns tick; nothing is fetched on a timer.
    LaunchedEffect(Unit) {
        while (true) {
            delay(1_000)
            now = nowSeconds()
        }
    }
    // Fetches on relay events, and again when a shown request expires.
    LaunchedEffect(resumed) {
        val relay = settings.relayUrl
        if (relay.isEmpty()) {
            error = "設定で Relay の URL を入れてください。"
            return@LaunchedEffect
        }
        Relay(relay).changes().collectLatest { change ->
            when (change) {
                is RelayChange.Lost -> {
                    pending = emptyList()
                    error = "Relay に接続できません。Tailnet に接続しているか確認してください。\n${change.reason}"
                }
                RelayChange.Fetch -> while (true) {
                    runCatching { verifyPending(settings.pins, Relay(relay).pendingRequests()) }
                        .onSuccess { pending = it; error = null }
                        .onFailure { error = "Relay から取得できません。\n${it.message}" }
                    val next = pending.map { it.request.expiresAt }.filter { it > nowSeconds() }.minOrNull() ?: break
                    delay((next - nowSeconds() + 1) * 1_000)
                }
            }
        }
    }
    // The relay lists a request until the broker's receipt lands; do not offer it twice.
    val decided = settings.history.map { it.requestId }.toSet()
    val shown = pending.filter { it.requestId !in decided && it.request.expiresAt > now }
    error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
    if (error == null && shown.isEmpty()) Text("承認待ちの要求はありません。")
    LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        items(shown, key = { it.requestId }) { p ->
            Card(onClick = { selected = p }, modifier = Modifier.fillMaxWidth()) {
                Column(Modifier.padding(12.dp)) {
                    Text(p.request.operation.summary, style = MaterialTheme.typography.titleMedium)
                    if ((p.request.operation as? Operation.ProcessRun)?.listed == false) {
                        Text("ポリシーに登録されていないプログラム", color = MaterialTheme.colorScheme.error)
                    }
                    Text("${p.pin.hostId}（${p.pin.deploymentId}）")
                    Text("残り ${secondsLeft(p)} 秒")
                }
            }
        }
    }
    selected?.let { p ->
        AlertDialog(
            onDismissRequest = { selected = null },
            title = { Text(p.request.operation.summary) },
            text = {
                Column(Modifier.verticalScroll(rememberScrollState())) {
                    Field("ホスト", "${p.pin.hostId}（${p.pin.deploymentId}）")
                    when (val op = p.request.operation) {
                        is Operation.ServiceRestart -> Field("操作", "windows.service.restart ${op.serviceName}")
                        is Operation.ProcessRun -> {
                            if (!op.listed) {
                                Text(
                                    "ホストのポリシーに登録されていないプログラムです。承認すると、任意のプログラムを管理者として動かすことになります。",
                                    color = MaterialTheme.colorScheme.error,
                                    style = MaterialTheme.typography.titleSmall,
                                    modifier = Modifier.padding(bottom = 6.dp),
                                )
                            }
                            Text(
                                "このプログラムを、要求したユーザーの管理者権限で実行します。何をするかは、実行ファイルとコマンドラインで判断してください。",
                                color = MaterialTheme.colorScheme.error,
                                modifier = Modifier.padding(bottom = 6.dp),
                            )
                            Field(if (op.scriptText != null) "インタプリタ" else "実行ファイル", reveal(op.executable))
                            Field("ファイルの指紋（SHA-256）", hexEncode(op.executableDigest).take(16))
                            op.scriptSummary?.let {
                                Text("要求者による要約（PeerSudo は本文と合っているかを確かめていません）", style = MaterialTheme.typography.labelMedium)
                                Card(Modifier.fillMaxWidth().padding(vertical = 4.dp)) {
                                    Text(reveal(it), Modifier.padding(8.dp))
                                }
                            }
                            op.scriptText?.let { Field("スクリプト（全文）", wrapAtSpaces(reveal(it))) }
                            Field("コマンドライン", wrapAtSpaces(reveal(op.commandLine)))
                            op.stdin?.let { Field("標準入力（全部）", wrapAtSpaces(reveal(it))) }
                            Field("作業フォルダ", reveal(op.workingDirectory))
                        }
                    }
                    Field("要求したユーザー", p.request.callerSid)
                    Field("要求 ID", p.requestId)
                    Field("内容の指紋", hexEncode(p.digest).take(16))
                    Field("期限", "残り ${secondsLeft(p)} 秒")
                }
            },
            confirmButton = {
                Button(onClick = { scope.launch { decide(keys, settings, p, approve = true, say); selected = null } }) { Text("承認") }
            },
            dismissButton = {
                OutlinedButton(onClick = { scope.launch { decide(keys, settings, p, approve = false, say); selected = null } }) { Text("拒否") }
            },
        )
    }
}

private fun secondsLeft(p: Pending) = (p.request.expiresAt - nowSeconds()).coerceAtLeast(0)

/** Approve and reject are both signed after a biometric check (spec 12.2). */
private suspend fun decide(keys: ApproverKeys, settings: AppSettings, p: Pending, approve: Boolean, say: (String) -> Unit) {
    val verb = if (approve) "承認" else "拒否"
    try {
        val unsigned = unsignedDecision(p, keys.publicKey(), approve)
        val signature = keys.signWithBiometrics("要求を$verb", "${p.pin.hostId}: ${p.request.operation.summary}", unsigned.toSign)
        Relay(settings.relayUrl).postDecision(p.requestId, unsigned.seal(signature))
        val entry = HistoryEntry(
            requestId = p.requestId,
            hostId = p.pin.hostId,
            deploymentId = p.pin.deploymentId,
            operation = when (val op = p.request.operation) {
                is Operation.ServiceRestart -> "windows.service.restart ${op.serviceName}"
                is Operation.ProcessRun -> op.commandLine
            },
            approved = approve,
            atMillis = Clock.System.now().toEpochMilliseconds(),
        )
        settings.history = listOf(entry) + settings.history
        say("${verb}を送りました。")
    } catch (e: Exception) {
        say("${verb}を送れませんでした: ${e.message}")
    }
}

/**
 * Lets a command line wrap only at whitespace, so `/groups` never shows as `/` and `groups`:
 * an invisible word joiner (U+2060) goes beside ASCII punctuation inside a word.
 * A word longer than the line still breaks, mid-word.
 */
internal fun wrapAtSpaces(s: String) = buildString {
    s.forEachIndexed { i, c ->
        val prev = s.getOrNull(i - 1)
        if (prev != null && !prev.isWhitespace() && !c.isWhitespace() && (prev.isAsciiPunctuation() || c.isAsciiPunctuation())) {
            append(Char(0x2060))
        }
        append(c)
    }
}

private fun Char.isAsciiPunctuation() = this in '!'..'/' || this in ':'..'@' || this in '['..'`' || this in '{'..'~'

/**
 * Shows characters that hide or reorder text (bidi controls, zero-width and
 * other format or control characters, tag characters) as ⟨U+XXXX⟩, so what the
 * approver reads is what runs. Line breaks and tabs stay; CR LF is one break.
 */
internal fun reveal(s: String) = buildString {
    var i = 0
    while (i < s.length) {
        val c = s[i]
        val pair = c.isHighSurrogate() && s.getOrNull(i + 1)?.isLowSurrogate() == true
        val code = if (pair) 0x10000 + ((c.code - 0xD800) shl 10) + (s[i + 1].code - 0xDC00) else c.code
        val hidden = when {
            c == '\r' -> s.getOrNull(i + 1) != '\n'
            c == '\n' || c == '\t' -> false
            pair -> code in 0x1D173..0x1D17A || code in 0xE0000..0xE0FFF || code >= 0xF0000
            else -> c.category in HIDDEN
        }
        when {
            hidden -> append("⟨U+${code.toString(16).uppercase().padStart(4, '0')}⟩")
            c != '\r' -> append(s, i, i + if (pair) 2 else 1)
        }
        i += if (pair) 2 else 1
    }
}

private val HIDDEN = setOf(
    CharCategory.CONTROL,
    CharCategory.FORMAT,
    CharCategory.LINE_SEPARATOR,
    CharCategory.PARAGRAPH_SEPARATOR,
    CharCategory.PRIVATE_USE,
    CharCategory.SURROGATE,
)

@Composable
private fun Field(name: String, value: String) {
    Text(name, style = MaterialTheme.typography.labelMedium)
    Text(value, fontFamily = FontFamily.Monospace, modifier = Modifier.padding(bottom = 6.dp))
}

private fun ago(atMillis: Long): String {
    val minutes = (Clock.System.now().toEpochMilliseconds() - atMillis) / 60_000
    return when {
        minutes < 1 -> "たった今"
        minutes < 60 -> "$minutes 分前"
        minutes < 24 * 60 -> "${minutes / 60} 時間前"
        else -> "${minutes / (24 * 60)} 日前"
    }
}

private class Outcome(val text: String, val final: Boolean)

private suspend fun outcome(settings: AppSettings, h: HistoryEntry): Outcome = runCatching {
    val pin = settings.pins.firstOrNull { it.deploymentId == h.deploymentId && it.hostId == h.hostId }
        ?: return@runCatching Outcome("broker が登録されていません", final = true)
    val receipt = latestReceipt(pin, Relay(settings.relayUrl).receipts(h.requestId))
        ?: return@runCatching Outcome("結果待ち", final = false)
    Outcome(receipt.state + (receipt.detail?.let { ": $it" } ?: ""), receipt.isTerminal)
}.getOrElse { Outcome("結果を取得できません", final = false) }

@Composable
private fun HistoryScreen(settings: AppSettings, resumed: Int) {
    val history = remember { settings.history }
    var outcomes by remember { mutableStateOf(emptyMap<String, Outcome>()) }
    // Follows relay events until every result is final.
    LaunchedEffect(resumed) {
        val relay = settings.relayUrl
        if (relay.isEmpty() || history.isEmpty()) return@LaunchedEffect
        Relay(relay).changes()
            .takeWhile { history.any { outcomes[it.requestId]?.final != true } }
            .collect { change ->
                if (change is RelayChange.Fetch) {
                    val open = history.filter { outcomes[it.requestId]?.final != true }
                    outcomes = outcomes + open.associate { it.requestId to outcome(settings, it) }
                }
            }
    }
    if (history.isEmpty()) Text("まだ承認・拒否した要求はありません。")
    LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        items(history) { h ->
            Card(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(12.dp)) {
                    Text(h.operation, style = MaterialTheme.typography.titleSmall)
                    Text("${h.hostId}・${if (h.approved) "承認" else "拒否"}・${ago(h.atMillis)}")
                    Text("broker の記録: ${outcomes[h.requestId]?.text ?: "確認中…"}")
                }
            }
        }
    }
}

@Composable
private fun SetupScreen(
    keys: ApproverKeys,
    push: Push?,
    scanner: QrScanner?,
    settings: AppSettings,
    pushEnabled: Boolean,
    deviceName: String,
    say: (String) -> Unit,
) {
    var relay by remember { mutableStateOf(settings.relayUrl) }
    var hasKey by remember { mutableStateOf(keys.exists()) }
    var label by remember { mutableStateOf(deviceName) }
    var pins by remember { mutableStateOf(settings.pins) }
    var token by remember { mutableStateOf("") }
    val scope = rememberCoroutineScope()
    Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text("Relay", style = MaterialTheme.typography.titleMedium)
        OutlinedTextField(relay, { relay = it }, label = { Text("https://relay.example.ts.net") }, singleLine = true, modifier = Modifier.fillMaxWidth())
        Button(onClick = { settings.relayUrl = relay; push?.refresh(); say("保存しました。") }) { Text("保存") }
        Text("プッシュ通知: ${if (pushEnabled) "有効" else "無効（開いている間だけ確認します）"}")
        HorizontalDivider()

        Text("承認用の鍵", style = MaterialTheme.typography.titleMedium)
        if (!hasKey) {
            Button(onClick = {
                runCatching { keys.generate() }.onFailure { say("鍵を作れませんでした: ${it.message}") }
                hasKey = keys.exists()
                if (hasKey) push?.refresh()
            }) { Text("鍵を作る") }
        } else {
            val fingerprint = remember(hasKey) { hexEncode(Protocol.keyId(keys.publicKey())) }
            val level = remember(hasKey) { keys.securityLevel() }
            Field("fingerprint（ホストでの登録時に照らす）", fingerprint.chunked(4).joinToString(" "))
            Field("鍵の保管場所", level)
            if (level == "software") Text("ハードウェアで守られていない鍵です。試験以外には使わないでください。", color = MaterialTheme.colorScheme.error)
            OutlinedTextField(label, { label = it }, label = { Text("端末名") }, singleLine = true, modifier = Modifier.fillMaxWidth())
            Button(onClick = { scope.launch { enroll(keys, settings.relayUrl, label, null, say) } }) { Text("登録候補を Relay に送る") }
            TextButton(onClick = { keys.delete(); hasKey = false }) { Text("鍵を削除する（登録し直しが必要）") }
        }
        HorizontalDivider()

        Text("信頼する broker", style = MaterialTheme.typography.titleMedium)
        pins.forEach { pin ->
            Row(verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f)) {
                    Text("${pin.hostId}（${pin.deploymentId}）")
                    Text(hexEncode(pin.keyId).take(16) + "…", fontFamily = FontFamily.Monospace)
                }
                TextButton(onClick = { settings.pins = pins - pin; pins = settings.pins }) { Text("外す") }
            }
        }
        val addBroker: (String) -> Unit = { text ->
            runCatching { Pin.fromToken(text) }
                .onSuccess { pin ->
                    settings.pins = pins.filterNot { it.keyId.contentEquals(pin.keyId) } + pin
                    pins = settings.pins
                    token = ""
                    // Only fills an empty setting: one app talks to one Relay for every broker.
                    val hint = Pin.relayIn(text)?.takeIf { settings.relayUrl.isEmpty() }
                    if (hint != null) {
                        settings.relayUrl = hint
                        relay = hint
                        push?.refresh()
                    }
                    val relayNote = if (hint != null) " Relay も $hint に設定しました。" else ""
                    say("追加しました。broker の fingerprint: ${hexEncode(pin.keyId).take(16)}…$relayNote")
                    // A pairing QR from peersudo-broker-ui: send the candidate to that broker's Relay right away.
                    val secret = Pin.pairingIn(text) ?: return@onSuccess
                    if (!hasKey) {
                        runCatching { keys.generate() }.onFailure { say("鍵を作れませんでした: ${it.message}"); return@onSuccess }
                        hasKey = true
                        push?.refresh()
                    }
                    scope.launch { enroll(keys, Pin.relayIn(text) ?: settings.relayUrl, label, secret, say) }
                }
                .onFailure { say("読み取れませんでした: ${it.message}") }
        }
        OutlinedTextField(token, { token = it }, label = { Text("peersudo-broker identity が出した文字列") }, modifier = Modifier.fillMaxWidth())
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Button(onClick = { addBroker(token) }) { Text("broker を追加") }
            scanner?.let {
                OutlinedButton(onClick = {
                    it.scan { text, error ->
                        when {
                            text != null -> addBroker(text)
                            error != null -> say("QR コードを読めませんでした: $error")
                        }
                    }
                }) { Text("QR コードを読み取る") }
            }
        }
    }
}

private suspend fun enroll(keys: ApproverKeys, relayUrl: String, label: String, pairingSecret: ByteArray?, say: (String) -> Unit) {
    try {
        val unsigned = unsignedCandidate(keys.publicKey(), label, pairingSecret)
        val signature = keys.signWithBiometrics("この端末を登録", "鍵を持っていることを示す署名", unsigned.toSign)
        Relay(relayUrl).postCandidate(unsigned.seal(signature))
        say(
            if (pairingSecret != null) "送りました。PC の画面に「$label」が出たら、登録を押してください。"
            else "送りました。ホストで fingerprint を照らして登録してください。",
        )
    } catch (e: Exception) {
        say("送れませんでした: ${e.message}")
    }
}
