@file:OptIn(ExperimentalTime::class)

package dev.peersudo.approver

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.input.clearText
import androidx.compose.foundation.text.input.rememberTextFieldState
import androidx.compose.foundation.text.input.setTextAndPlaceCursorAtEnd
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.dp
import androidx.navigationevent.NavigationEventInfo
import androidx.navigationevent.compose.LocalNavigationEventDispatcherOwner
import androidx.navigationevent.compose.NavigationBackHandler
import androidx.navigationevent.compose.rememberNavigationEventState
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
    var open by remember { mutableStateOf<Pending?>(null) }
    var relayUrl by remember { mutableStateOf(settings.relayUrl) }
    var pushEnabled by remember { mutableStateOf(false) }
    LaunchedEffect(Unit) { pushEnabled = push?.refresh() == true }

    var pending by remember { mutableStateOf(emptyList<Pending>()) }
    var error by remember { mutableStateOf<String?>(null) }
    var now by remember { mutableLongStateOf(nowSeconds()) }
    // Only the countdowns tick; nothing is fetched on a timer.
    LaunchedEffect(Unit) {
        while (true) {
            delay(1_000)
            now = nowSeconds()
        }
    }
    // Fetches on relay events, and again when a shown request expires.
    LaunchedEffect(resumed, relayUrl) {
        val relay = relayUrl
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

    // Android's back closes the open request. iOS has the button in the bar.
    if (LocalNavigationEventDispatcherOwner.current != null) {
        NavigationBackHandler(rememberNavigationEventState(NavigationEventInfo.None), isBackEnabled = open != null) { open = null }
    }

    MaterialTheme {
        Column(Modifier.fillMaxSize().background(Ui.screen)) {
            val detail = open
            TopBar(
                title = if (detail != null) "要求の詳細" else listOf("要求", "履歴", "設定")[tab],
                onBack = detail?.let { { open = null } },
                secondsLeft = detail?.let { secondsLeft(it, now) },
            )
            Box(Modifier.weight(1f)) {
                key(detail?.requestId, tab) {
                    Column(
                        Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(start = 16.dp, top = 20.dp, end = 16.dp, bottom = 24.dp),
                        verticalArrangement = Arrangement.spacedBy(16.dp),
                    ) {
                        when {
                            detail != null -> DetailScreen(detail, now)
                            tab == 0 -> RequestsScreen(shown, error, now) { open = it }
                            tab == 1 -> HistoryScreen(settings, relayUrl, resumed)
                            else -> SetupScreen(keys, push, scanner, settings, pushEnabled, deviceName, say) { relayUrl = it }
                        }
                    }
                }
                SnackbarHost(snackbar, Modifier.align(Alignment.BottomCenter).padding(16.dp)) { Banner(it.visuals.message) }
            }
            if (detail != null) {
                val send: (Boolean) -> Unit = { approve -> scope.launch { decide(keys, settings, detail, approve, say); open = null } }
                ActionDock(enabled = secondsLeft(detail, now) > 0, onReject = { send(false) }, onApprove = { send(true) })
            }
            TabBar(selected = tab, pending = shown.size) { tab = it; open = null }
        }
    }
}

@Composable
private fun RequestsScreen(shown: List<Pending>, error: String?, now: Long, onOpen: (Pending) -> Unit) {
    error?.let { Warning(it) }
    GroupTitle("承認待ち（${shown.size} 件）")
    if (shown.isEmpty()) {
        if (error == null) Notice("承認待ちの要求はありません。")
        return
    }
    HairlineCard {
        shown.forEachIndexed { i, p -> key(p.requestId) {
            if (i > 0) Hairline()
            val source = remember { MutableInteractionSource() }
            val pressed by source.collectIsPressedAsState()
            Row(
                Modifier.fillMaxWidth().background(if (pressed) Ui.chip else Ui.card)
                    .clickable(source, null, role = Role.Button) { onOpen(p) }.padding(14.dp),
                horizontalArrangement = Arrangement.spacedBy(12.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                    Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                        Text(p.request.operation.summary, Modifier.weight(1f, fill = false), style = Type.itemTitle)
                        if ((p.request.operation as? Operation.ProcessRun)?.listed == false) Tag("未登録")
                    }
                    Text("${p.pin.hostId}（${p.pin.deploymentId}）", style = Type.itemSub)
                }
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                    Text(expiry(secondsLeft(p, now)), style = Type.itemRight)
                    Glyph(Glyphs.next, 16.dp, Ui.secondary)
                }
            }
        } }
    }
}

@Composable
private fun DetailScreen(p: Pending, now: Long) {
    val op = p.request.operation
    val host = "${p.pin.hostId}（${p.pin.deploymentId}）"
    Reveal(40) {
        Column(Modifier.padding(start = 2.dp, top = 2.dp, end = 2.dp, bottom = 4.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            HostPill(host)
            Text(op.summary, style = Type.title)
            if (op is Operation.ProcessRun) {
                Text("このプログラムを、要求したユーザーの管理者権限で実行します。何をするかは、実行ファイルとコマンドラインで判断してください。", style = Type.notice)
            }
        }
    }
    if (op is Operation.ProcessRun && !op.listed) {
        Reveal(40) { Warning("ホストのポリシーに登録されていないプログラムです。承認すると、任意のプログラムを管理者として動かすことになります。") }
    }
    Reveal(100) {
        HairlineCard {
            SectionLabel("実行内容")
            KvRow("ホスト", first = true, inline = true) { Value(host, end = true) }
            when (op) {
                is Operation.ServiceRestart -> KvRow("操作") { Value("windows.service.restart ${op.serviceName}", mono = true) }
                is Operation.ProcessRun -> {
                    KvRow(if (op.scriptText != null) "インタプリタ" else "実行ファイル") { Value(reveal(op.executable), mono = true) }
                    op.scriptSummary?.let { KvRow("要求者による要約（PeerSudo は本文と合っているかを確かめていません）") { CodeBlock(reveal(it)) } }
                    op.scriptText?.let { KvRow("スクリプト（全文）") { CodeBlock(wrapAtSpaces(reveal(it))) } }
                    KvRow("コマンドライン") { CodeBlock(wrapAtSpaces(reveal(op.commandLine))) }
                    op.stdin?.let { KvRow("標準入力（全部）") { CodeBlock(wrapAtSpaces(reveal(it))) } }
                    KvRow("作業フォルダ") { Value(reveal(op.workingDirectory), mono = true) }
                }
            }
        }
    }
    Reveal(160) {
        HairlineCard {
            SectionLabel("検証情報")
            if (op is Operation.ProcessRun) {
                KvRow("ファイルの指紋（SHA-256）", first = true, inline = true) { Value(hexEncode(op.executableDigest).take(16), mono = true, end = true) }
            }
            KvRow("要求したユーザー", first = op !is Operation.ProcessRun) { Value(p.request.callerSid, mono = true) }
            KvRow("要求 ID", inline = true) { Value(p.requestId, mono = true, end = true) }
            KvRow("内容の指紋", inline = true) { Value(hexEncode(p.digest).take(16), mono = true, end = true) }
            KvRow("期限", inline = true) { Value(expiry(secondsLeft(p, now)), mono = true, end = true) }
        }
    }
}

private fun secondsLeft(p: Pending, now: Long) = (p.request.expiresAt - now).coerceAtLeast(0)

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
private fun HistoryScreen(settings: AppSettings, relayUrl: String, resumed: Int) {
    val history = remember { settings.history }
    var outcomes by remember { mutableStateOf(emptyMap<String, Outcome>()) }
    // Follows relay events until every result is final.
    LaunchedEffect(resumed) {
        if (relayUrl.isEmpty() || history.isEmpty()) return@LaunchedEffect
        Relay(relayUrl).changes()
            .takeWhile { history.any { outcomes[it.requestId]?.final != true } }
            .collect { change ->
                if (change is RelayChange.Fetch) {
                    val open = history.filter { outcomes[it.requestId]?.final != true }
                    outcomes = outcomes + open.associate { it.requestId to outcome(settings, it) }
                }
            }
    }
    GroupTitle("承認・拒否した要求（${history.size} 件）")
    if (history.isEmpty()) {
        Notice("まだ承認・拒否した要求はありません。")
        return
    }
    HairlineCard {
        history.forEachIndexed { i, h ->
            if (i > 0) Hairline()
            Row(Modifier.fillMaxWidth().padding(14.dp), horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = Alignment.CenterVertically) {
                Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                    Text(h.operation, style = Type.itemTitle)
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text("${h.hostId}（${h.deploymentId}）", style = Type.itemSub)
                        Text(ago(h.atMillis), style = Type.itemSub)
                        Text(outcomes[h.requestId]?.text ?: "確認中…", style = Type.status.copy(color = if (h.approved) Ui.muted else Ui.warn))
                    }
                }
                Text(if (h.approved) "承認" else "拒否", style = Type.itemRight.copy(color = if (h.approved) Ui.secondary else Ui.warn))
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
    onRelay: (String) -> Unit,
) {
    val relay = rememberTextFieldState(settings.relayUrl)
    var hasKey by remember { mutableStateOf(keys.exists()) }
    val label = rememberTextFieldState(deviceName)
    var pins by remember { mutableStateOf(settings.pins) }
    val token = rememberTextFieldState()
    val scope = rememberCoroutineScope()
    val saveRelay: (String) -> Unit = {
        settings.relayUrl = it
        relay.setTextAndPlaceCursorAtEnd(settings.relayUrl)
        onRelay(settings.relayUrl)
        push?.refresh()
    }

    HairlineCard {
        SectionLabel("接続と通知")
        KvRow("Relay URL", first = true, action = { SmallButton("保存") { saveRelay(relay.text.toString()); say("保存しました。") } }) {
            Input(relay, "https://relay.example.ts.net")
        }
        KvRow("プッシュ通知", inline = true) { Value(if (pushEnabled) "有効" else "無効（開いている間だけ確認します）", end = true) }
    }

    val level = remember(hasKey) { if (hasKey) keys.securityLevel() else null }
    HairlineCard {
        SectionLabel("承認用の鍵")
        if (level == null) {
            KvRow("まだありません", first = true, inline = true) {
                SmallButton("鍵を作る") {
                    runCatching { keys.generate() }.onFailure { say("鍵を作れませんでした: ${it.message}") }
                    hasKey = keys.exists()
                    if (hasKey) push?.refresh()
                }
            }
        } else {
            val fingerprint = remember(hasKey) { hexEncode(Protocol.keyId(keys.publicKey())) }
            KvRow("Fingerprint", first = true) { Value(fingerprint.chunked(4).joinToString(" "), mono = true) }
            KvRow("保管場所", inline = true) { Value(level, end = true) }
            KvRow("端末名") { Input(label, "端末名", mono = false) }
            CardRow {
                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    SmallButton("登録候補を Relay に送る") { scope.launch { enroll(keys, settings.relayUrl, label.text.toString(), null, say) } }
                    SmallButton("鍵を削除する（登録し直しが必要）") { keys.delete(); hasKey = false }
                }
            }
        }
    }
    if (level == "software") Warning("ハードウェアで守られていない鍵です。試験以外には使わないでください。")

    val addBroker: (String) -> Unit = { text ->
        runCatching { Pin.fromToken(text) }
            .onSuccess { pin ->
                settings.pins = pins.filterNot { it.keyId.contentEquals(pin.keyId) } + pin
                pins = settings.pins
                token.clearText()
                // Only fills an empty setting: one app talks to one Relay for every broker.
                val hint = Pin.relayIn(text)?.takeIf { settings.relayUrl.isEmpty() }
                if (hint != null) saveRelay(hint)
                val relayNote = if (hint != null) " Relay も $hint に設定しました。" else ""
                say("追加しました。broker の fingerprint: ${hexEncode(pin.keyId).take(16)}…$relayNote")
                // A pairing QR from peersudo-broker-ui: send the candidate to that broker's Relay right away.
                val secret = Pin.pairingIn(text) ?: return@onSuccess
                if (!hasKey) {
                    runCatching { keys.generate() }.onFailure { say("鍵を作れませんでした: ${it.message}"); return@onSuccess }
                    hasKey = true
                    push?.refresh()
                }
                scope.launch { enroll(keys, Pin.relayIn(text) ?: settings.relayUrl, label.text.toString(), secret, say) }
            }
            .onFailure { say("読み取れませんでした: ${it.message}") }
    }
    HairlineCard {
        SectionLabel("信頼する Broker")
        pins.forEachIndexed { i, pin ->
            CardRow(first = i == 0) {
                Row(horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = Alignment.CenterVertically) {
                    Text("${pin.hostId}（${pin.deploymentId}）", Modifier.weight(1f), style = Type.label)
                    Value(hexEncode(pin.keyId).take(16) + "…", mono = true)
                    SmallButton("外す") { settings.pins = pins - pin; pins = settings.pins }
                }
            }
        }
        KvRow("peersudo-broker identity が出した文字列", first = pins.isEmpty(), action = { SmallButton("broker を追加") { addBroker(token.text.toString()) } }) {
            Input(token, "", singleLine = false)
        }
    }
    scanner?.let {
        ActionButton("QR コードを読み取る", {
            it.scan { text, error ->
                when {
                    text != null -> addBroker(text)
                    error != null -> say("QR コードを読めませんでした: $error")
                }
            }
        }, Modifier.fillMaxWidth(), full = true, icon = Glyphs.qr)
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
