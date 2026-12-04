package dev.peersudo.approver

import com.russhwolf.settings.Settings
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

@Serializable
class HistoryEntry(
    val requestId: String,
    val hostId: String,
    val deploymentId: String,
    val operation: String,
    val approved: Boolean,
    val atMillis: Long,
)

/** Relay URL, pinned brokers, push token and the local decision history. */
class AppSettings {
    private val store = Settings()

    var relayUrl: String
        get() = store.getString("relay_url", "")
        set(value) = store.putString("relay_url", value.trim())

    var pushToken: String?
        get() = store.getStringOrNull("push_token")
        set(value) = if (value == null) store.remove("push_token") else store.putString("push_token", value)

    var pins: List<Pin>
        get() = store.getStringOrNull("pins")?.let { Json.decodeFromString<List<Pin>>(it) }.orEmpty()
        set(value) = store.putString("pins", Json.encodeToString(value))

    /** Newest first, capped at 50. */
    var history: List<HistoryEntry>
        get() = store.getStringOrNull("history")?.let { Json.decodeFromString<List<HistoryEntry>>(it) }.orEmpty()
        set(value) = store.putString("history", Json.encodeToString(value.take(50)))
}

/** Tells the relay where to push for this approver key. A no-op until both a token and a relay exist. */
suspend fun registerPush(settings: AppSettings, approverPublicKey: ByteArray) {
    val token = settings.pushToken ?: return
    if (settings.relayUrl.isEmpty()) return
    Relay(settings.relayUrl).registerPushToken(hexEncode(Protocol.keyId(approverPublicKey)), token)
}
