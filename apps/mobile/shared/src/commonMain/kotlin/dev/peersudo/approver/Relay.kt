@file:OptIn(ExperimentalEncodingApi::class)

package dev.peersudo.approver

import io.ktor.client.HttpClient
import io.ktor.client.call.body
import io.ktor.client.plugins.HttpTimeout
import io.ktor.client.plugins.HttpTimeoutConfig
import io.ktor.client.plugins.contentnegotiation.ContentNegotiation
import io.ktor.client.plugins.timeout
import io.ktor.client.plugins.websocket.WebSockets
import io.ktor.client.plugins.websocket.webSocket
import io.ktor.client.request.get
import io.ktor.client.request.post
import io.ktor.client.request.put
import io.ktor.client.request.setBody
import io.ktor.http.ContentType
import io.ktor.http.contentType
import io.ktor.serialization.kotlinx.json.json
import io.ktor.websocket.Frame
import io.ktor.websocket.readText
import kotlin.coroutines.cancellation.CancellationException
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi
import kotlin.time.Duration.Companion.seconds
import kotlin.time.TimeSource
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.channelFlow
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

private val http by lazy {
    HttpClient {
        expectSuccess = true // non-2xx throws, so errors never look like "no requests"
        install(HttpTimeout) {
            connectTimeoutMillis = 10_000
            requestTimeoutMillis = 30_000
        }
        install(ContentNegotiation) { json(Json { ignoreUnknownKeys = true }) }
        install(WebSockets)
    }
}

/** What the relay's `/v1/events` stream reports. */
sealed interface RelayChange {
    /** Connected, or something changed: fetch again. */
    data object Fetch : RelayChange

    /** The connection failed or went quiet; reconnecting. */
    class Lost(val reason: String) : RelayChange
}

/** The relay sends a heartbeat every 30 s, so this long without a frame means the connection is dead. */
private val IDLE = 75.seconds

@Serializable private class Message(val message: String)
@Serializable private class Messages(val messages: List<String>)
@Serializable private class RequestEntry(@SerialName("request_id") val requestId: String, val message: String)
@Serializable private class Requests(val requests: List<RequestEntry>)
@Serializable private class PushToken(val token: String)

/** The relay's HTTP API. Everything it returns is untrusted until verified. */
class Relay(baseUrl: String) {
    private val base = baseUrl.trimEnd('/')

    suspend fun pendingRequests(): List<Pair<String, ByteArray>> =
        http.get("$base/v1/requests").body<Requests>().requests.map { it.requestId to Base64.decode(it.message) }

    suspend fun postDecision(requestId: String, cose: ByteArray) = post("/v1/requests/$requestId/decisions", cose)

    suspend fun receipts(requestId: String): List<ByteArray> =
        http.get("$base/v1/requests/$requestId/receipts").body<Messages>().messages.map { Base64.decode(it) }

    suspend fun postCandidate(cose: ByteArray) = post("/v1/enrollment/candidates", cose)

    /**
     * Follows `/v1/events` while collected, reconnecting after 1 s, doubling to 30 s.
     * Fetch also comes on each connection, since events sent while disconnected are lost.
     */
    fun changes(): Flow<RelayChange> = channelFlow {
        var backoff = 1.seconds
        while (true) {
            val started = TimeSource.Monotonic.markNow()
            try {
                http.webSocket(base.replaceFirst("http", "ws") + "/v1/events", request = {
                    timeout { requestTimeoutMillis = HttpTimeoutConfig.INFINITE_TIMEOUT_MS }
                }) {
                    send(RelayChange.Fetch)
                    while (true) {
                        val frame = withTimeoutOrNull(IDLE) { incoming.receive() } ?: error("the relay stopped answering")
                        if (frame is Frame.Text && isChange(frame.readText())) send(RelayChange.Fetch)
                    }
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                send(RelayChange.Lost(e.message ?: e.toString()))
            }
            if (started.elapsedNow() > IDLE) backoff = 1.seconds
            delay(backoff)
            backoff = minOf(backoff * 2, 30.seconds)
        }
    }

    /** Anything but the heartbeat names a request that changed. */
    private fun isChange(text: String) =
        runCatching { Json.parseToJsonElement(text).jsonObject["kind"]?.jsonPrimitive?.content != "ping" }.getOrDefault(false)

    suspend fun registerPushToken(deviceId: String, token: String) {
        http.put("$base/v1/devices/$deviceId/notification") {
            contentType(ContentType.Application.Json)
            setBody(PushToken(token))
        }
    }

    private suspend fun post(path: String, cose: ByteArray) {
        http.post(base + path) {
            contentType(ContentType.Application.Json)
            setBody(Message(Base64.encode(cose)))
        }
    }
}
