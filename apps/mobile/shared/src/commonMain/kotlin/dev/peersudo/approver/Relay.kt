@file:OptIn(ExperimentalEncodingApi::class)

package dev.peersudo.approver

import io.ktor.client.HttpClient
import io.ktor.client.call.body
import io.ktor.client.plugins.HttpTimeout
import io.ktor.client.plugins.contentnegotiation.ContentNegotiation
import io.ktor.client.request.get
import io.ktor.client.request.post
import io.ktor.client.request.put
import io.ktor.client.request.setBody
import io.ktor.http.ContentType
import io.ktor.http.contentType
import io.ktor.serialization.kotlinx.json.json
import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

private val http by lazy {
    HttpClient {
        expectSuccess = true // non-2xx throws, so errors never look like "no requests"
        install(HttpTimeout) {
            connectTimeoutMillis = 10_000
            requestTimeoutMillis = 30_000
        }
        install(ContentNegotiation) { json(Json { ignoreUnknownKeys = true }) }
    }
}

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
