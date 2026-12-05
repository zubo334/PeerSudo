@file:OptIn(ExperimentalEncodingApi::class)

package dev.peersudo.approver

import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

/** A broker this device trusts, pinned from the token `peersudo-broker identity` prints. */
@Serializable
class Pin(
    @SerialName("deployment_id") val deploymentId: String,
    @SerialName("host_id") val hostId: String,
    @SerialName("broker_public_key") val brokerPublicKey: String,
) {
    val brokerKey: ByteArray get() = Base64.decode(brokerPublicKey)
    val keyId: ByteArray get() = Protocol.keyId(brokerKey)

    companion object {
        private val json = Json { ignoreUnknownKeys = true }

        /** The identity token is base64 of the JSON, so it survives copy and paste through shells. */
        fun fromToken(token: String): Pin =
            json.decodeFromString<Pin>(Base64.decode(token.trim()).decodeToString()).also { Protocol.checkPublicKey(it.brokerKey) }

        /** The Relay URL `peersudo-broker identity --relay` put in the token, if any. */
        fun relayIn(token: String): String? = hints(token).relay

        /** The one-time secret of a pairing QR from `peersudo-broker-ui`, if this is one. */
        fun pairingIn(token: String): ByteArray? = hints(token).pairing?.let { Base64.decode(it) }

        private fun hints(token: String) = json.decodeFromString<TokenHints>(Base64.decode(token.trim()).decodeToString())
    }
}

@Serializable
private class TokenHints(val relay: String? = null, val pairing: String? = null)

class Pending(val pin: Pin, val requestId: String, val request: ApprovalRequest, val digest: ByteArray)

/**
 * Keeps only requests that verify against a pinned broker and name that
 * broker's deployment and host (SEC-015). The relay is untrusted, so anything
 * else is dropped and never shown or signed.
 */
fun verifyPending(pins: List<Pin>, entries: List<Pair<String, ByteArray>>): List<Pending> = entries.mapNotNull { (id, cose) ->
    runCatching {
        val env = Protocol.parse(cose)
        val pin = pins.firstOrNull { it.keyId.contentEquals(env.kid) } ?: return@runCatching null
        if (!env.verify(pin.brokerKey)) return@runCatching null
        val req = ApprovalRequest.decode(env.payload)
        val matches = req.deploymentId == pin.deploymentId && req.hostId == pin.hostId &&
            req.brokerKeyId.contentEquals(pin.keyId) && hexEncode(req.requestId) == id
        if (matches) Pending(pin, id, req, env.payloadDigest) else null
    }.getOrNull()
}

/** The bytes the approver key signs, and how to wrap the signature into the final message. */
class Unsigned(val protected: ByteArray, val payload: ByteArray) {
    val toSign: ByteArray get() = Protocol.sigStructure(protected, payload)
    fun seal(rawSignature: ByteArray): ByteArray = Protocol.sign1(protected, payload, rawSignature)
}

fun unsignedDecision(p: Pending, approverPublicKey: ByteArray, approve: Boolean): Unsigned {
    val kid = Protocol.keyId(approverPublicKey)
    return Unsigned(Protocol.protectedHeader(kid), Protocol.decisionPayload(p.request, p.digest, kid, approve))
}

fun unsignedCandidate(approverPublicKey: ByteArray, label: String, pairingSecret: ByteArray? = null) = Unsigned(
    Protocol.protectedHeader(Protocol.keyId(approverPublicKey)),
    Protocol.candidatePayload(approverPublicKey, label, pairingSecret?.let { Protocol.pairingProof(it, approverPublicKey) }),
)

/** The latest receipt for a request, if one verifies against the pin. */
fun latestReceipt(pin: Pin, receipts: List<ByteArray>): BrokerReceipt? = receipts.mapNotNull { cose ->
    runCatching {
        val env = Protocol.parse(cose)
        if (env.verify(pin.brokerKey)) BrokerReceipt.decode(env.payload) else null
    }.getOrNull()
}.maxByOrNull { it.revision }
