package dev.peersudo.approver

import dev.whyoleg.cryptography.CryptographyProvider
import dev.whyoleg.cryptography.algorithms.EC
import dev.whyoleg.cryptography.algorithms.ECDSA
import dev.whyoleg.cryptography.algorithms.HMAC
import dev.whyoleg.cryptography.algorithms.SHA256

/** PeerSudo protocol v1, matching specs/protocol.cddl and the Rust implementation byte for byte. */
object Protocol {
    private const val VERSION = 1L
    private const val ALG_ESP256 = -9L
    private const val COSE_SIGN1 = 18L
    private val crypto = CryptographyProvider.Default

    fun sha256(b: ByteArray): ByteArray = crypto.get(SHA256).hasher().hashBlocking(b)

    /** Key id = SHA-256 of the SEC1 uncompressed public key. */
    fun keyId(sec1: ByteArray): ByteArray = sha256(sec1)

    /** Checks that [sec1] is an uncompressed P-256 point. */
    fun checkPublicKey(sec1: ByteArray) {
        if (sec1.size != 65 || sec1[0] != 4.toByte()) throw ProtocolException("not an uncompressed P-256 key")
        val _ = crypto.get(ECDSA).publicKeyDecoder(EC.Curve.P256).decodeFromByteArrayBlocking(EC.PublicKey.Format.RAW, sec1)
    }

    fun protectedHeader(kid: ByteArray): ByteArray =
        CborWriter().map(2).int(1).int(ALG_ESP256).int(4).bytes(kid).toByteArray()

    fun sigStructure(protected: ByteArray, payload: ByteArray): ByteArray =
        CborWriter().array(4).text("Signature1").bytes(protected).bytes(ByteArray(0)).bytes(payload).toByteArray()

    fun sign1(protected: ByteArray, payload: ByteArray, rawSignature: ByteArray): ByteArray =
        CborWriter().tag(COSE_SIGN1).array(4).bytes(protected).map(0).bytes(payload).bytes(rawSignature).toByteArray()

    class Envelope(val kid: ByteArray, val protected: ByteArray, val payload: ByteArray, val signature: ByteArray) {
        val payloadDigest: ByteArray get() = sha256(payload)

        fun verify(sec1: ByteArray): Boolean {
            if (!keyId(sec1).contentEquals(kid)) return false
            val key = crypto.get(ECDSA).publicKeyDecoder(EC.Curve.P256)
                .decodeFromByteArrayBlocking(EC.PublicKey.Format.RAW, sec1)
            return key.signatureVerifier(SHA256, ECDSA.SignatureFormat.RAW)
                .tryVerifySignatureBlocking(sigStructure(protected, payload), signature)
        }
    }

    /** Strict parse, as in Rust: tag 18, empty unprotected header, protected header exactly {1: -9, 4: kid}. */
    fun parse(bytes: ByteArray): Envelope {
        val tagged = cborDecode(bytes) as? Tagged ?: throw ProtocolException("not a tagged COSE_Sign1")
        val parts = tagged.value as? List<*>
        if (tagged.tag != COSE_SIGN1 || parts == null || parts.size != 4) throw ProtocolException("not a COSE_Sign1")
        val protected = parts[0] as? ByteArray ?: throw ProtocolException("protected header")
        if ((parts[1] as? Map<*, *>)?.isEmpty() != true) throw ProtocolException("unprotected header must be empty")
        val payload = parts[2] as? ByteArray ?: throw ProtocolException("payload")
        val signature = parts[3] as? ByteArray ?: throw ProtocolException("signature")
        val kid = (cborDecode(protected) as? Map<*, *>)?.get(4L) as? ByteArray
        if (kid == null || kid.size != 32 || !protectedHeader(kid).contentEquals(protected) || signature.size != 64) {
            throw ProtocolException("protected header must be {1: ESP256, 4: kid}")
        }
        return Envelope(kid, protected, payload, signature)
    }

    fun decisionPayload(req: ApprovalRequest, requestDigest: ByteArray, approverKeyId: ByteArray, approve: Boolean): ByteArray =
        CborWriter().map(10)
            .int(0).int(VERSION)
            .int(1).text("approval_decision")
            .int(2).text(req.deploymentId)
            .int(3).text(req.hostId)
            .int(4).bytes(req.brokerKeyId)
            .int(5).bytes(req.brokerEpoch)
            .int(6).bytes(req.requestId)
            .int(7).bytes(requestDigest)
            .int(8).bytes(approverKeyId)
            .int(9).int(if (approve) 0 else 1)
            .toByteArray()

    fun candidatePayload(publicKey: ByteArray, label: String, pairingProof: ByteArray? = null): ByteArray {
        val w = CborWriter().map(if (pairingProof == null) 4 else 5)
            .int(0).int(VERSION)
            .int(1).text("enrollment_candidate")
            .int(2).bytes(publicKey)
            .int(3).text(label)
        if (pairingProof != null) w.int(4).bytes(pairingProof)
        return w.toByteArray()
    }

    /** HMAC-SHA256 of the public key under the one-time secret of the broker's pairing QR. */
    fun pairingProof(secret: ByteArray, publicKey: ByteArray): ByteArray =
        crypto.get(HMAC).keyDecoder(SHA256).decodeFromByteArrayBlocking(HMAC.Key.Format.RAW, secret)
            .signatureGenerator().generateSignatureBlocking(publicKey)

    /** The payload of a message, after checking its version and type. */
    fun fields(payload: ByteArray, type: String): Map<Long, Any> {
        @Suppress("UNCHECKED_CAST")
        val map = cborDecode(payload) as? Map<Long, Any> ?: throw ProtocolException("payload must be a map")
        if (map[0L] != VERSION || map[1L] != type) throw ProtocolException("expected $type v$VERSION")
        return map
    }

    /** Android Keystore signs in ASN.1 DER; COSE wants r || s, 32 bytes each. */
    fun derToRaw(der: ByteArray): ByteArray {
        var i = 0
        fun byte() = (der.getOrNull(i++) ?: throw ProtocolException("truncated DER signature")).toInt() and 0xff
        fun length(): Int = byte().let { if (it == 0x81) byte() else it }
        fun integer(): ByteArray {
            if (byte() != 0x02) throw ProtocolException("DER INTEGER expected")
            val n = length()
            if (n > der.size - i) throw ProtocolException("truncated DER signature")
            val value = der.copyOfRange(i, i + n).dropWhile { it == 0.toByte() }.toByteArray().also { i += n }
            if (value.size > 32) throw ProtocolException("DER integer too large")
            return ByteArray(32 - value.size) + value
        }
        if (byte() != 0x30) throw ProtocolException("DER SEQUENCE expected")
        length()
        return integer() + integer()
    }
}

class ProtocolException(message: String) : Exception(message)

sealed interface Operation {
    /** One line for lists and the biometric prompt. */
    val summary: String

    class ServiceRestart(val serviceName: String) : Operation {
        override val summary get() = "$serviceName を再起動"
    }

    /**
     * An execution plan the broker fixed before signing: exactly this runs.
     * [listed] is false when the host's policy allows it only through "*".
     * With a script, [executable] is its interpreter and the worker runs a copy
     * of [scriptText] at [scriptPath]. [scriptSummary] is the requester's own
     * account of a long script: nothing checks it against the text.
     */
    class ProcessRun(
        val executable: String,
        val executableDigest: ByteArray,
        val commandLine: String,
        val workingDirectory: String,
        val listed: Boolean,
        val stdin: String?,
        val scriptPath: String?,
        val scriptText: String?,
        val scriptSummary: String?,
    ) : Operation {
        private val program get() = executable.substringAfterLast('\\')
        override val summary get() =
            if (scriptText != null) "スクリプトを管理者として実行（$program）" else "$program を管理者として実行"
    }

    companion object {
        /** A field this app does not know could change what runs without being shown, so it refuses. */
        private fun Map<Long, Any>.only(vararg keys: Long) = apply {
            if (!keys.toSet().containsAll(this.keys)) throw ProtocolException("unknown operation field")
        }

        fun decode(m: Map<Long, Any>): Operation = when (val type = m[0L]) {
            "windows.service.restart" -> ServiceRestart(m.only(0, 1).text(1))
            "windows.process.run" -> {
                m.only(0, 2, 3, 4, 5, 6, 7, 8, 9, 10)
                if ((8L in m) != (9L in m) || (10L in m && 9L !in m)) {
                    throw ProtocolException("a script needs its path and text, and a summary needs a script")
                }
                ProcessRun(
                    m.text(2),
                    m.bytes(3, 32),
                    m.text(4),
                    m.text(5),
                    m[6L] as? Boolean ?: throw ProtocolException("field 6 must be a boolean"),
                    if (7L in m) m.text(7) else null,
                    if (8L in m) m.text(8) else null,
                    if (9L in m) m.text(9) else null,
                    if (10L in m) m.text(10) else null,
                )
            }
            else -> throw ProtocolException("unknown operation $type")
        }
    }
}

class ApprovalRequest(
    val deploymentId: String,
    val hostId: String,
    val brokerKeyId: ByteArray,
    val brokerEpoch: ByteArray,
    val requestId: ByteArray,
    val callerSid: String,
    val operation: Operation,
    val executionIdentity: String,
    val issuedAt: Long,
    val expiresAt: Long,
) {
    companion object {
        fun decode(payload: ByteArray): ApprovalRequest {
            val m = Protocol.fields(payload, "approval_request")
            val caller = m[7L] as? Map<*, *> ?: throw ProtocolException("caller")
            @Suppress("UNCHECKED_CAST")
            val operation = m[8L] as? Map<Long, Any> ?: throw ProtocolException("operation")
            return ApprovalRequest(
                deploymentId = m.text(2),
                hostId = m.text(3),
                brokerKeyId = m.bytes(4, 32),
                brokerEpoch = m.bytes(5, 16),
                requestId = m.bytes(6, 16),
                callerSid = caller[0L] as? String ?: throw ProtocolException("caller sid"),
                operation = Operation.decode(operation),
                executionIdentity = m.text(9),
                issuedAt = m.uint(12),
                expiresAt = m.uint(13),
            )
        }
    }
}

class BrokerReceipt(val requestId: ByteArray, val revision: Long, val state: String, val detail: String?) {
    /** As `State::is_terminal` in Rust: no later receipt will follow. */
    val isTerminal get() = state !in setOf("pending", "dispatch_committed", "executing")

    companion object {
        fun decode(payload: ByteArray): BrokerReceipt {
            val m = Protocol.fields(payload, "broker_receipt")
            return BrokerReceipt(m.bytes(5, 16), m.uint(8), m.text(9), m[10L] as? String)
        }
    }
}

private fun Map<Long, Any>.text(k: Long) = this[k] as? String ?: throw ProtocolException("field $k must be text")
private fun Map<Long, Any>.uint(k: Long) = (this[k] as? Long)?.takeIf { it >= 0 } ?: throw ProtocolException("field $k must be uint")
private fun Map<Long, Any>.bytes(k: Long, size: Int) =
    (this[k] as? ByteArray)?.takeIf { it.size == size } ?: throw ProtocolException("field $k must be $size bytes")

private const val HEX = "0123456789abcdef"

fun hexEncode(b: ByteArray): String = buildString(b.size * 2) {
    b.forEach { append(HEX[(it.toInt() shr 4) and 0xf]).append(HEX[it.toInt() and 0xf]) }
}

fun hexDecode(s: String): ByteArray {
    require(s.length % 2 == 0) { "odd hex length" }
    return ByteArray(s.length / 2) { s.substring(2 * it, 2 * it + 2).toInt(16).toByte() }
}
