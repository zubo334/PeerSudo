@file:OptIn(ExperimentalEncodingApi::class)

package dev.peersudo.approver

import kotlin.io.encoding.Base64
import kotlin.io.encoding.ExperimentalEncodingApi
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

/** Milestone M0: this code and the Rust broker agree on every byte (specs/test-vectors/v1.json). */
class ProtocolTest {
    private val v = Json.parseToJsonElement(VECTORS_JSON).jsonObject
    private fun bytes(key: String) = hexDecode(v.getValue(key).jsonPrimitive.content)
    private val pin = Pin("home", "my-pc", Base64.encode(bytes("broker_public_key")))
    private val requestId = "01".repeat(16)

    private fun pending() = verifyPending(listOf(pin), listOf(requestId to bytes("request"))).single()

    @Test
    fun rustRequestVerifiesAndDecodes() {
        val p = pending()
        assertEquals("sshd", (p.request.operation as Operation.ServiceRestart).serviceName)
        assertEquals("delegated_service_account", p.request.executionIdentity)
        assertEquals("S-1-5-21-1-2-3-1001", p.request.callerSid)
        assertEquals(1_796_210_120L, p.request.expiresAt)
        assertContentEquals(bytes("request_digest"), p.digest)
    }

    @Test
    fun rustRunRequestShowsTheWholePlanAndDecidesByteForByte() {
        val p = verifyPending(listOf(pin), listOf("02".repeat(16) to bytes("run_request"))).single()
        val run = p.request.operation as Operation.ProcessRun
        val script = """C:\Windows\SystemTemp\PeerSudo\02020202020202020202020202020202\script.ps1"""
        assertEquals("""C:\Program Files\PowerShell\7\pwsh.exe""", run.executable)
        assertContentEquals(ByteArray(32) { 0xab.toByte() }, run.executableDigest)
        assertEquals(""""C:\Program Files\PowerShell\7\pwsh.exe" -NoProfile -File $script "two words"""", run.commandLine)
        assertEquals("""C:\Users\me""", run.workingDirectory)
        assertEquals(false, run.listed)
        assertEquals("y\n", run.stdin)
        assertEquals(script, run.scriptPath)
        assertEquals("Restart-Service sshd\r\n# 再起動\r\n", run.scriptText)
        assertEquals("sshd を再起動する", run.scriptSummary)
        assertEquals("requester_elevated", p.request.executionIdentity)
        assertContentEquals(bytes("run_request_digest"), p.digest)
        val rust = Protocol.parse(bytes("run_decision_approve"))
        assertContentEquals(rust.payload, unsignedDecision(p, bytes("approver_public_key"), approve = true).payload)
    }

    @Test
    fun decisionEncodingMatchesRustByteForByte() {
        for ((key, approve) in listOf("decision_approve" to true, "decision_reject" to false)) {
            val rust = Protocol.parse(bytes(key))
            val ours = unsignedDecision(pending(), bytes("approver_public_key"), approve)
            assertContentEquals(rust.protected, ours.protected)
            assertContentEquals(rust.payload, ours.payload)
            assertContentEquals(bytes(key), ours.seal(rust.signature))
            assertTrue(rust.verify(bytes("approver_public_key")), "Rust signature verifies here")
        }
    }

    @Test
    fun candidateEncodingMatchesRust() {
        val rust = Protocol.parse(bytes("enrollment_candidate"))
        val ours = unsignedCandidate(bytes("approver_public_key"), "pixel")
        assertContentEquals(rust.payload, ours.payload)
        assertContentEquals(rust.protected, ours.protected)
    }

    @Test
    fun pairedCandidateEncodingMatchesRust() {
        val rust = Protocol.parse(bytes("enrollment_candidate_paired"))
        val ours = unsignedCandidate(bytes("approver_public_key"), "pixel", bytes("pairing_secret"))
        assertContentEquals(rust.payload, ours.payload)
    }

    @Test
    fun receiptVerifiesAgainstPin() {
        val receipt = latestReceipt(pin, listOf(bytes("receipt")))!!
        assertEquals("succeeded", receipt.state)
        assertEquals("running", receipt.detail)
        val wrongKey = Pin("home", "my-pc", Base64.encode(bytes("approver_public_key")))
        assertNull(latestReceipt(wrongKey, listOf(bytes("receipt"))))
    }

    @Test
    fun relayTamperingIsDropped() {
        val request = bytes("request")
        for (i in request.indices) {
            val bad = request.copyOf().also { it[i] = (it[i].toInt() xor 1).toByte() }
            assertTrue(verifyPending(listOf(pin), listOf(requestId to bad)).isEmpty(), "byte $i")
        }
        val otherHost = Pin("home", "other-pc", pin.brokerPublicKey)
        assertTrue(verifyPending(listOf(otherHost), listOf(requestId to request)).isEmpty())
        assertTrue(verifyPending(listOf(pin), listOf("02".repeat(16) to request)).isEmpty())
        assertTrue(verifyPending(emptyList(), listOf(requestId to request)).isEmpty())
    }

    @Test
    fun identityTokenPinsTheBroker() {
        val json = """{"broker_public_key":"${pin.brokerPublicKey}","deployment_id":"home","host_id":"my-pc"}"""
        val pinned = Pin.fromToken(Base64.encode(json.encodeToByteArray()))
        assertContentEquals(bytes("broker_key_id"), pinned.keyId)
        assertNull(Pin.relayIn(Base64.encode(json.encodeToByteArray())))
        val withRelay = json.dropLast(1) + ""","relay":"https://relay.example.ts.net"}"""
        assertEquals("https://relay.example.ts.net", Pin.relayIn(Base64.encode(withRelay.encodeToByteArray())))
    }

    @Test
    fun derSignaturesBecomeRawRs() {
        val raw = Protocol.parse(bytes("decision_approve")).signature
        fun integer(part: ByteArray): ByteArray {
            val minimal = part.dropWhile { it == 0.toByte() }.toByteArray()
            val value = if (minimal[0] < 0) byteArrayOf(0) + minimal else minimal
            return byteArrayOf(0x02, value.size.toByte()) + value
        }
        val body = integer(raw.copyOfRange(0, 32)) + integer(raw.copyOfRange(32, 64))
        assertContentEquals(raw, Protocol.derToRaw(byteArrayOf(0x30, body.size.toByte()) + body))
    }
}
