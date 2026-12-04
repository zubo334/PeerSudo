package dev.peersudo.approver

import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
import kotlinx.coroutines.suspendCancellableCoroutine

/**
 * The approver signing key (spec 12.1), implemented per OS so the private key
 * stays in the Keystore or Secure Enclave: P-256, a biometric check for every
 * signature, invalidated when biometrics change. Release builds refuse keys
 * without hardware protection.
 */
interface ApproverKeys {
    fun exists(): Boolean

    @Throws(Exception::class)
    fun generate()

    fun delete()

    /** SEC1 uncompressed public key, 65 bytes. */
    @Throws(Exception::class)
    fun publicKey(): ByteArray

    /** Where the key lives, e.g. "StrongBox", "TEE", "Secure Enclave" or "software". */
    fun securityLevel(): String

    /** Shows the biometric prompt for this one signature; [done] gets the raw r || s or an error message. */
    fun sign(title: String, subtitle: String, message: ByteArray, done: (ByteArray?, String?) -> Unit)
}

/** Reads one QR code with the camera. */
interface QrScanner {
    /** [done] gets the code's text, or an error message; both null when the user cancels. */
    fun scan(done: (String?, String?) -> Unit)
}

/** Push notifications (FCM on Android). Null where the app only polls. */
interface Push {
    /** Starts registration; false when this build has no push setup. */
    fun refresh(): Boolean
}

suspend fun ApproverKeys.signWithBiometrics(title: String, subtitle: String, message: ByteArray): ByteArray =
    suspendCancellableCoroutine { cont ->
        sign(title, subtitle, message) { signature, error ->
            if (signature != null) cont.resume(signature) else cont.resumeWithException(Exception(error ?: "署名できませんでした"))
        }
    }
