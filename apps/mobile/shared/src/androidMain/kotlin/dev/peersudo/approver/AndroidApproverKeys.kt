package dev.peersudo.approver

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.lifecycleScope
import androidx.lifecycle.withResumed
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import kotlinx.coroutines.launch

/** The Keystore side of the approver key; usable without an activity (e.g. from the push service). */
object AndroidKeystore {
    private const val ALIAS = "peersudo-approver"

    /** X.509 SubjectPublicKeyInfo header for an uncompressed P-256 point. */
    private val P256_SPKI_PREFIX = hexDecode("3059301306072a8648ce3d020106082a8648ce3d030107034200")

    private fun keyStore() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    fun exists() = keyStore().containsAlias(ALIAS)

    fun delete() = keyStore().deleteEntry(ALIAS)

    fun publicKey(): ByteArray {
        val spki = keyStore().getCertificate(ALIAS).publicKey.encoded
        if (spki.size != 91 || !spki.copyOfRange(0, 26).contentEquals(P256_SPKI_PREFIX)) {
            throw ProtocolException("not an uncompressed P-256 key")
        }
        return spki.copyOfRange(26, 91)
    }

    fun privateKey() = keyStore().getKey(ALIAS, null) as PrivateKey

    /** StrongBox when the device has it, else TEE. Release builds refuse a software-only key (spec 12.1). */
    fun generate(context: Context) {
        fun spec(strongBox: Boolean) = KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setUserAuthenticationRequired(true)
            .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
            .setInvalidatedByBiometricEnrollment(true)
            .setIsStrongBoxBacked(strongBox)
            .build()
        val generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
        val strongBox = context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)
        try {
            generator.initialize(spec(strongBox))
            generator.generateKeyPair()
        } catch (e: StrongBoxUnavailableException) {
            generator.initialize(spec(false))
            generator.generateKeyPair()
        }
        val debuggable = context.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0
        if (securityLevel() == "software" && !debuggable) {
            delete()
            throw IllegalStateException("この端末ではハードウェアで守られた鍵を作れません。")
        }
    }

    fun securityLevel(): String {
        val key = privateKey()
        val info = KeyFactory.getInstance(key.algorithm, "AndroidKeyStore").getKeySpec(key, KeyInfo::class.java)
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) {
            @Suppress("DEPRECATION")
            return if (info.isInsideSecureHardware) "hardware" else "software"
        }
        return when (info.securityLevel) {
            KeyProperties.SECURITY_LEVEL_STRONGBOX -> "StrongBox"
            KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> "TEE"
            KeyProperties.SECURITY_LEVEL_SOFTWARE -> "software"
            else -> "unknown"
        }
    }
}

class AndroidApproverKeys(private val activity: FragmentActivity) : ApproverKeys {
    override fun exists() = AndroidKeystore.exists()
    override fun generate() = AndroidKeystore.generate(activity)
    override fun delete() = AndroidKeystore.delete()
    override fun publicKey() = AndroidKeystore.publicKey()
    override fun securityLevel() = AndroidKeystore.securityLevel()

    /**
     * BiometricPrompt bound to exactly this signature (CryptoObject). After a
     * biometric change initSign throws KeyPermanentlyInvalidatedException and
     * the key has to be recreated and enrolled again.
     */
    override fun sign(title: String, subtitle: String, message: ByteArray, done: (ByteArray?, String?) -> Unit) {
        val signature = try {
            Signature.getInstance("SHA256withECDSA").apply { initSign(AndroidKeystore.privateKey()) }
        } catch (e: Exception) {
            return done(null, e.message)
        }
        val callback = object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                runCatching {
                    val s = result.cryptoObject?.signature ?: error("no signature after authentication")
                    s.update(message)
                    Protocol.derToRaw(s.sign())
                }.fold({ done(it, null) }, { done(null, it.message) })
            }

            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) = done(null, errString.toString())
        }
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle(title)
            .setSubtitle(subtitle)
            .setNegativeButtonText("キャンセル")
            .setAllowedAuthenticators(BIOMETRIC_STRONG)
            .build()
        // Right after another activity closes (the QR scanner) this one is not resumed yet,
        // and BiometricPrompt then refuses to start without ever calling back.
        activity.lifecycleScope.launch {
            activity.lifecycle.withResumed {
                BiometricPrompt(activity, ContextCompat.getMainExecutor(activity), callback)
                    .authenticate(info, BiometricPrompt.CryptoObject(signature))
            }
        }
    }
}
