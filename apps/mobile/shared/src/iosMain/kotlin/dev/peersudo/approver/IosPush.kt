package dev.peersudo.approver

import kotlinx.coroutines.MainScope
import kotlinx.coroutines.launch
import platform.Foundation.NSLog

/**
 * APNs gave this iPhone a token (the app delegate passes it on): keep it, and
 * tell the relay which approver key it wakes. The relay sends `apns:` tokens to APNs.
 */
fun onApnsToken(token: ByteArray, keys: ApproverKeys) {
    val settings = AppSettings()
    settings.pushToken = "apns:" + hexEncode(token)
    if (!keys.exists()) return
    MainScope().launch {
        runCatching { registerPush(settings, keys.publicKey()) }
            .onFailure { NSLog("PeerSudo: push token registration failed: %@", it.message ?: it.toString()) }
    }
}
