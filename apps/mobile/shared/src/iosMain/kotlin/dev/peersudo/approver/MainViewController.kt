package dev.peersudo.approver

import androidx.compose.ui.window.ComposeUIViewController
import platform.UIKit.UIDevice
import platform.UIKit.UIViewController

/** Entry point for the iOS app. The Secure Enclave key and the QR scanner live in Swift (iosApp). */
fun MainViewController(keys: ApproverKeys, scanner: QrScanner): UIViewController =
    ComposeUIViewController { App(keys, push = null, scanner = scanner, deviceName = UIDevice.currentDevice.name) }
