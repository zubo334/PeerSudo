package dev.peersudo.approver

import androidx.compose.ui.window.ComposeUIViewController
import platform.UIKit.UIDevice
import platform.UIKit.UIViewController

/** Entry point for the iOS app. The Secure Enclave key, the QR scanner and APNs live in Swift (iosApp). */
fun MainViewController(keys: ApproverKeys, scanner: QrScanner, push: Push): UIViewController =
    ComposeUIViewController { App(keys, push = push, scanner = scanner, deviceName = UIDevice.currentDevice.name) }
