package dev.peersudo.approver

import androidx.compose.ui.window.ComposeUIViewController
import platform.UIKit.UIDevice
import platform.UIKit.UIViewController

/** Entry point for the iOS app. The Secure Enclave key lives in Swift (iosApp) and is passed in. */
fun MainViewController(keys: ApproverKeys): UIViewController =
    ComposeUIViewController { App(keys, push = null, deviceName = UIDevice.currentDevice.name) }
