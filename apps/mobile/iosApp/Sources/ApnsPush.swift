import Shared
import UIKit
import UserNotifications

/// Push notifications through APNs. Like FCM on Android, a notification only says
/// that a request waits: the app fetches and verifies everything from the relay.
final class ApnsPush: NSObject, Push {
    /// Registers again each time, so a new relay or a new key gets the token too.
    func refresh() -> Bool {
        UNUserNotificationCenter.current().requestAuthorization(options: [.alert, .sound]) { _, _ in }
        DispatchQueue.main.async { UIApplication.shared.registerForRemoteNotifications() }
        return true
    }
}

/// Receives the APNs token, which iOS hands only to the app delegate.
final class AppDelegate: NSObject, UIApplicationDelegate {
    func application(_ application: UIApplication, didRegisterForRemoteNotificationsWithDeviceToken deviceToken: Data) {
        IosPushKt.onApnsToken(token: deviceToken.kotlin, keys: SecureEnclaveKeys())
    }

    func application(_ application: UIApplication, didFailToRegisterForRemoteNotificationsWithError error: Error) {
        NSLog("PeerSudo: APNs registration failed: %@", error.localizedDescription)
    }
}
