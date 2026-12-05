import Shared
import SwiftUI

@main
struct PeerSudoApp: App {
    @UIApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate

    var body: some Scene {
        WindowGroup {
            ComposeView().ignoresSafeArea(.keyboard)
        }
    }
}

/// Hosts the shared Compose UI with this app's Secure Enclave key, QR scanner and APNs.
struct ComposeView: UIViewControllerRepresentable {
    func makeUIViewController(context: Context) -> UIViewController {
        MainViewControllerKt.MainViewController(keys: SecureEnclaveKeys(), scanner: QrCodeScanner(), push: ApnsPush())
    }

    func updateUIViewController(_ uiViewController: UIViewController, context: Context) {}
}
