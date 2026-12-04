import Shared
import SwiftUI

@main
struct PeerSudoApp: App {
    var body: some Scene {
        WindowGroup {
            ComposeView().ignoresSafeArea(.keyboard)
        }
    }
}

/// Hosts the shared Compose UI with this app's Secure Enclave key.
struct ComposeView: UIViewControllerRepresentable {
    func makeUIViewController(context: Context) -> UIViewController {
        MainViewControllerKt.MainViewController(keys: SecureEnclaveKeys())
    }

    func updateUIViewController(_ uiViewController: UIViewController, context: Context) {}
}
