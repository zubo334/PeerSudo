import AVFoundation
import Shared
import UIKit
import VisionKit

/// Reads the broker's QR code with VisionKit's live scanner; swiping it away cancels.
final class QrCodeScanner: NSObject, QrScanner, DataScannerViewControllerDelegate, UIAdaptivePresentationControllerDelegate {
    private var done: ((String?, String?) -> Void)?

    func scan(done: @escaping (String?, String?) -> Void) {
        if AVCaptureDevice.authorizationStatus(for: .video) == .notDetermined {
            AVCaptureDevice.requestAccess(for: .video) { _ in
                DispatchQueue.main.async { self.scan(done: done) }
            }
            return
        }
        guard DataScannerViewController.isSupported, DataScannerViewController.isAvailable else {
            done(nil, "カメラを使えません。設定で PeerSudo にカメラを許可しているか確かめてください。")
            return
        }
        guard let top = Self.topViewController() else {
            done(nil, "読み取りの画面を開けませんでした。")
            return
        }
        let scanner = DataScannerViewController(recognizedDataTypes: [.barcode(symbologies: [.qr])], isHighlightingEnabled: true)
        scanner.delegate = self
        scanner.presentationController?.delegate = self
        self.done = done
        top.present(scanner, animated: true) { try? scanner.startScanning() }
    }

    func dataScanner(_ dataScanner: DataScannerViewController, didAdd addedItems: [RecognizedItem], allItems: [RecognizedItem]) {
        for case .barcode(let code) in addedItems {
            if let text = code.payloadStringValue {
                close(dataScanner, text, nil)
                return
            }
        }
    }

    func dataScanner(_ dataScanner: DataScannerViewController, becameUnavailableWithError error: DataScannerViewController.ScanningUnavailable) {
        close(dataScanner, nil, error.localizedDescription)
    }

    func presentationControllerDidDismiss(_ presentationController: UIPresentationController) {
        finish(nil, nil)
    }

    private func close(_ scanner: DataScannerViewController, _ text: String?, _ error: String?) {
        scanner.stopScanning()
        scanner.dismiss(animated: true)
        finish(text, error)
    }

    /// Reports once: the scanner can still call back while it closes.
    private func finish(_ text: String?, _ error: String?) {
        let done = self.done
        self.done = nil
        done?(text, error)
    }

    private static func topViewController() -> UIViewController? {
        var top = UIApplication.shared.connectedScenes
            .compactMap { ($0 as? UIWindowScene)?.keyWindow }
            .first?.rootViewController
        while let presented = top?.presentedViewController {
            top = presented
        }
        return top
    }
}
