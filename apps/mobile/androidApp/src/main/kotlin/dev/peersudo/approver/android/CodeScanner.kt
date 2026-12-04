package dev.peersudo.approver.android

import android.app.Activity
import com.google.mlkit.vision.barcode.common.Barcode
import com.google.mlkit.vision.codescanner.GmsBarcodeScannerOptions
import com.google.mlkit.vision.codescanner.GmsBarcodeScanning
import dev.peersudo.approver.QrScanner

/** Google Code Scanner: Play services shows the camera, so the app needs no camera permission. */
class CodeScanner(private val activity: Activity) : QrScanner {
    override fun scan(done: (String?, String?) -> Unit) {
        val options = GmsBarcodeScannerOptions.Builder().setBarcodeFormats(Barcode.FORMAT_QR_CODE).build()
        GmsBarcodeScanning.getClient(activity, options).startScan()
            .addOnSuccessListener { done(it.rawValue, null) }
            .addOnCanceledListener { done(null, null) }
            .addOnFailureListener { done(null, it.message ?: it.toString()) }
    }
}
