package dev.peersudo.approver.android

import android.Manifest
import android.os.Build
import android.os.Bundle
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts.RequestPermission
import androidx.compose.runtime.mutableIntStateOf
import androidx.fragment.app.FragmentActivity
import dev.peersudo.approver.AndroidApproverKeys
import dev.peersudo.approver.App

class MainActivity : FragmentActivity() {
    private val askNotifications = registerForActivityResult(RequestPermission()) {}

    /** A connection kept while in the background may have died silently: the screens reconnect on each resume. */
    private val resumed = mutableIntStateOf(0)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) askNotifications.launch(Manifest.permission.POST_NOTIFICATIONS)
        setContent { App(AndroidApproverKeys(this), FcmPush(), CodeScanner(this), Build.MODEL, resumed.intValue) }
    }

    override fun onResume() {
        super.onResume()
        resumed.intValue++
    }
}
