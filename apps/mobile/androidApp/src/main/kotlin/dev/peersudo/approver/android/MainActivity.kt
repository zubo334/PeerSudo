package dev.peersudo.approver.android

import android.Manifest
import android.graphics.Color
import android.os.Build
import android.os.Bundle
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts.RequestMultiplePermissions
import androidx.compose.runtime.mutableIntStateOf
import androidx.fragment.app.FragmentActivity
import dev.peersudo.approver.AndroidApproverKeys
import dev.peersudo.approver.App

class MainActivity : FragmentActivity() {
    private val askPermissions = registerForActivityResult(RequestMultiplePermissions()) {}

    /** A connection kept while in the background may have died silently: the screens reconnect on each resume. */
    private val resumed = mutableIntStateOf(0)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // The screens are always light, so the bar icons are always dark, also in the system's dark mode.
        val bars = SystemBarStyle.light(Color.TRANSPARENT, Color.TRANSPARENT)
        enableEdgeToEdge(bars, bars)
        val wanted = buildList {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) add(Manifest.permission.POST_NOTIFICATIONS)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.CINNAMON_BUN) add(Manifest.permission.ACCESS_LOCAL_NETWORK)
        }
        if (wanted.isNotEmpty()) askPermissions.launch(wanted.toTypedArray())
        setContent { App(AndroidApproverKeys(this), FcmPush(), CodeScanner(this), Build.MODEL, resumed.intValue) }
    }

    override fun onResume() {
        super.onResume()
        resumed.intValue++
    }
}
