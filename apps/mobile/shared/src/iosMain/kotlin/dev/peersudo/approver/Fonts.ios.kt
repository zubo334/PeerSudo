package dev.peersudo.approver

import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.platform.Font
import kotlinx.cinterop.ExperimentalForeignApi
import kotlinx.cinterop.addressOf
import kotlinx.cinterop.usePinned
import platform.Foundation.NSBundle
import platform.Foundation.NSData
import platform.Foundation.dataWithContentsOfFile
import platform.posix.memcpy

internal actual val sansFamily = bundled(FontFamily.Default, "arimo_regular" to FontWeight.Normal, "arimo_bold" to FontWeight.Bold)
internal actual val monoFamily = bundled(FontFamily.Monospace, "jetbrains_mono_regular" to FontWeight.Normal, "jetbrains_mono_medium" to FontWeight.Medium)

/** Reads the .ttf files the Xcode project copies into the app (from androidMain/res/font); the system's [fallback] if one is missing. */
@OptIn(ExperimentalForeignApi::class)
private fun bundled(fallback: FontFamily, vararg fonts: Pair<String, FontWeight>): FontFamily =
    FontFamily(
        fonts.map { (name, weight) ->
            val path = NSBundle.mainBundle.pathForResource(name, "ttf") ?: return fallback
            val data = NSData.dataWithContentsOfFile(path) ?: return fallback
            val bytes = ByteArray(data.length.toInt())
            bytes.usePinned { memcpy(it.addressOf(0), data.bytes, data.length) }
            Font(name, bytes, weight)
        },
    )
