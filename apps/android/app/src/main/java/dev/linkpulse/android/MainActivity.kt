package dev.linkpulse.android

import android.content.Intent
import android.os.Bundle
import android.view.KeyEvent
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import dev.linkpulse.android.model.AndroidKeyMapper
import dev.linkpulse.android.model.RemoteKeyModifiers
import dev.linkpulse.android.ui.AndroidRoute
import dev.linkpulse.android.ui.LinkPulseApp
import dev.linkpulse.android.ui.LinkPulseViewModel
import dev.linkpulse.android.ui.theme.LinkPulseTheme

/**
 * Single-activity pure-controller entry point for LinkPulse Android.
 *
 * - Forwards `linkpulse://pair?...` deep links directly into the SPKI-pinned pairing screen.
 * - Forwards hardware Bluetooth/USB keyboard events during active sessions through
 *   [AndroidKeyMapper] -> `lp_ffi_send_key`.
 */
class MainActivity : ComponentActivity() {

    private val viewModel: LinkPulseViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        handleDeepLinkIntent(intent)

        setContent {
            LinkPulseTheme {
                LinkPulseApp(viewModel = viewModel)
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleDeepLinkIntent(intent)
    }

    override fun dispatchKeyEvent(event: KeyEvent): Boolean {
        val state = viewModel.uiState.value
        if (state.route is AndroidRoute.RemoteSession && state.activeSession != null) {
            val mapped = AndroidKeyMapper.androidKeyCodeToVk(event.keyCode)
            if (mapped != null && (event.action == KeyEvent.ACTION_DOWN || event.action == KeyEvent.ACTION_UP)) {
                var mods = 0
                if (event.isShiftPressed) mods = mods or RemoteKeyModifiers.SHIFT.toInt()
                if (event.isCtrlPressed) mods = mods or RemoteKeyModifiers.CTRL.toInt()
                if (event.isAltPressed) mods = mods or RemoteKeyModifiers.ALT.toInt()
                if (event.isMetaPressed) mods = mods or RemoteKeyModifiers.META.toInt()
                if (mapped.extended) mods = mods or RemoteKeyModifiers.EXTENDED.toInt()

                viewModel.sendRemoteKey(
                    vkCode = mapped.vkCode,
                    pressed = event.action == KeyEvent.ACTION_DOWN,
                    modifiers = mods.toByte()
                )
                return true
            }
        }
        return super.dispatchKeyEvent(event)
    }

    private fun handleDeepLinkIntent(intent: Intent?) {
        val data = intent?.data ?: return
        if (data.scheme == "linkpulse" && data.host == "pair") {
            viewModel.openPairFromDeepLink(data.toString())
        }
    }
}
