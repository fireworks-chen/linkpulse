package dev.linkpulse.android.ui

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Snackbar
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.linkpulse.android.tools.SafFileTransferBridge
import dev.linkpulse.android.ui.screens.DeviceDetailScreen
import dev.linkpulse.android.ui.screens.DeviceListScreen
import dev.linkpulse.android.ui.screens.LanPairScreen
import dev.linkpulse.android.ui.screens.RemoteSessionScreen
import dev.linkpulse.android.ui.screens.RemoteTerminalScreen
import dev.linkpulse.android.ui.screens.TransferQueueScreen

@Composable
fun LinkPulseApp(viewModel: LinkPulseViewModel) {
    val state by viewModel.uiState.collectAsStateWithLifecycle()

    // Android Storage Access Framework document picker (`ActivityResultContracts.OpenDocument`)
    val safPickerLauncher = rememberLauncherForActivityResult(
        contract = SafFileTransferBridge.createDocumentPickerContract()
    ) { uri ->
        if (uri != null) {
            viewModel.handleSafFileSelected(uri)
        }
    }

    Box(modifier = Modifier.fillMaxSize()) {
        when (val route = state.route) {
            is AndroidRoute.DeviceList -> {
                DeviceListScreen(
                    state = state,
                    onRefresh = viewModel::refreshDevices,
                    onOpenPair = { viewModel.navigateTo(AndroidRoute.LanPair()) },
                    onSelectDevice = { id -> viewModel.navigateTo(AndroidRoute.DeviceDetail(id)) }
                )
            }

            is AndroidRoute.DeviceDetail -> {
                val device = state.devices.firstOrNull { it.deviceId == route.deviceId }
                if (device == null) {
                    LaunchedEffect(route.deviceId) {
                        viewModel.navigateTo(AndroidRoute.DeviceList)
                    }
                } else {
                    DeviceDetailScreen(
                        device = device,
                        onBack = { viewModel.navigateTo(AndroidRoute.DeviceList) },
                        onConnect = { quality, viewOnly, requestTools ->
                            viewModel.startSession(device, quality, viewOnly, requestTools)
                        },
                        onOpenTerminal = { viewModel.navigateTo(AndroidRoute.Terminal(device.deviceId)) },
                        onOpenTransfers = { viewModel.navigateTo(AndroidRoute.TransferQueue(device.deviceId)) },
                        onRevokeTrust = { viewModel.revokeHost(device.deviceId) }
                    )
                }
            }

            is AndroidRoute.LanPair -> {
                LanPairScreen(
                    prefillQrUri = route.prefillQrUri,
                    discoveredLanHosts = state.lanHosts,
                    pairingInProgress = state.pairingInProgress,
                    onBack = { viewModel.navigateTo(AndroidRoute.DeviceList) },
                    onSubmitPair = viewModel::redeemLanPair
                )
            }

            is AndroidRoute.RemoteSession -> {
                val session = state.activeSession
                if (session == null) {
                    LaunchedEffect(Unit) {
                        viewModel.navigateTo(AndroidRoute.DeviceList)
                    }
                } else {
                    RemoteSessionScreen(
                        session = session,
                        networkRecovery = state.networkRecovery,
                        decoder = viewModel.videoDecoder,
                        onTouchEvent = viewModel::sendNormalizedTouch,
                        onMouseAbsEvent = viewModel::sendAbsoluteMouse,
                        onKeyTap = viewModel::sendKeyTap,
                        onToggleViewOnly = viewModel::toggleViewOnly,
                        onToggleMute = viewModel::toggleMute,
                        onTogglePointerMode = viewModel::togglePointerMode,
                        onPickSafFile = { safPickerLauncher.launch(arrayOf("*/*")) },
                        onOpenTerminal = {
                            viewModel.navigateTo(AndroidRoute.Terminal(session.targetDevice.deviceId))
                        },
                        onDisconnect = viewModel::stopSession
                    )
                }
            }

            is AndroidRoute.Terminal -> {
                val deviceName = state.devices.firstOrNull { it.deviceId == route.deviceId }?.name
                    ?: route.deviceId
                RemoteTerminalScreen(
                    deviceName = deviceName,
                    activeTerminal = state.activeTerminal,
                    outputLines = state.terminalOutputLines,
                    onBack = {
                        if (state.activeSession != null) {
                            viewModel.navigateTo(AndroidRoute.RemoteSession)
                        } else {
                            viewModel.navigateTo(AndroidRoute.DeviceDetail(route.deviceId))
                        }
                    },
                    onOpenTerminal = { viewModel.openTerminal(route.deviceId) },
                    onSendCommand = viewModel::writeTerminalInput,
                    onSendCtrlC = { viewModel.writeTerminalInput("\u0003") },
                    onResize = viewModel::resizeTerminal,
                    onCloseTerminal = viewModel::closeTerminal
                )
            }

            is AndroidRoute.TransferQueue -> {
                val deviceName = state.devices.firstOrNull { it.deviceId == route.deviceId }?.name
                    ?: route.deviceId
                TransferQueueScreen(
                    deviceName = deviceName,
                    transfers = state.transfers,
                    onBack = {
                        if (state.activeSession != null) {
                            viewModel.navigateTo(AndroidRoute.RemoteSession)
                        } else {
                            viewModel.navigateTo(AndroidRoute.DeviceDetail(route.deviceId))
                        }
                    },
                    onLaunchSafPicker = { safPickerLauncher.launch(arrayOf("*/*")) },
                    onSyncClipboardText = { text -> viewModel.syncClipboardText(route.deviceId, text) }
                )
            }
        }

        state.statusBanner?.let { banner ->
            Snackbar(
                modifier = Modifier
                    .align(Alignment.BottomCenter)
                    .padding(16.dp),
                action = {
                    TextButton(onClick = viewModel::dismissBanner) {
                        Text("知道了")
                    }
                }
            ) {
                Text(banner)
            }
        }
    }
}
