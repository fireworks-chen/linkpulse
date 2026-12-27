package dev.linkpulse.android.ui.screens

import android.annotation.SuppressLint
import android.view.MotionEvent
import android.view.SurfaceHolder
import android.view.SurfaceView
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.background
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CallEnd
import androidx.compose.material.icons.filled.FolderOpen
import androidx.compose.material.icons.filled.Keyboard
import androidx.compose.material.icons.filled.Mouse
import androidx.compose.material.icons.filled.Terminal
import androidx.compose.material.icons.filled.TouchApp
import androidx.compose.material.icons.filled.Tune
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VolumeOff
import androidx.compose.material.icons.filled.VolumeUp
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.SmallFloatingActionButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import dev.linkpulse.android.model.LpTouchAction
import dev.linkpulse.android.model.RemoteKeyModifiers
import dev.linkpulse.android.model.TouchCoordinateMapper
import dev.linkpulse.android.streaming.MediaCodecSurfaceDecoder
import dev.linkpulse.android.streaming.NetworkRecoveryState
import dev.linkpulse.android.ui.ActiveSessionUiState
import dev.linkpulse.android.ui.PointerInputMode

/**
 * Fullscreen remote desktop streaming screen:
 * - Zero-copy hardware `MediaCodec` rendering straight into an Android `SurfaceView`.
 * - Multi-touch normalized `[0.0, 1.0]` input (`lp_ffi_send_touch`) + Absolute Mouse mode
 *   (`lp_ffi_send_mouse_abs`) mapped strictly through [TouchCoordinateMapper].
 * - Collapsible floating HUD bar: View-Only / Mute / Virtual Keyboard / SAF File Picker /
 *   Remote Terminal / Disconnect.
 */
@SuppressLint("ClickableViewAccessibility")
@Composable
fun RemoteSessionScreen(
    session: ActiveSessionUiState,
    networkRecovery: NetworkRecoveryState,
    decoder: MediaCodecSurfaceDecoder,
    onTouchEvent: (pointerId: Int, action: LpTouchAction, xNorm: Float, yNorm: Float, pressure: Float) -> Unit,
    onMouseAbsEvent: (x: Short, y: Short, refW: Short, refH: Short) -> Unit,
    onKeyTap: (vkCode: Short, modifiers: Byte) -> Unit,
    onToggleViewOnly: () -> Unit,
    onToggleMute: () -> Unit,
    onTogglePointerMode: () -> Unit,
    onPickSafFile: () -> Unit,
    onOpenTerminal: () -> Unit,
    onDisconnect: () -> Unit
) {
    var hudExpanded by remember { mutableStateOf(true) }
    var showShortcutKeyboard by remember { mutableStateOf(false) }

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(Color.Black)
    ) {
        // Hardware-decoded zero-copy SurfaceView + raw MotionEvent multi-touch hot path
        AndroidView(
            modifier = Modifier.fillMaxSize(),
            factory = { ctx ->
                SurfaceView(ctx).apply {
                    keepScreenOn = true
                    holder.addCallback(object : SurfaceHolder.Callback {
                        override fun surfaceCreated(holder: SurfaceHolder) {
                            decoder.attachSurface(holder.surface)
                        }

                        override fun surfaceChanged(
                            holder: SurfaceHolder,
                            format: Int,
                            width: Int,
                            height: Int
                        ) {
                            decoder.attachSurface(holder.surface)
                        }

                        override fun surfaceDestroyed(holder: SurfaceHolder) {
                            decoder.detachSurface()
                        }
                    })
                }
            },
            update = { surfaceView ->
                surfaceView.setOnTouchListener { view, event ->
                    if (session.viewOnly) {
                        return@setOnTouchListener false
                    }
                    dispatchSurfaceMotionEvent(
                        event = event,
                        viewWidth = view.width.toFloat(),
                        viewHeight = view.height.toFloat(),
                        videoWidth = session.videoWidth,
                        videoHeight = session.videoHeight,
                        pointerMode = session.pointerMode,
                        onTouchEvent = onTouchEvent,
                        onMouseAbsEvent = onMouseAbsEvent
                    )
                    true
                }
            }
        )

        // First-frame connecting overlay (dismissed strictly on `firstFramePresented`)
        if (!session.firstFramePresented) {
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .background(Color.Black.copy(alpha = 0.72f)),
                contentAlignment = Alignment.Center
            ) {
                Surface(
                    shape = RoundedCornerShape(16.dp),
                    color = MaterialTheme.colorScheme.surface.copy(alpha = 0.94f)
                ) {
                    Column(
                        modifier = Modifier.padding(horizontal = 24.dp, vertical = 20.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(12.dp)
                    ) {
                        CircularProgressIndicator()
                        Text(
                            text = "正在连接 ${session.targetDevice.name}",
                            style = MaterialTheme.typography.titleMedium
                        )
                        Text(
                            text = session.phaseMessage,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        TextButton(onClick = onDisconnect) {
                            Text("取消连接", color = MaterialTheme.colorScheme.error)
                        }
                    }
                }
            }
        }

        // Network handover / SPKI-pinned reconnect banner
        if (networkRecovery is NetworkRecoveryState.Reconnecting ||
            networkRecovery is NetworkRecoveryState.NetworkLost
        ) {
            val bannerText = when (networkRecovery) {
                is NetworkRecoveryState.Reconnecting ->
                    "正在通过 ${networkRecovery.transport.label} 重连（第 ${networkRecovery.attempt} 次，SPKI 固定）"
                is NetworkRecoveryState.NetworkLost ->
                    "网络暂时中断，等待恢复后自动按固定 SPKI 重连"
                else -> ""
            }
            Surface(
                modifier = Modifier
                    .align(Alignment.TopCenter)
                    .safeDrawingPadding()
                    .padding(top = 8.dp),
                color = MaterialTheme.colorScheme.errorContainer,
                shape = RoundedCornerShape(20.dp)
            ) {
                Text(
                    text = bannerText,
                    modifier = Modifier.padding(horizontal = 14.dp, vertical = 6.dp),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onErrorContainer
                )
            }
        }

        // Floating HUD toolbar + collapse handle
        Column(
            modifier = Modifier
                .align(Alignment.BottomCenter)
                .safeDrawingPadding()
                .padding(12.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            AnimatedVisibility(visible = showShortcutKeyboard && !session.viewOnly) {
                VirtualShortcutKeyboardBar(onKeyTap = onKeyTap)
            }

            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                SmallFloatingActionButton(
                    onClick = { hudExpanded = !hudExpanded },
                    containerColor = Color(0xCC1E2026),
                    contentColor = Color.White
                ) {
                    Icon(Icons.Default.Tune, contentDescription = "切换悬浮工具条")
                }

                AnimatedVisibility(visible = hudExpanded) {
                    Surface(
                        color = Color(0xD91E2026),
                        contentColor = Color.White,
                        shape = RoundedCornerShape(24.dp)
                    ) {
                        Row(
                            modifier = Modifier
                                .horizontalScroll(rememberScrollState())
                                .padding(horizontal = 10.dp, vertical = 6.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(4.dp)
                        ) {
                            HudActionChip(
                                icon = Icons.Default.Visibility,
                                label = if (session.viewOnly) "仅看中" else "仅看",
                                active = session.viewOnly,
                                onClick = onToggleViewOnly
                            )
                            HudActionChip(
                                icon = if (session.muted) Icons.Default.VolumeOff else Icons.Default.VolumeUp,
                                label = if (session.muted) "已静音" else "声音",
                                active = session.muted,
                                onClick = onToggleMute
                            )
                            HudActionChip(
                                icon = if (session.pointerMode == PointerInputMode.MULTI_TOUCH) {
                                    Icons.Default.TouchApp
                                } else {
                                    Icons.Default.Mouse
                                },
                                label = session.pointerMode.label,
                                active = false,
                                onClick = onTogglePointerMode
                            )
                            HudActionChip(
                                icon = Icons.Default.Keyboard,
                                label = "键盘",
                                active = showShortcutKeyboard,
                                onClick = { showShortcutKeyboard = !showShortcutKeyboard }
                            )
                            HudActionChip(
                                icon = Icons.Default.FolderOpen,
                                label = "文件",
                                active = false,
                                onClick = onPickSafFile
                            )
                            HudActionChip(
                                icon = Icons.Default.Terminal,
                                label = "终端",
                                active = false,
                                onClick = onOpenTerminal
                            )
                            IconButton(onClick = onDisconnect) {
                                Icon(
                                    Icons.Default.CallEnd,
                                    contentDescription = "断开连接",
                                    tint = Color(0xFFFF827C)
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun HudActionChip(
    icon: ImageVector,
    label: String,
    active: Boolean,
    onClick: () -> Unit
) {
    Surface(
        onClick = onClick,
        color = if (active) Color(0xFF076BD6) else Color.Transparent,
        shape = RoundedCornerShape(16.dp)
    ) {
        Row(
            modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Icon(icon, contentDescription = label, tint = Color.White)
            Spacer(Modifier.width(4.dp))
            Text(label, style = MaterialTheme.typography.labelSmall, color = Color.White)
        }
    }
}

@Composable
private fun VirtualShortcutKeyboardBar(
    onKeyTap: (vkCode: Short, modifiers: Byte) -> Unit
) {
    Surface(
        color = Color(0xE0242730),
        contentColor = Color.White,
        shape = RoundedCornerShape(16.dp)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState())
                .padding(horizontal = 8.dp, vertical = 4.dp),
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            val shortcuts: List<Pair<String, Pair<Short, Byte>>> = listOf(
                "Esc" to (0x1B.toShort() to 0.toByte()),
                "Tab" to (0x09.toShort() to 0.toByte()),
                "Win" to (0x5B.toShort() to RemoteKeyModifiers.EXTENDED),
                "Ctrl+C" to (0x43.toShort() to RemoteKeyModifiers.CTRL),
                "Ctrl+V" to (0x56.toShort() to RemoteKeyModifiers.CTRL),
                "Alt+Tab" to (0x09.toShort() to RemoteKeyModifiers.ALT),
                "Del" to (0x2E.toShort() to RemoteKeyModifiers.EXTENDED),
                "Enter" to (0x0D.toShort() to 0.toByte())
            )
            shortcuts.forEach { (title, combo) ->
                FilledTonalButton(
                    onClick = { onKeyTap(combo.first, combo.second) },
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp)
                ) {
                    Text(title, style = MaterialTheme.typography.labelSmall)
                }
            }
        }
    }
}

private fun dispatchSurfaceMotionEvent(
    event: MotionEvent,
    viewWidth: Float,
    viewHeight: Float,
    videoWidth: Int,
    videoHeight: Int,
    pointerMode: PointerInputMode,
    onTouchEvent: (pointerId: Int, action: LpTouchAction, xNorm: Float, yNorm: Float, pressure: Float) -> Unit,
    onMouseAbsEvent: (x: Short, y: Short, refW: Short, refH: Short) -> Unit
) {
    if (pointerMode == PointerInputMode.ABSOLUTE_MOUSE) {
        val mapped = TouchCoordinateMapper.mapToAbsoluteMouse(
            viewX = event.x,
            viewY = event.y,
            viewWidth = viewWidth,
            viewHeight = viewHeight,
            videoWidth = videoWidth,
            videoHeight = videoHeight
        ) ?: return
        onMouseAbsEvent(mapped.x, mapped.y, mapped.refWidth, mapped.refHeight)
        return
    }

    when (val masked = event.actionMasked) {
        MotionEvent.ACTION_DOWN, MotionEvent.ACTION_POINTER_DOWN -> {
            val idx = event.actionIndex
            val mapped = TouchCoordinateMapper.mapToNormalizedTouch(
                event.getX(idx), event.getY(idx), viewWidth, viewHeight, videoWidth, videoHeight
            ) ?: return
            onTouchEvent(
                event.getPointerId(idx),
                LpTouchAction.DOWN,
                mapped.xNorm,
                mapped.yNorm,
                event.getPressure(idx).coerceIn(0f, 1f)
            )
        }

        MotionEvent.ACTION_MOVE -> {
            for (idx in 0 until event.pointerCount) {
                val mapped = TouchCoordinateMapper.mapToNormalizedTouch(
                    event.getX(idx), event.getY(idx), viewWidth, viewHeight, videoWidth, videoHeight
                ) ?: continue
                onTouchEvent(
                    event.getPointerId(idx),
                    LpTouchAction.MOVE,
                    mapped.xNorm,
                    mapped.yNorm,
                    event.getPressure(idx).coerceIn(0f, 1f)
                )
            }
        }

        MotionEvent.ACTION_UP, MotionEvent.ACTION_POINTER_UP -> {
            val idx = event.actionIndex
            val mapped = TouchCoordinateMapper.mapToNormalizedTouch(
                event.getX(idx), event.getY(idx), viewWidth, viewHeight, videoWidth, videoHeight
            ) ?: return
            onTouchEvent(
                event.getPointerId(idx),
                LpTouchAction.UP,
                mapped.xNorm,
                mapped.yNorm,
                0f
            )
        }

        MotionEvent.ACTION_CANCEL -> {
            for (idx in 0 until event.pointerCount) {
                val mapped = TouchCoordinateMapper.mapToNormalizedTouch(
                    event.getX(idx), event.getY(idx), viewWidth, viewHeight, videoWidth, videoHeight
                ) ?: continue
                onTouchEvent(
                    event.getPointerId(idx),
                    LpTouchAction.CANCEL,
                    mapped.xNorm,
                    mapped.yNorm,
                    0f
                )
            }
        }
    }
}
