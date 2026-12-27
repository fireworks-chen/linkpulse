package dev.linkpulse.android.ui.screens

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.DeleteForever
import androidx.compose.material.icons.filled.FolderOpen
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Terminal
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import dev.linkpulse.android.model.DeviceInfo
import dev.linkpulse.android.model.QualityPreset
import dev.linkpulse.android.model.SpkiValidator

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun DeviceDetailScreen(
    device: DeviceInfo,
    onBack: () -> Unit,
    onConnect: (quality: QualityPreset, viewOnly: Boolean, requestTools: Boolean) -> Unit,
    onOpenTerminal: () -> Unit,
    onOpenTransfers: () -> Unit,
    onRevokeTrust: () -> Unit
) {
    var selectedQuality by remember { mutableStateOf(QualityPreset.BALANCED) }
    var viewOnly by remember { mutableStateOf(false) }
    var requestTools by remember { mutableStateOf(true) }
    var showRevokeDialog by remember { mutableStateOf(false) }

    val normalizedSpki = SpkiValidator.normalizeSpkiSha256(device.spkiSha256)

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(device.name) },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "返回")
                    }
                }
            )
        }
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .verticalScroll(rememberScrollState())
                .padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp)
        ) {
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text("主机身份与安全指纹", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                    Text("设备 ID: ${device.deviceId}", style = MaterialTheme.typography.bodySmall)
                    Text("系统: ${device.os.name} ${device.osVersion}", style = MaterialTheme.typography.bodySmall)
                    Text("连接通道: ${device.connectionLabel}", style = MaterialTheme.typography.bodySmall)
                    Text("编码能力: ${device.codecLabel}", style = MaterialTheme.typography.bodySmall)
                    Text(
                        text = if (normalizedSpki != null) {
                            "SPKI SHA-256: $normalizedSpki"
                        } else {
                            "SPKI SHA-256: 尚未固定（需先通过局域网 QR / 6 位码配对）"
                        },
                        style = MaterialTheme.typography.labelSmall,
                        fontFamily = FontFamily.Monospace,
                        color = if (normalizedSpki != null) {
                            MaterialTheme.colorScheme.secondary
                        } else {
                            MaterialTheme.colorScheme.error
                        }
                    )
                }
            }

            Card(modifier = Modifier.fillMaxWidth()) {
                Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    Text("远程串流参数", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)

                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        QualityPreset.entries.forEach { preset ->
                            FilterChip(
                                selected = selectedQuality == preset,
                                onClick = { selectedQuality = preset },
                                label = { Text(preset.label) }
                            )
                        }
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text("仅观看模式 (View-Only)")
                            Text(
                                "禁用触控、鼠标、键盘和一切远端修改工具",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        Switch(checked = viewOnly, onCheckedChange = { viewOnly = it })
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text("申请主机工具权限")
                            Text(
                                "通过 :48191 TLS 1.3 通道按需申请终端 / 文件 / 剪贴板",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        Switch(
                            checked = requestTools && !viewOnly,
                            enabled = !viewOnly,
                            onCheckedChange = { requestTools = it }
                        )
                    }
                }
            }

            Button(
                onClick = { onConnect(selectedQuality, viewOnly, requestTools && !viewOnly) },
                modifier = Modifier.fillMaxWidth()
            ) {
                Icon(Icons.Default.PlayArrow, contentDescription = null)
                Spacer(Modifier.padding(4.dp))
                Text(if (viewOnly) "以仅观看模式连接" else "开始低延迟远程控制")
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                OutlinedButton(
                    onClick = onOpenTransfers,
                    modifier = Modifier.weight(1f)
                ) {
                    Icon(Icons.Default.FolderOpen, contentDescription = null)
                    Spacer(Modifier.padding(4.dp))
                    Text("文件队列")
                }
                OutlinedButton(
                    onClick = onOpenTerminal,
                    modifier = Modifier.weight(1f)
                ) {
                    Icon(Icons.Default.Terminal, contentDescription = null)
                    Spacer(Modifier.padding(4.dp))
                    Text("轻量终端")
                }
            }

            if (device.isTrusted) {
                Spacer(Modifier.height(4.dp))
                OutlinedButton(
                    onClick = { showRevokeDialog = true },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(
                        Icons.Default.DeleteForever,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.error
                    )
                    Spacer(Modifier.padding(4.dp))
                    Text("撤销对该主机的信任", color = MaterialTheme.colorScheme.error)
                }
            }
        }
    }

    if (showRevokeDialog) {
        AlertDialog(
            onDismissRequest = { showRevokeDialog = false },
            title = { Text("确认撤销信任？") },
            text = { Text("将清除 ${device.name} 的本地 SPKI 固定记录并断开关联会话，下次连接需重新配对。") },
            confirmButton = {
                TextButton(
                    onClick = {
                        showRevokeDialog = false
                        onRevokeTrust()
                    }
                ) {
                    Text("撤销信任", color = MaterialTheme.colorScheme.error)
                }
            },
            dismissButton = {
                TextButton(onClick = { showRevokeDialog = false }) {
                    Text("取消")
                }
            }
        )
    }
}
