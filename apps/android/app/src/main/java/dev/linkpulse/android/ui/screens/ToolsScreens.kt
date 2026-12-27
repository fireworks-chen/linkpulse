package dev.linkpulse.android.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.filled.Send
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.ContentPaste
import androidx.compose.material.icons.filled.UploadFile
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import dev.linkpulse.android.model.TerminalSessionInfo
import dev.linkpulse.android.model.TransferItem

/**
 * Lightweight remote PTY terminal page bridged over `:48191` (`lp_ffi_terminal_*`).
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun RemoteTerminalScreen(
    deviceName: String,
    activeTerminal: TerminalSessionInfo?,
    outputLines: List<String>,
    onBack: () -> Unit,
    onOpenTerminal: () -> Unit,
    onSendCommand: (String) -> Unit,
    onSendCtrlC: () -> Unit,
    onResize: (cols: Int, rows: Int) -> Unit,
    onCloseTerminal: () -> Unit
) {
    var inputText by remember { mutableStateOf("") }

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text("轻量远端终端 · $deviceName")
                        Text(
                            text = activeTerminal?.let { "PTY ${it.cols}×${it.rows} (${it.shell})" } ?: "未开启 PTY",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "返回")
                    }
                },
                actions = {
                    if (activeTerminal != null) {
                        IconButton(onClick = onCloseTerminal) {
                            Icon(Icons.Default.Close, contentDescription = "关闭终端")
                        }
                    }
                }
            )
        }
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            if (activeTerminal == null) {
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(
                        modifier = Modifier.padding(16.dp),
                        verticalArrangement = Arrangement.spacedBy(10.dp)
                    ) {
                        Text(
                            "仅当远端普通用户主机显式授予 terminal 权限时可打开远端 PTY 会话。",
                            style = MaterialTheme.typography.bodySmall
                        )
                        Button(onClick = onOpenTerminal) {
                            Text("打开远端终端 (80×24)")
                        }
                    }
                }
            } else {
                LazyColumn(
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxWidth()
                        .background(Color(0xFF14161A), MaterialTheme.shapes.medium)
                        .padding(12.dp),
                    verticalArrangement = Arrangement.spacedBy(2.dp)
                ) {
                    items(outputLines) { line ->
                        Text(
                            text = line,
                            color = Color(0xFFE6ECF5),
                            fontFamily = FontFamily.Monospace,
                            style = MaterialTheme.typography.bodySmall
                        )
                    }
                }

                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(onClick = onSendCtrlC) { Text("Ctrl+C") }
                    OutlinedButton(onClick = { onResize(80, 24) }) { Text("80×24") }
                    OutlinedButton(onClick = { onResize(120, 36) }) { Text("120×36") }
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    OutlinedTextField(
                        value = inputText,
                        onValueChange = { inputText = it },
                        placeholder = { Text("输入命令后发送…") },
                        singleLine = true,
                        modifier = Modifier.weight(1f)
                    )
                    Spacer(Modifier.width(8.dp))
                    IconButton(
                        onClick = {
                            if (inputText.isNotEmpty()) {
                                onSendCommand("$inputText\n")
                                inputText = ""
                            }
                        }
                    ) {
                        Icon(Icons.AutoMirrored.Filled.Send, contentDescription = "发送命令")
                    }
                }
            }
        }
    }
}

/**
 * Android SAF file transfer queue & clipboard text sync screen.
 * Uses `ActivityResultContracts.OpenDocument` (zero legacy storage permissions).
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun TransferQueueScreen(
    deviceName: String,
    transfers: List<TransferItem>,
    onBack: () -> Unit,
    onLaunchSafPicker: () -> Unit,
    onSyncClipboardText: (String) -> Unit
) {
    var clipboardDraft by remember { mutableStateOf("") }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("文件传输队列 · $deviceName") },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "返回")
                    }
                }
            )
        }
    ) { padding ->
        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding),
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            item {
                Button(
                    onClick = onLaunchSafPicker,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(Icons.Default.UploadFile, contentDescription = null)
                    Spacer(Modifier.width(8.dp))
                    Text("通过系统 SAF 选择文件上传 (无需存储权限)")
                }
            }

            item {
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(
                        modifier = Modifier.padding(14.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Text("发送文本到远端剪贴板 (限 1 MiB)", fontWeight = FontWeight.SemiBold)
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            OutlinedTextField(
                                value = clipboardDraft,
                                onValueChange = { clipboardDraft = it },
                                placeholder = { Text("粘贴或输入需同步的文本…") },
                                singleLine = true,
                                modifier = Modifier.weight(1f)
                            )
                            Spacer(Modifier.width(8.dp))
                            IconButton(
                                enabled = clipboardDraft.isNotEmpty(),
                                onClick = {
                                    onSyncClipboardText(clipboardDraft)
                                    clipboardDraft = ""
                                }
                            ) {
                                Icon(Icons.Default.ContentPaste, contentDescription = "同步剪贴板")
                            }
                        }
                    }
                }
            }

            if (transfers.isEmpty()) {
                item {
                    Text(
                        text = "当前传输队列为空。通过 SAF 选择的文件会先安全拷贝至私有缓存，再经 :48191 通道分块上传与 SHA-256 校验。",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            } else {
                items(transfers, key = { it.transferId }) { item ->
                    TransferItemCard(item)
                }
            }
        }
    }
}

@Composable
private fun TransferItemCard(item: TransferItem) {
    val progress = if (item.totalBytes > 0L) {
        (item.transferredBytes.toFloat() / item.totalBytes.toFloat()).coerceIn(0f, 1f)
    } else {
        0f
    }

    Card(modifier = Modifier.fillMaxWidth()) {
        Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Text(item.fileName, fontWeight = FontWeight.SemiBold)
                Text(
                    text = item.state.name.lowercase(),
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.primary
                )
            }
            LinearProgressIndicator(
                progress = { progress },
                modifier = Modifier.fillMaxWidth()
            )
            Text(
                text = "${item.direction.name.lowercase()} · ${item.transferredBytes} / ${item.totalBytes} bytes",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            item.sha256?.let { sha ->
                Text(
                    text = "SHA-256: ${sha.take(16)}…",
                    style = MaterialTheme.typography.labelSmall,
                    fontFamily = FontFamily.Monospace
                )
            }
            item.error?.let { err ->
                Spacer(Modifier.height(2.dp))
                Text(
                    text = "错误: $err",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error
                )
            }
        }
    }
}
