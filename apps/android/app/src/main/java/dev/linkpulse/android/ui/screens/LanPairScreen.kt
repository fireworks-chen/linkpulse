package dev.linkpulse.android.ui.screens

import androidx.compose.foundation.clickable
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
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.QrCode2
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Tab
import androidx.compose.material3.TabRow
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import dev.linkpulse.android.discovery.DiscoveredLanHost
import dev.linkpulse.android.model.SpkiValidator

/**
 * LAN pairing screen enforcing mandatory full 64-hex SPKI SHA-256 verification before
 * any 6-digit trust code is transmitted (`lp_ffi_redeem_lan_pair_json` over pinned TLS 1.3).
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun LanPairScreen(
    prefillQrUri: String?,
    discoveredLanHosts: List<DiscoveredLanHost>,
    pairingInProgress: Boolean,
    onBack: () -> Unit,
    onSubmitPair: (targetAddr: String, code: String, expectedSpki: String) -> Unit
) {
    var selectedTab by remember { mutableIntStateOf(if (!prefillQrUri.isNullOrBlank()) 0 else 1) }
    var qrUriText by remember { mutableStateOf(prefillQrUri.orEmpty()) }
    var targetAddr by remember { mutableStateOf("") }
    var trustCode by remember { mutableStateOf("") }
    var expectedSpki by remember { mutableStateOf("") }

    val parsedQr = remember(qrUriText) {
        if (qrUriText.isBlank()) null else SpkiValidator.parsePairQrUri(qrUriText)
    }
    val manualSpkiValid = remember(expectedSpki) { SpkiValidator.isValidSpkiSha256(expectedSpki) }
    val manualCodeValid = remember(trustCode) { SpkiValidator.normalizeTrustCode(trustCode).length == 6 }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("局域网安全配对 (SPKI 强制)") },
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
            TabRow(selectedTabIndex = selectedTab) {
                Tab(
                    selected = selectedTab == 0,
                    onClick = { selectedTab = 0 },
                    text = { Text("QR URI 配对") },
                    icon = { Icon(Icons.Default.QrCode2, contentDescription = null) }
                )
                Tab(
                    selected = selectedTab == 1,
                    onClick = { selectedTab = 1 },
                    text = { Text("6 位码 + SPKI") },
                    icon = { Icon(Icons.Default.Lock, contentDescription = null) }
                )
            }

            if (selectedTab == 0) {
                OutlinedTextField(
                    value = qrUriText,
                    onValueChange = { qrUriText = it },
                    label = { Text("linkpulse://pair?... 二维码内容") },
                    placeholder = { Text("linkpulse://pair?v=1&id=...&host=192.168.x.x&port=48191&code=123456&fp=spki-...") },
                    minLines = 3,
                    modifier = Modifier.fillMaxWidth()
                )

                parsedQr?.fold(
                    onSuccess = { qr ->
                        Card(modifier = Modifier.fillMaxWidth()) {
                            Column(
                                modifier = Modifier.padding(14.dp),
                                verticalArrangement = Arrangement.spacedBy(6.dp)
                            ) {
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    Icon(
                                        Icons.Default.CheckCircle,
                                        contentDescription = null,
                                        tint = MaterialTheme.colorScheme.secondary
                                    )
                                    Spacer(Modifier.padding(4.dp))
                                    Text("SPKI 指纹校验格式合法", fontWeight = FontWeight.SemiBold)
                                }
                                Text("主机地址: ${qr.targetAddr}", style = MaterialTheme.typography.bodySmall)
                                Text("信任码: ${qr.code}", style = MaterialTheme.typography.bodySmall)
                                Text(
                                    text = "固定指纹: ${qr.hostSpkiSha256}",
                                    style = MaterialTheme.typography.labelSmall,
                                    fontFamily = FontFamily.Monospace
                                )
                            }
                        }
                        Button(
                            enabled = !pairingInProgress,
                            onClick = { onSubmitPair(qr.targetAddr, qr.code, qr.hostSpkiSha256) },
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            if (pairingInProgress) {
                                CircularProgressIndicator(modifier = Modifier.height(18.dp))
                            } else {
                                Text("校验证书指纹并完成配对")
                            }
                        }
                    },
                    onFailure = { err ->
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(
                                Icons.Default.Warning,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.error
                            )
                            Spacer(Modifier.padding(4.dp))
                            Text(
                                text = err.message ?: "二维码格式无效",
                                color = MaterialTheme.colorScheme.error,
                                style = MaterialTheme.typography.bodySmall
                            )
                        }
                    }
                )
            } else {
                if (discoveredLanHosts.isNotEmpty()) {
                    Text(
                        text = "点击 NSD 发现的局域网主机自动填入地址与 SPKI 指纹：",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    discoveredLanHosts.forEach { host ->
                        Card(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable {
                                    targetAddr = host.pairEndpoint
                                    host.hostSpkiSha256?.let { expectedSpki = it }
                                }
                        ) {
                            Column(modifier = Modifier.padding(12.dp)) {
                                Text(host.name, fontWeight = FontWeight.SemiBold)
                                Text(
                                    text = host.pairEndpoint,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                                Text(
                                    text = host.hostSpkiSha256 ?: "未广播 SPKI 指纹，需手动核对并输入",
                                    style = MaterialTheme.typography.labelSmall,
                                    fontFamily = FontFamily.Monospace
                                )
                            }
                        }
                    }
                }

                OutlinedTextField(
                    value = targetAddr,
                    onValueChange = { targetAddr = it },
                    label = { Text("被控主机地址 (host:48191)") },
                    placeholder = { Text("192.168.1.100:48191") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )

                OutlinedTextField(
                    value = trustCode,
                    onValueChange = { trustCode = it },
                    label = { Text("6 位一次性信任码") },
                    placeholder = { Text("123456") },
                    singleLine = true,
                    isError = trustCode.isNotEmpty() && !manualCodeValid,
                    modifier = Modifier.fillMaxWidth()
                )

                OutlinedTextField(
                    value = expectedSpki,
                    onValueChange = { expectedSpki = it },
                    label = { Text("必填：主机完整 64 位 SPKI SHA-256 指纹") },
                    placeholder = { Text("spki-<64 hex chars>") },
                    minLines = 2,
                    isError = expectedSpki.isNotEmpty() && !manualSpkiValid,
                    supportingText = {
                        Text(
                            if (manualSpkiValid) {
                                "TLS 1.3 握手前将严格校验此完整 64 位指纹，防中间人攻击"
                            } else {
                                "必须输入完整 64 位十六进制 SHA-256（允许带 spki- 前缀），禁止截断或留空"
                            }
                        )
                    },
                    modifier = Modifier.fillMaxWidth()
                )

                Button(
                    enabled = !pairingInProgress &&
                        targetAddr.isNotBlank() &&
                        manualCodeValid &&
                        manualSpkiValid,
                    onClick = { onSubmitPair(targetAddr, trustCode, expectedSpki) },
                    modifier = Modifier.fillMaxWidth()
                ) {
                    if (pairingInProgress) {
                        CircularProgressIndicator(modifier = Modifier.height(18.dp))
                    } else {
                        Text("TLS 1.3 指纹固定并兑换信任码")
                    }
                }
            }
        }
    }
}
