package dev.linkpulse.android.streaming

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import androidx.lifecycle.DefaultLifecycleObserver
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.ProcessLifecycleOwner
import dev.linkpulse.android.model.SessionRequest
import dev.linkpulse.android.model.SpkiValidator
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import java.util.concurrent.atomic.AtomicBoolean

enum class ActiveTransportKind(val label: String) {
    WIFI("Wi-Fi"),
    CELLULAR("5G / 蜂窝网络"),
    ETHERNET("以太网"),
    VPN("虚拟专网"),
    UNKNOWN("未知网络"),
    NONE("已断网")
}

/**
 * Immutable pinned target kept across Wi-Fi <-> 5G handovers and background/foreground resumes.
 * Guarantees SPKI SHA-256 identity continuity: reconnect NEVER relaxes or clears the host pin.
 */
data class PinnedSessionTarget(
    val deviceId: String,
    val hostSpkiSha256: String,
    val sessionRequest: SessionRequest
) {
    init {
        require(SpkiValidator.isValidSpkiSha256(hostSpkiSha256)) {
            "PinnedSessionTarget requires a valid full 64-hex SPKI SHA-256 fingerprint"
        }
    }
}

sealed interface NetworkRecoveryState {
    data object Idle : NetworkRecoveryState
    data class Online(val transport: ActiveTransportKind) : NetworkRecoveryState
    data class BackgroundPaused(val pinnedSpkiSha256: String) : NetworkRecoveryState
    data class NetworkLost(val pinnedSpkiSha256: String) : NetworkRecoveryState
    data class Reconnecting(
        val attempt: Int,
        val transport: ActiveTransportKind,
        val pinnedSpkiSha256: String
    ) : NetworkRecoveryState
}

/**
 * Monitors Android network transitions (`ConnectivityManager.NetworkCallback`: Wi-Fi <-> 5G/cellular)
 * and app foreground/background transitions (`ProcessLifecycleOwner`) to coordinate clean session
 * recovery while keeping the remote host's SPKI SHA-256 fingerprint strictly pinned.
 */
class NetworkLifecycleMonitor(
    context: Context,
    private val scope: CoroutineScope,
    private val onReconnectRequested: suspend (PinnedSessionTarget, ActiveTransportKind) -> Boolean
) : DefaultLifecycleObserver {

    private val connectivityManager =
        context.applicationContext.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager

    private val started = AtomicBoolean(false)
    private var networkCallback: ConnectivityManager.NetworkCallback? = null
    private var reconnectJob: Job? = null

    @Volatile
    private var pinnedTarget: PinnedSessionTarget? = null

    @Volatile
    private var currentTransport: ActiveTransportKind = ActiveTransportKind.UNKNOWN

    @Volatile
    private var isInForeground: Boolean = true

    private val _state = MutableStateFlow<NetworkRecoveryState>(NetworkRecoveryState.Idle)
    val state: StateFlow<NetworkRecoveryState> = _state.asStateFlow()

    fun startMonitoring() {
        if (!started.compareAndSet(false, true)) return

        ProcessLifecycleOwner.get().lifecycle.addObserver(this)

        val cm = connectivityManager ?: return
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .build()

        val cb = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                val transport = classifyTransport(cm.getNetworkCapabilities(network))
                val previous = currentTransport
                currentTransport = transport

                val target = pinnedTarget
                if (target == null) {
                    _state.value = NetworkRecoveryState.Online(transport)
                    return
                }

                // Trigger SPKI-pinned recovery when switching transport (e.g. Wi-Fi <-> 5G) or returning from loss.
                if (previous != ActiveTransportKind.UNKNOWN && previous != transport && isInForeground) {
                    schedulePinnedReconnect(target, transport)
                } else {
                    _state.value = NetworkRecoveryState.Online(transport)
                }
            }

            override fun onCapabilitiesChanged(
                network: Network,
                networkCapabilities: NetworkCapabilities
            ) {
                val transport = classifyTransport(networkCapabilities)
                if (transport != currentTransport) {
                    val previous = currentTransport
                    currentTransport = transport
                    val target = pinnedTarget
                    if (target != null && previous != ActiveTransportKind.UNKNOWN && isInForeground) {
                        schedulePinnedReconnect(target, transport)
                    }
                }
            }

            override fun onLost(network: Network) {
                val activeCaps = cm.activeNetwork?.let { cm.getNetworkCapabilities(it) }
                val remaining = classifyTransport(activeCaps)
                currentTransport = remaining
                val target = pinnedTarget ?: return
                if (remaining == ActiveTransportKind.NONE) {
                    reconnectJob?.cancel()
                    _state.value = NetworkRecoveryState.NetworkLost(target.hostSpkiSha256)
                } else if (isInForeground) {
                    schedulePinnedReconnect(target, remaining)
                }
            }
        }

        networkCallback = cb
        runCatching { cm.registerNetworkCallback(request, cb) }
    }

    fun stopMonitoring() {
        if (!started.compareAndSet(true, false)) return
        reconnectJob?.cancel()
        reconnectJob = null
        pinnedTarget = null
        ProcessLifecycleOwner.get().lifecycle.removeObserver(this)
        networkCallback?.let { cb ->
            runCatching { connectivityManager?.unregisterNetworkCallback(cb) }
        }
        networkCallback = null
        _state.value = NetworkRecoveryState.Idle
    }

    /**
     * Pins an active session target so any Wi-Fi/5G handover or foreground resume reconnects
     * strictly against the exact validated SPKI SHA-256 fingerprint.
     */
    fun pinActiveSession(target: PinnedSessionTarget) {
        pinnedTarget = target
        _state.value = NetworkRecoveryState.Online(currentTransport)
    }

    fun clearActiveSession() {
        pinnedTarget = null
        reconnectJob?.cancel()
        reconnectJob = null
        _state.value = NetworkRecoveryState.Idle
    }

    override fun onStop(owner: LifecycleOwner) {
        isInForeground = false
        val target = pinnedTarget ?: return
        reconnectJob?.cancel()
        _state.value = NetworkRecoveryState.BackgroundPaused(target.hostSpkiSha256)
    }

    override fun onStart(owner: LifecycleOwner) {
        isInForeground = true
        val target = pinnedTarget ?: return
        val transport = queryCurrentTransport()
        currentTransport = transport
        if (transport == ActiveTransportKind.NONE) {
            _state.value = NetworkRecoveryState.NetworkLost(target.hostSpkiSha256)
        } else {
            schedulePinnedReconnect(target, transport)
        }
    }

    private fun schedulePinnedReconnect(
        target: PinnedSessionTarget,
        transport: ActiveTransportKind
    ) {
        reconnectJob?.cancel()
        reconnectJob = scope.launch {
            var attempt = 1
            var backoffMs = INITIAL_BACKOFF_MS
            while (attempt <= MAX_RECONNECT_ATTEMPTS && pinnedTarget?.deviceId == target.deviceId) {
                if (!SpkiValidator.isValidSpkiSha256(target.hostSpkiSha256)) {
                    break
                }
                _state.value = NetworkRecoveryState.Reconnecting(
                    attempt = attempt,
                    transport = transport,
                    pinnedSpkiSha256 = target.hostSpkiSha256
                )
                val recovered = runCatching {
                    onReconnectRequested(target, transport)
                }.getOrDefault(false)

                if (recovered) {
                    _state.value = NetworkRecoveryState.Online(transport)
                    return@launch
                }
                delay(backoffMs)
                backoffMs = (backoffMs * 2).coerceAtMost(MAX_BACKOFF_MS)
                attempt++
            }
        }
    }

    private fun queryCurrentTransport(): ActiveTransportKind {
        val cm = connectivityManager ?: return ActiveTransportKind.UNKNOWN
        val caps = cm.activeNetwork?.let { cm.getNetworkCapabilities(it) }
        return classifyTransport(caps)
    }

    private fun classifyTransport(caps: NetworkCapabilities?): ActiveTransportKind {
        if (caps == null) return ActiveTransportKind.NONE
        return when {
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET) -> ActiveTransportKind.ETHERNET
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> ActiveTransportKind.WIFI
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> ActiveTransportKind.CELLULAR
            caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) -> ActiveTransportKind.VPN
            else -> ActiveTransportKind.UNKNOWN
        }
    }

    companion object {
        private const val INITIAL_BACKOFF_MS = 600L
        private const val MAX_BACKOFF_MS = 8_000L
        private const val MAX_RECONNECT_ATTEMPTS = 5
    }
}
