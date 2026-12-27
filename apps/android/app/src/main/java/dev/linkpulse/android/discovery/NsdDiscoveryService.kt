package dev.linkpulse.android.discovery

import android.content.Context
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.net.wifi.WifiManager
import android.os.Build
import androidx.annotation.RequiresApi
import dev.linkpulse.android.model.CandidateType
import dev.linkpulse.android.model.ConnectionCandidate
import dev.linkpulse.android.model.DeviceCapabilities
import dev.linkpulse.android.model.DeviceInfo
import dev.linkpulse.android.model.DeviceOs
import dev.linkpulse.android.model.DeviceStatus
import dev.linkpulse.android.model.RemoteAuthPolicy
import dev.linkpulse.android.model.SpkiValidator
import dev.linkpulse.android.model.VideoCodec
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.net.Inet4Address
import java.net.InetAddress
import java.util.ArrayDeque
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executor
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/**
 * LAN host discovered via Android `NsdManager` browsing `_linkpulse._udp.`.
 * Decoded from v2 TXT keys (`v/id/name/os/arch/role/hp/sp/cp/pp/ar/vdisp/codecs/fp/mac/pol/ah`)
 * matching `crates/linkpulse-core/src/discovery.rs`.
 */
data class DiscoveredLanHost(
    val serviceName: String,
    val deviceId: String,
    val name: String,
    val os: DeviceOs,
    val arch: String,
    val hostAddress: String,
    val hostPort: Int,
    val httpsPort: Int,
    val lanCtrlPort: Int,
    val probePort: Int?,
    val allowRemote: Boolean,
    val virtualDisplay: Boolean,
    val codecs: List<VideoCodec>,
    val hostSpkiSha256: String?,
    val macAddress: String?,
    val authPolicy: RemoteAuthPolicy
) {
    val pairEndpoint: String
        get() = if (hostAddress.contains(':') && !hostAddress.startsWith('[')) {
            "[$hostAddress]:$lanCtrlPort"
        } else {
            "$hostAddress:$lanCtrlPort"
        }

    fun toDeviceInfo(): DeviceInfo {
        val candidateType = if (hostAddress.contains(':')) {
            CandidateType.LAN_IPV6
        } else {
            CandidateType.LAN_IPV4
        }
        return DeviceInfo(
            deviceId = deviceId,
            name = name,
            os = os,
            osVersion = arch,
            status = DeviceStatus.ONLINE,
            connectionLabel = "LAN ($hostAddress)",
            displayLabel = if (virtualDisplay) "支持虚拟屏" else "物理显示器",
            codecLabel = codecs.joinToString(" / ") { it.name },
            capabilities = DeviceCapabilities(
                os = os,
                codecs = codecs,
                virtualDisplay = virtualDisplay
            ),
            candidates = listOf(
                ConnectionCandidate(
                    candidateType = candidateType,
                    addr = "$hostAddress:$hostPort",
                    priority = 100
                )
            ),
            macAddress = macAddress,
            allowRemote = allowRemote,
            probePort = probePort,
            apolloHttpPort = hostPort,
            apolloHttpsPort = httpsPort,
            spkiSha256 = hostSpkiSha256
        )
    }
}

/**
 * Pure-Kotlin parser for `_linkpulse._udp.` TXT records (also tested in JVM JUnit tests).
 * Strictly filters out `role=controller` peers because pure controllers never accept sessions.
 */
object NsdTxtParser {
    const val SERVICE_TYPE = "_linkpulse._udp."
    const val DEFAULT_HTTP_PORT = 48189
    const val DEFAULT_HTTPS_PORT = 48184
    const val DEFAULT_LAN_CTRL_PORT = 48191

    fun parse(
        serviceName: String,
        hostAddress: String,
        fallbackPort: Int,
        txt: Map<String, String>
    ): DiscoveredLanHost? {
        val deviceId = txt["id"]?.trim()?.takeIf { it.isNotEmpty() }
            ?: txt["device_id"]?.trim()?.takeIf { it.isNotEmpty() }
            ?: return null

        val role = txt["role"]?.trim()?.lowercase()
        if (role == "controller" || role == "controller_only") {
            return null
        }

        val name = txt["name"]?.trim()?.takeIf { it.isNotEmpty() } ?: serviceName.ifBlank { deviceId }
        val os = when (txt["os"]?.trim()?.lowercase()) {
            "macos", "mac", "darwin" -> DeviceOs.MACOS
            "ios" -> DeviceOs.IOS
            "android" -> DeviceOs.ANDROID
            else -> DeviceOs.WINDOWS
        }
        val arch = txt["arch"]?.trim()?.takeIf { it.isNotEmpty() } ?: "unknown"
        val hostPort = (txt["hp"] ?: txt["host_port"])?.trim()?.toIntOrNull()?.takeIf { it in 1..65535 }
            ?: fallbackPort.takeIf { it in 1..65535 }
            ?: DEFAULT_HTTP_PORT
        val httpsPort = txt["sp"]?.trim()?.toIntOrNull()?.takeIf { it in 1..65535 }
            ?: (hostPort - 5).coerceAtLeast(1)
        val lanCtrlPort = txt["cp"]?.trim()?.toIntOrNull()?.takeIf { it in 1..65535 }
            ?: DEFAULT_LAN_CTRL_PORT
        val probePort = (txt["pp"] ?: txt["probe_port"])?.trim()?.toIntOrNull()?.takeIf { it in 1..65535 }
        val allowRemote = parseBoolFlag(txt["ar"] ?: txt["allow_remote"], default = true)
        val virtualDisplay = parseBoolFlag(txt["vdisp"], default = false)
        val codecs = decodeCodecs(txt["codecs"])
        val hostSpki = SpkiValidator.normalizeSpkiSha256(txt["fp"])
        val mac = txt["mac"]?.trim()?.takeIf { it.isNotEmpty() }?.uppercase()
        val authPolicy = RemoteAuthPolicy.fromTxtCode(txt["pol"])

        return DiscoveredLanHost(
            serviceName = serviceName,
            deviceId = deviceId,
            name = name,
            os = os,
            arch = arch,
            hostAddress = hostAddress,
            hostPort = hostPort,
            httpsPort = httpsPort,
            lanCtrlPort = lanCtrlPort,
            probePort = probePort,
            allowRemote = allowRemote,
            virtualDisplay = virtualDisplay,
            codecs = codecs,
            hostSpkiSha256 = hostSpki,
            macAddress = mac,
            authPolicy = authPolicy
        )
    }

    private fun parseBoolFlag(value: String?, default: Boolean): Boolean = when (value?.trim()?.lowercase()) {
        "1", "true", "yes", "on" -> true
        "0", "false", "no", "off" -> false
        else -> default
    }

    private fun decodeCodecs(raw: String?): List<VideoCodec> {
        if (raw.isNullOrBlank()) return listOf(VideoCodec.HEVC, VideoCodec.H264)
        val list = raw.split(',').mapNotNull { token ->
            when (token.trim().lowercase()) {
                "av1" -> VideoCodec.AV1
                "hevc", "h265" -> VideoCodec.HEVC
                "h264", "avc" -> VideoCodec.H264
                else -> null
            }
        }
        return list.ifEmpty { listOf(VideoCodec.HEVC, VideoCodec.H264) }
    }
}

/**
 * Android `NsdManager` controller-only LAN browser for `_linkpulse._udp.`.
 *
 * Pure controller rule: ONLY browses LAN hosts; NEVER registers an mDNS host service.
 * Manages `WifiManager.MulticastLock` cleanly and handles both Android 14+ (`API 34+`)
 * `registerServiceInfoCallback` and sequential legacy `resolveService`.
 */
class NsdDiscoveryService(context: Context) {
    private val appContext = context.applicationContext
    private val nsdManager = appContext.getSystemService(Context.NSD_SERVICE) as? NsdManager
    private val wifiManager = appContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager

    private val callbackExecutor: Executor = Executors.newSingleThreadExecutor { r ->
        Thread(r, "linkpulse-nsd").apply { isDaemon = true }
    }

    private val running = AtomicBoolean(false)
    private var multicastLock: WifiManager.MulticastLock? = null
    private var discoveryListener: NsdManager.DiscoveryListener? = null

    private val hostsByDeviceId = ConcurrentHashMap<String, DiscoveredLanHost>()
    private val serviceNameToDeviceId = ConcurrentHashMap<String, String>()
    private val activeInfoCallbacks = ConcurrentHashMap<String, Any>()

    // Legacy API < 34 sequential resolve queue (NsdManager rejects concurrent resolveService calls)
    private val legacyResolveQueue = ArrayDeque<NsdServiceInfo>()
    private var legacyResolveInFlight = false

    private val _hosts = MutableStateFlow<List<DiscoveredLanHost>>(emptyList())
    val hosts: StateFlow<List<DiscoveredLanHost>> = _hosts.asStateFlow()

    private val _isScanning = MutableStateFlow(false)
    val isScanning: StateFlow<Boolean> = _isScanning.asStateFlow()

    fun start() {
        val manager = nsdManager ?: return
        if (!running.compareAndSet(false, true)) return

        acquireMulticastLock()

        val listener = object : NsdManager.DiscoveryListener {
            override fun onDiscoveryStarted(serviceType: String) {
                _isScanning.value = true
            }

            override fun onServiceFound(serviceInfo: NsdServiceInfo) {
                if (!serviceInfo.serviceType.contains("_linkpulse._udp")) return
                resolveDiscoveredService(manager, serviceInfo)
            }

            override fun onServiceLost(serviceInfo: NsdServiceInfo) {
                val serviceName = serviceInfo.serviceName ?: return
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                    activeInfoCallbacks.remove(serviceName)?.let { cb ->
                        Api34NsdBridge.unregister(manager, cb)
                    }
                }
                val removedDeviceId = serviceNameToDeviceId.remove(serviceName)
                if (removedDeviceId != null) {
                    hostsByDeviceId.remove(removedDeviceId)
                    publishSnapshot()
                }
            }

            override fun onDiscoveryStopped(serviceType: String) {
                _isScanning.value = false
            }

            override fun onStartDiscoveryFailed(serviceType: String, errorCode: Int) {
                stop()
            }

            override fun onStopDiscoveryFailed(serviceType: String, errorCode: Int) {
                _isScanning.value = false
            }
        }

        discoveryListener = listener
        runCatching {
            manager.discoverServices(NsdTxtParser.SERVICE_TYPE, NsdManager.PROTOCOL_DNS_SD, listener)
        }.onFailure {
            stop()
        }
    }

    fun stop() {
        if (!running.compareAndSet(true, false)) return
        _isScanning.value = false

        val manager = nsdManager
        if (manager != null) {
            discoveryListener?.let { listener ->
                runCatching { manager.stopServiceDiscovery(listener) }
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                activeInfoCallbacks.values.forEach { cb ->
                    Api34NsdBridge.unregister(manager, cb)
                }
            }
        }
        discoveryListener = null
        activeInfoCallbacks.clear()
        synchronized(legacyResolveQueue) {
            legacyResolveQueue.clear()
            legacyResolveInFlight = false
        }
        releaseMulticastLock()
    }

    private fun resolveDiscoveredService(manager: NsdManager, serviceInfo: NsdServiceInfo) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            val serviceName = serviceInfo.serviceName ?: return
            if (activeInfoCallbacks.containsKey(serviceName)) return
            val callback = Api34NsdBridge.register(
                manager = manager,
                serviceInfo = serviceInfo,
                executor = callbackExecutor,
                onUpdated = { info -> handleResolvedService(info) },
                onLost = {
                    val devId = serviceNameToDeviceId.remove(serviceName)
                    if (devId != null) {
                        hostsByDeviceId.remove(devId)
                        publishSnapshot()
                    }
                },
                onUnregistered = { activeInfoCallbacks.remove(serviceName) }
            )
            if (callback != null) {
                activeInfoCallbacks[serviceName] = callback
            }
        } else {
            synchronized(legacyResolveQueue) {
                legacyResolveQueue.addLast(serviceInfo)
                if (!legacyResolveInFlight) {
                    drainLegacyResolveQueueLocked(manager)
                }
            }
        }
    }

    @Suppress("DEPRECATION")
    private fun drainLegacyResolveQueueLocked(manager: NsdManager) {
        val next = legacyResolveQueue.pollFirst()
        if (next == null || !running.get()) {
            legacyResolveInFlight = false
            return
        }
        legacyResolveInFlight = true
        manager.resolveService(next, object : NsdManager.ResolveListener {
            override fun onResolveFailed(serviceInfo: NsdServiceInfo, errorCode: Int) {
                synchronized(legacyResolveQueue) {
                    drainLegacyResolveQueueLocked(manager)
                }
            }

            override fun onServiceResolved(serviceInfo: NsdServiceInfo) {
                handleResolvedService(serviceInfo)
                synchronized(legacyResolveQueue) {
                    drainLegacyResolveQueueLocked(manager)
                }
            }
        })
    }

    private fun handleResolvedService(info: NsdServiceInfo) {
        val hostAddr = pickPreferredAddress(info)?.hostAddress ?: return
        val txt = info.attributes.mapValues { (_, bytes) ->
            bytes?.toString(Charsets.UTF_8) ?: ""
        }
        val parsed = NsdTxtParser.parse(
            serviceName = info.serviceName ?: "",
            hostAddress = hostAddr,
            fallbackPort = info.port,
            txt = txt
        ) ?: return

        serviceNameToDeviceId[parsed.serviceName] = parsed.deviceId
        hostsByDeviceId[parsed.deviceId] = parsed
        publishSnapshot()
    }

    @Suppress("DEPRECATION")
    private fun pickPreferredAddress(info: NsdServiceInfo): InetAddress? {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            val addrs = info.hostAddresses
            if (addrs.isNotEmpty()) {
                return addrs.firstOrNull { it is Inet4Address && !it.isLoopbackAddress }
                    ?: addrs.firstOrNull { !it.isLoopbackAddress }
                    ?: addrs.first()
            }
        }
        return info.host
    }

    private fun publishSnapshot() {
        _hosts.value = hostsByDeviceId.values.sortedBy { it.name.lowercase() }
    }

    private fun acquireMulticastLock() {
        runCatching {
            val lock = wifiManager?.createMulticastLock("linkpulse-nsd-browse")
            lock?.setReferenceCounted(false)
            lock?.acquire()
            multicastLock = lock
        }
    }

    private fun releaseMulticastLock() {
        runCatching {
            multicastLock?.takeIf { it.isHeld }?.release()
        }
        multicastLock = null
    }

    @RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
    private object Api34NsdBridge {
        fun register(
            manager: NsdManager,
            serviceInfo: NsdServiceInfo,
            executor: Executor,
            onUpdated: (NsdServiceInfo) -> Unit,
            onLost: () -> Unit,
            onUnregistered: () -> Unit
        ): Any? {
            val cb = object : NsdManager.ServiceInfoCallback {
                override fun onServiceInfoCallbackRegistrationFailed(errorCode: Int) = onUnregistered()
                override fun onServiceUpdated(info: NsdServiceInfo) = onUpdated(info)
                override fun onServiceLost() = onLost()
                override fun onServiceInfoCallbackUnregistered() = onUnregistered()
            }
            return runCatching {
                manager.registerServiceInfoCallback(serviceInfo, executor, cb)
                cb
            }.getOrNull()
        }

        fun unregister(manager: NsdManager, callback: Any) {
            val typed = callback as? NsdManager.ServiceInfoCallback ?: return
            runCatching { manager.unregisterServiceInfoCallback(typed) }
        }
    }
}
