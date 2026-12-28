package dev.linkpulse.android

import dev.linkpulse.android.discovery.NsdTxtParser
import dev.linkpulse.android.ffi.LinkPulseFfiException
import dev.linkpulse.android.ffi.LinkPulseNative
import dev.linkpulse.android.ffi.LinkPulseNativeBindings
import dev.linkpulse.android.ffi.NativeCallbackDispatcher
import dev.linkpulse.android.ffi.NativeJsonResult
import dev.linkpulse.android.model.AndroidKeyMapper
import dev.linkpulse.android.model.CapabilityGate
import dev.linkpulse.android.model.DeviceOs
import dev.linkpulse.android.model.HostCapabilities
import dev.linkpulse.android.model.HostSupportLevel
import dev.linkpulse.android.model.LpFfiStatus
import dev.linkpulse.android.model.LpTouchAction
import dev.linkpulse.android.model.NativeControllerEvent
import dev.linkpulse.android.model.NativeSessionDescriptor
import dev.linkpulse.android.model.RemoteAuthPolicy
import dev.linkpulse.android.model.SessionEventDeduplicator
import dev.linkpulse.android.model.SessionEventMeta
import dev.linkpulse.android.model.SessionPermission
import dev.linkpulse.android.model.SessionRequest
import dev.linkpulse.android.model.SpkiValidator
import dev.linkpulse.android.model.ToolCapabilities
import dev.linkpulse.android.model.ToolPermission
import dev.linkpulse.android.model.TouchCoordinateMapper
import dev.linkpulse.android.model.VideoCodec
import dev.linkpulse.android.tools.SafFileTransferBridge
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.nio.ByteBuffer

/**
 * Pure-JVM JUnit 4 contract tests for LinkPulse Android controller:
 * 1. Multi-touch coordinate normalization & letterbox/pillarbox aspect mapping
 * 2. Event sequence monotonic deduplication & stale attempt_id rejection
 * 3. SPKI SHA-256 format validation & `linkpulse://pair?...` QR URI enforcement
 * 4. Pure-controller & fail-closed host-tool capability gating
 * 5. NSD `_linkpulse._udp.` TXT decoding, key mapping, SAF filename sanitization, and FFI wrapper guards
 */
class LinkPulseContractTest {

    companion object {
        private const val VALID_HEX_64 =
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        private const val VALID_SPKI = "spki-$VALID_HEX_64"
    }

    // -------------------------------------------------------------------------
    // 1. Coordinate normalization & aspect-ratio mapping
    // -------------------------------------------------------------------------

    @Test
    fun touchNormalization_pillarboxedLandscapePhone_mapsCenterAndClampsMargins() {
        // Ultra-wide phone (2400x1080) displaying 16:9 desktop (1920x1080):
        // Active video rect is x=[240, 2160], y=[0, 1080], width=1920, height=1080.
        val center = TouchCoordinateMapper.mapToNormalizedTouch(
            viewX = 1200f,
            viewY = 540f,
            viewWidth = 2400f,
            viewHeight = 1080f,
            videoWidth = 1920,
            videoHeight = 1080
        )
        assertNotNull(center)
        assertTrue(center!!.insideVideo)
        assertEquals(0.5f, center.xNorm, 1e-4f)
        assertEquals(0.5f, center.yNorm, 1e-4f)

        // Left pillarbox bar should clamp cleanly to x=0.0 with insideVideo=false
        val leftMargin = TouchCoordinateMapper.mapToNormalizedTouch(
            viewX = 50f,
            viewY = 540f,
            viewWidth = 2400f,
            viewHeight = 1080f,
            videoWidth = 1920,
            videoHeight = 1080
        )
        assertNotNull(leftMargin)
        assertFalse(leftMargin!!.insideVideo)
        assertEquals(0.0f, leftMargin.xNorm, 1e-5f)
        assertEquals(0.5f, leftMargin.yNorm, 1e-4f)
    }

    @Test
    fun touchNormalization_letterboxedPortraitPhone_mapsCornersAndRejectsInvalidDims() {
        // Portrait phone (1080x2400) displaying 16:9 (1920x1080):
        // Active video rect height = 1080 / (16/9) = 607.5, y starts at (2400 - 607.5)/2 = 896.25
        val topLeft = TouchCoordinateMapper.mapToNormalizedTouch(
            viewX = 0f,
            viewY = 896.25f,
            viewWidth = 1080f,
            viewHeight = 2400f,
            videoWidth = 1920,
            videoHeight = 1080
        )
        assertNotNull(topLeft)
        assertTrue(topLeft!!.insideVideo)
        assertEquals(0.0f, topLeft.xNorm, 1e-4f)
        assertEquals(0.0f, topLeft.yNorm, 1e-4f)

        val absMouse = TouchCoordinateMapper.mapToAbsoluteMouse(
            viewX = 1080f,
            viewY = 896.25f + 607.5f,
            viewWidth = 1080f,
            viewHeight = 2400f,
            videoWidth = 1920,
            videoHeight = 1080
        )
        assertNotNull(absMouse)
        assertEquals(1919.toShort(), absMouse!!.x)
        assertEquals(1079.toShort(), absMouse.y)
        assertEquals(1920.toShort(), absMouse.refWidth)
        assertEquals(1080.toShort(), absMouse.refHeight)

        assertNull(TouchCoordinateMapper.computeViewport(0f, 1080f, 1920, 1080))
        assertNull(TouchCoordinateMapper.computeViewport(1080f, 2400f, 0, 1080))
    }

    // -------------------------------------------------------------------------
    // 2. Event sequence deduplication & stale attempt_id rejection
    // -------------------------------------------------------------------------

    @Test
    fun eventDeduplicator_enforcesMonotonicSeqAndDropsStaleAttempts() {
        val dedup = SessionEventDeduplicator()
        dedup.beginAttempt(attemptId = "attempt-1", sessionId = "sess-1")

        val ev1 = NativeControllerEvent(
            type = "session_status",
            sessionId = "sess-1",
            attemptId = "attempt-1",
            seq = 1L,
            phase = "connecting"
        )
        val ev2Dup = ev1.copy(phase = "duplicate")
        val ev3NestedMeta = NativeControllerEvent(
            type = "session_status",
            meta = SessionEventMeta(attemptId = "attempt-1", sessionId = "sess-1", seq = 2L),
            phase = "first_frame_presented"
        )
        val evOutOfOrder = NativeControllerEvent(
            type = "session_status",
            sessionId = "sess-1",
            attemptId = "attempt-1",
            seq = 1L,
            phase = "connecting"
        )
        val evStaleAttempt = NativeControllerEvent(
            type = "session_ended",
            sessionId = "sess-1",
            attemptId = "attempt-0",
            seq = 99L,
            reason = "stale"
        )

        assertTrue(dedup.shouldAccept(ev1))
        assertFalse(dedup.shouldAccept(ev2Dup))
        assertTrue(dedup.shouldAccept(ev3NestedMeta))
        assertFalse(dedup.shouldAccept(evOutOfOrder))
        assertFalse(dedup.shouldAccept(evStaleAttempt))

        // Starting a new attempt resets sequence tracking and rejects previous attempt-1 events
        dedup.beginAttempt(attemptId = "attempt-2", sessionId = "sess-2")
        assertFalse(dedup.shouldAccept(ev1.copy(seq = 10L)))
        assertTrue(
            dedup.shouldAccept(
                NativeControllerEvent(
                    type = "session_status",
                    sessionId = "sess-2",
                    attemptId = "attempt-2",
                    seq = 1L,
                    phase = "connecting"
                )
            )
        )
    }

    // -------------------------------------------------------------------------
    // 3. SPKI SHA-256 format validation & QR URI parsing
    // -------------------------------------------------------------------------

    @Test
    fun spkiValidator_acceptsFull64HexAndRejectsTruncatedOrMalformed() {
        assertEquals(VALID_SPKI, SpkiValidator.normalizeSpkiSha256(VALID_SPKI))
        assertEquals(VALID_SPKI, SpkiValidator.normalizeSpkiSha256(VALID_HEX_64.uppercase()))
        assertEquals(VALID_SPKI, SpkiValidator.normalizeSpkiSha256("  SPKI-${VALID_HEX_64.uppercase()}  "))

        // Reject empty, truncated, oversized, and non-hex strings
        assertFalse(SpkiValidator.isValidSpkiSha256(null))
        assertFalse(SpkiValidator.isValidSpkiSha256(""))
        assertFalse(SpkiValidator.isValidSpkiSha256("spki-0123456789abcdef"))
        assertFalse(SpkiValidator.isValidSpkiSha256("spki-${VALID_HEX_64.dropLast(1)}"))
        assertFalse(SpkiValidator.isValidSpkiSha256("spki-${VALID_HEX_64}a"))
        assertFalse(SpkiValidator.isValidSpkiSha256("spki-${"z".repeat(64)}"))
    }

    @Test
    fun qrUriParser_requiresCompleteSpkiAndValidFields() {
        val validUri =
            "linkpulse://pair?v=1&id=host-win-01&host=192.168.1.42&port=48191&code=482-910&fp=$VALID_SPKI"
        val parsed = SpkiValidator.parsePairQrUri(validUri).getOrThrow()
        assertEquals("host-win-01", parsed.hostDeviceId)
        assertEquals("192.168.1.42:48191", parsed.targetAddr)
        assertEquals("482910", parsed.code)
        assertEquals(VALID_SPKI, parsed.hostSpkiSha256)

        // Missing fp MUST fail closed
        val missingFp = "linkpulse://pair?v=1&id=host-win-01&host=192.168.1.42&port=48191&code=482910"
        assertTrue(SpkiValidator.parsePairQrUri(missingFp).isFailure)

        // Truncated fp MUST fail closed
        val shortFp = "linkpulse://pair?v=1&id=host-win-01&host=192.168.1.42&port=48191&code=482910&fp=spki-deadbeef"
        assertTrue(SpkiValidator.parsePairQrUri(shortFp).isFailure)

        // Port 0 and invalid scheme MUST fail closed
        val zeroPort = "linkpulse://pair?v=1&id=host-win-01&host=192.168.1.42&port=0&code=482910&fp=$VALID_SPKI"
        assertTrue(SpkiValidator.parsePairQrUri(zeroPort).isFailure)
        assertTrue(SpkiValidator.parsePairQrUri("https://pair?id=a").isFailure)
    }

    // -------------------------------------------------------------------------
    // 4. Capability gating & pure-controller enforcement
    // -------------------------------------------------------------------------

    @Test
    fun capabilityGate_enforcesPureControllerAndFailClosedPermissions() {
        val androidCaps = HostCapabilities(supportLevel = HostSupportLevel.CONTROLLER_ONLY_FALLBACK)
        val fullHostCaps = HostCapabilities(supportLevel = HostSupportLevel.FULL_HOST)
        assertTrue(CapabilityGate.isPureController(androidCaps))
        assertFalse(CapabilityGate.isPureController(fullHostCaps))

        val hostToolsAll = ToolCapabilities(
            busTlsH2 = true,
            terminal = true,
            clipboardText = true,
            fileTransfer = true
        )
        val permAllTools = SessionPermission(
            view = true,
            input = true,
            tools = ToolPermission(
                clipboardRead = true,
                clipboardWrite = true,
                fileUpload = true,
                fileDownload = true,
                terminal = true,
                portMapping = false
            )
        )

        // View-only blocks ALL input and host tools even if host advertises them
        assertFalse(CapabilityGate.canSendInput(viewOnly = true, permission = permAllTools))
        assertFalse(CapabilityGate.canOpenTerminal(viewOnly = true, hostTools = hostToolsAll, permission = permAllTools))
        assertFalse(CapabilityGate.canUploadFile(viewOnly = true, hostTools = hostToolsAll, permission = permAllTools))
        assertFalse(
            CapabilityGate.canSyncClipboardText(
                viewOnly = true,
                hostTools = hostToolsAll,
                permission = permAllTools,
                textUtf8Bytes = 12
            )
        )

        // Control-only permission allows input but fails closed on host tools
        val controlOnly = SessionPermission.CONTROL_ONLY
        assertTrue(CapabilityGate.canSendInput(viewOnly = false, permission = controlOnly))
        assertFalse(CapabilityGate.canOpenTerminal(viewOnly = false, hostTools = hostToolsAll, permission = controlOnly))
        assertFalse(CapabilityGate.canUploadFile(viewOnly = false, hostTools = hostToolsAll, permission = controlOnly))

        // Explicit intersection grants tools and enforces 1 MiB clipboard bound
        assertTrue(CapabilityGate.canOpenTerminal(viewOnly = false, hostTools = hostToolsAll, permission = permAllTools))
        assertTrue(CapabilityGate.canUploadFile(viewOnly = false, hostTools = hostToolsAll, permission = permAllTools))
        assertTrue(
            CapabilityGate.canSyncClipboardText(
                viewOnly = false,
                hostTools = hostToolsAll,
                permission = permAllTools,
                textUtf8Bytes = CapabilityGate.MAX_CLIPBOARD_BYTES
            )
        )
        assertFalse(
            CapabilityGate.canSyncClipboardText(
                viewOnly = false,
                hostTools = hostToolsAll,
                permission = permAllTools,
                textUtf8Bytes = CapabilityGate.MAX_CLIPBOARD_BYTES + 1
            )
        )
    }

    // -------------------------------------------------------------------------
    // 5. NSD TXT parsing, Key mapping, SAF sanitization & LinkPulseNative guards
    // -------------------------------------------------------------------------

    @Test
    fun nsdTxtParser_decodesV2HostAndFiltersPureControllers() {
        val host = NsdTxtParser.parse(
            serviceName = "workstation",
            hostAddress = "192.168.50.10",
            fallbackPort = 48189,
            txt = mapOf(
                "v" to "2",
                "id" to "win-host-1",
                "name" to "Office Desktop",
                "os" to "windows",
                "arch" to "x86_64",
                "role" to "host",
                "hp" to "48189",
                "sp" to "48184",
                "cp" to "48191",
                "ar" to "1",
                "vdisp" to "1",
                "codecs" to "av1,hevc,h264",
                "fp" to VALID_SPKI,
                "pol" to "lan"
            )
        )
        assertNotNull(host)
        assertEquals("win-host-1", host!!.deviceId)
        assertEquals(DeviceOs.WINDOWS, host.os)
        assertEquals(listOf(VideoCodec.AV1, VideoCodec.HEVC, VideoCodec.H264), host.codecs)
        assertEquals(VALID_SPKI, host.hostSpkiSha256)
        assertEquals(RemoteAuthPolicy.LAN_LOCAL_TRUST, host.authPolicy)
        assertEquals("192.168.50.10:48191", host.pairEndpoint)

        // Controller-only mDNS entries MUST be ignored
        val controllerPeer = NsdTxtParser.parse(
            serviceName = "pixel",
            hostAddress = "192.168.50.11",
            fallbackPort = 48189,
            txt = mapOf("id" to "android-ctrl-1", "role" to "controller")
        )
        assertNull(controllerPeer)
    }

    @Test
    fun androidKeyMapperAndSafSanitizer_produceSafeOutputs() {
        val keyA = AndroidKeyMapper.androidKeyCodeToVk(AndroidKeyMapper.KEYCODE_A)
        assertEquals(0x41.toShort(), keyA?.vkCode)
        assertFalse(keyA!!.extended)

        val keyLeft = AndroidKeyMapper.androidKeyCodeToVk(AndroidKeyMapper.KEYCODE_DPAD_LEFT)
        assertEquals(0x25.toShort(), keyLeft?.vkCode)
        assertTrue(keyLeft!!.extended)

        assertEquals("report.pdf", SafFileTransferBridge.sanitizeFileName("../../etc/report.pdf"))
        assertEquals("file.bin", SafFileTransferBridge.sanitizeFileName("///"))
        assertEquals("Downloads", SafFileTransferBridge.sanitizeRemoteDir("../Windows/System32"))
    }

    @Test
    fun linkPulseNative_enforcesAbiVersionSpkiPrecheckAndLifecycleSafety() {
        val fake = FakeNativeBindings(abi = 99)
        val wrongAbiClient = LinkPulseNative(fake)
        try {
            wrongAbiClient.initialize("/tmp/lp", "Pixel")
            fail("Expected ABI mismatch exception")
        } catch (ex: LinkPulseFfiException) {
            assertEquals(LpFfiStatus.ERR_UNSUPPORTED, ex.status)
        }

        val okFake = FakeNativeBindings(abi = LinkPulseNative.EXPECTED_ABI_VERSION)
        val client = LinkPulseNative(okFake)
        client.initialize("/tmp/lp", "Pixel")
        assertTrue(client.isOpen)

        // Truncated SPKI MUST be rejected before touching JNI
        try {
            client.redeemLanPair("192.168.1.5:48191", "123456", "spki-short")
            fail("Expected invalid SPKI exception")
        } catch (ex: LinkPulseFfiException) {
            assertEquals(LpFfiStatus.ERR_INVALID_ARG, ex.status)
            assertEquals(0, okFake.redeemCalls)
        }

        // Clamped touch coordinates pass through safely
        val touchStatus = client.sendTouch(0, LpTouchAction.DOWN, 1.5f, -0.2f, 2.0f)
        assertEquals(LpFfiStatus.OK, touchStatus)
        assertEquals(1.0f, okFake.lastTouchX, 1e-5f)
        assertEquals(0.0f, okFake.lastTouchY, 1e-5f)
        assertEquals(1.0f, okFake.lastTouchPressure, 1e-5f)

        // Zero-copy DirectByteBuffer hot-path video/audio dispatch reaches sinks synchronously
        var receivedVideoBytes = 0
        var receivedVideoIdr = false
        var receivedAudioBytes = 0
        client.videoFrameSink = dev.linkpulse.android.ffi.VideoFrameSink { buf, _, isIdr ->
            receivedVideoBytes = buf.remaining()
            receivedVideoIdr = isIdr
        }
        client.audioPacketSink = dev.linkpulse.android.ffi.AudioPacketSink { buf, _ ->
            receivedAudioBytes = buf.remaining()
        }
        okFake.dispatcher!!.onNativeVideoFrame(ByteBuffer.allocateDirect(16), 1_000L, true)
        okFake.dispatcher!!.onNativeAudioPacket(ByteBuffer.allocateDirect(8), 2_000L)
        assertEquals(16, receivedVideoBytes)
        assertTrue(receivedVideoIdr)
        assertEquals(8, receivedAudioBytes)

        // Closing detaches callbacks, destroys handle, and blocks subsequent calls
        client.close()
        assertFalse(client.isOpen)
        assertTrue(okFake.destroyed)
        assertEquals(LpFfiStatus.ERR_NOT_CONNECTED, client.sendTouch(0, LpTouchAction.UP, 0.5f, 0.5f, 0f))
    }

    @Test
    fun startSession_propagatesAttemptIdAndAcceptsRealRustCallbacksAndVerifiesHostSpki() {
        val attemptId = "11111111-2222-3333-4444-555555555555"
        val sessionId = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"

        val fake = FakeNativeBindings(
            abi = LinkPulseNative.EXPECTED_ABI_VERSION,
            onStartSession = { reqJson, dispatcher ->
                // I21: Request JSON MUST carry caller-provided `attempt_id` and `host_spki_sha256`
                assertTrue(reqJson.contains(""""attempt_id":"$attemptId""""))
                assertTrue(reqJson.contains(""""host_spki_sha256":"$VALID_SPKI""""))
                // Rust emits synchronous connecting + connected callbacks with the authoritative attempt_id
                dispatcher?.onNativeEvent(
                    """{"type":"session_status","attempt_id":"$attemptId","session_id":"$sessionId","seq":1,"phase":"connecting"}"""
                )
                dispatcher?.onNativeEvent(
                    """{"type":"session_status","attempt_id":"$attemptId","session_id":"$sessionId","seq":2,"phase":"connected"}"""
                )
                NativeJsonResult(
                    LpFfiStatus.OK.code,
                    """{"session_id":"$sessionId","attempt_id":"$attemptId","target_device_id":"host-01","quality":"balanced","backend":"android_mediacodec_surface","view_only":false,"virtual_display":false,"host_spki_sha256":"$VALID_SPKI"}"""
                )
            }
        )
        val dedup = SessionEventDeduplicator()
        val client = LinkPulseNative(fake, dedup)
        client.initialize("/tmp/lp", "Pixel")
        client.beginSessionAttempt(attemptId)

        val descriptor = client.startSession(
            SessionRequest(
                targetDeviceId = "host-01",
                attemptId = attemptId,
                hostSpkiSha256 = VALID_SPKI
            )
        )
        assertEquals(attemptId, descriptor.attemptId)
        assertEquals(VALID_SPKI, descriptor.hostSpkiSha256)
        assertEquals(VALID_SPKI, descriptor.requireVerifiedHostSpki(VALID_SPKI).getOrThrow())

        // Subsequent callback with seq=3 for the SAME attempt_id MUST be accepted, while seq=2 replay is dropped!
        assertFalse(
            dedup.shouldAccept(
                NativeControllerEvent(type = "session_status", attemptId = attemptId, sessionId = sessionId, seq = 2L)
            )
        )
        assertTrue(
            dedup.shouldAccept(
                NativeControllerEvent(type = "session_status", attemptId = attemptId, sessionId = sessionId, seq = 3L)
            )
        )

        // Adopting a different Rust-generated attempt_id resets sequence tracking and accepts its events
        val rustAttemptId = "99999999-8888-7777-6666-555555555555"
        dedup.adoptSessionDescriptor(rustAttemptId, "sess-new")
        assertTrue(
            dedup.shouldAccept(
                NativeControllerEvent(type = "session_status", attemptId = rustAttemptId, sessionId = "sess-new", seq = 1L)
            )
        )

        // C19: Missing, empty, malformed, or mismatched host_spki_sha256 MUST fail closed
        assertTrue(NativeSessionDescriptor(sessionId = sessionId, targetDeviceId = "host-01", hostSpkiSha256 = null).requireVerifiedHostSpki(VALID_SPKI).isFailure)
        assertTrue(NativeSessionDescriptor(sessionId = sessionId, targetDeviceId = "host-01", hostSpkiSha256 = "").requireVerifiedHostSpki(VALID_SPKI).isFailure)
        assertTrue(NativeSessionDescriptor(sessionId = sessionId, targetDeviceId = "host-01", hostSpkiSha256 = "spki-short").requireVerifiedHostSpki(VALID_SPKI).isFailure)
        assertTrue(
            NativeSessionDescriptor(
                sessionId = sessionId,
                targetDeviceId = "host-01",
                hostSpkiSha256 = "spki-${"f".repeat(64)}"
            ).requireVerifiedHostSpki(VALID_SPKI).isFailure
        )

        client.close()
    }

    @Test
    fun c17_negotiatedVideoFormat_propagatesFromEventAndDescriptorToSink() {
        val attemptId = "33333333-4444-5555-6666-777777777777"
        val sessionId = "bbbbbbbb-cccc-dddd-eeee-ffffffffffff"
        val observedFormats = mutableListOf<dev.linkpulse.android.ffi.NegotiatedVideoFormat>()

        val fake = FakeNativeBindings(
            abi = LinkPulseNative.EXPECTED_ABI_VERSION,
            onStartSession = { _, dispatcher ->
                dispatcher?.onNativeEvent(
                    """{"type":"video_format_negotiated","attempt_id":"$attemptId","session_id":"$sessionId","seq":1,"video_format":1,"video_codec":"h264","width":1920,"height":1080,"fps":60,"is_10bit":false}"""
                )
                NativeJsonResult(
                    LpFfiStatus.OK.code,
                    """{"session_id":"$sessionId","attempt_id":"$attemptId","target_device_id":"host-01","quality":"balanced","backend":"android_mediacodec_surface","view_only":false,"virtual_display":false,"media_connected":true,"video_codec":"h264","video_format":1,"host_spki_sha256":"$VALID_SPKI"}"""
                )
            }
        )
        val client = LinkPulseNative(fake)
        client.initialize("/tmp/lp", "Pixel")
        client.videoFormatSink = dev.linkpulse.android.ffi.VideoFormatSink { fmt ->
            observedFormats.add(fmt)
        }

        val desc = client.startSession(
            SessionRequest(targetDeviceId = "host-01", attemptId = attemptId, hostSpkiSha256 = VALID_SPKI)
        )
        assertEquals("h264", desc.videoCodec)
        assertEquals(0x0001, desc.videoFormat)
        assertEquals(VideoCodec.H264, desc.resolvedVideoCodec())
        assertEquals(1, observedFormats.size)
        assertEquals(VideoCodec.H264, observedFormats[0].videoCodec)
        assertEquals(0x0001, observedFormats[0].videoFormat)
        assertEquals(1920, observedFormats[0].width)
        assertEquals(1080, observedFormats[0].height)
        assertEquals(60, observedFormats[0].fps)
        assertFalse(observedFormats[0].is10Bit)

        // Mid-session HEVC Main10 (0x0200) & AV1 (0x1000) renegotiation events
        fake.dispatcher!!.onNativeEvent(
            """{"type":"video_format_negotiated","attempt_id":"$attemptId","session_id":"$sessionId","seq":2,"video_format":512,"video_codec":"hevc","width":2560,"height":1440,"fps":120,"is_10bit":true}"""
        )
        fake.dispatcher!!.onNativeEvent(
            """{"type":"video_format_negotiated","attempt_id":"$attemptId","session_id":"$sessionId","seq":3,"video_format":4096,"video_codec":"av1","width":3840,"height":2160,"fps":60,"is_10bit":false}"""
        )
        assertEquals(3, observedFormats.size)
        assertEquals(VideoCodec.HEVC, observedFormats[1].videoCodec)
        assertTrue(observedFormats[1].is10Bit)
        assertEquals(VideoCodec.AV1, observedFormats[2].videoCodec)
        assertFalse(observedFormats[2].is10Bit)
        assertEquals(VideoCodec.AV1, client.activeNegotiatedVideoFormat?.videoCodec)

        client.close()
        assertNull(client.activeNegotiatedVideoFormat)
    }

    private class FakeNativeBindings(
        private val abi: Int,
        private val onStartSession: ((String, NativeCallbackDispatcher?) -> NativeJsonResult)? = null
    ) : LinkPulseNativeBindings {
        var destroyed = false
        var redeemCalls = 0
        var lastTouchX = -1f
        var lastTouchY = -1f
        var lastTouchPressure = -1f
        var dispatcher: NativeCallbackDispatcher? = null

        override fun abiVersion(): Int = abi
        override fun clientCreate(dataDir: String, deviceName: String): Long = 42L
        override fun clientDestroy(ctxPtr: Long) { destroyed = true }
        override fun setCallbacks(ctxPtr: Long, dispatcher: NativeCallbackDispatcher?): Int {
            this.dispatcher = dispatcher
            return LpFfiStatus.OK.code
        }

        override fun listDevicesJson(ctxPtr: Long): String = "[]"
        override fun getAuthStateJson(ctxPtr: Long): String =
            """{"authenticated":false,"server_url":"","connection_state":"disconnected"}"""
        override fun getCapabilitiesJson(ctxPtr: Long): String =
            """{"contract_version":1,"support_level":"controller_only_fallback"}"""

        override fun redeemLanPairJson(
            ctxPtr: Long,
            targetAddr: String,
            code: String,
            expectedSpki: String
        ): NativeJsonResult {
            redeemCalls++
            return NativeJsonResult(LpFfiStatus.OK.code, "{}")
        }

        override fun revokeHost(ctxPtr: Long, deviceId: String): Int = LpFfiStatus.OK.code
        override fun startSessionJson(ctxPtr: Long, sessionRequestJson: String): NativeJsonResult =
            onStartSession?.invoke(sessionRequestJson, dispatcher)
                ?: NativeJsonResult(LpFfiStatus.OK.code, "{}")

        override fun stopSession(ctxPtr: Long): Int = LpFfiStatus.OK.code

        override fun sendTouch(
            ctxPtr: Long,
            pointerId: Int,
            action: Int,
            xNorm: Float,
            yNorm: Float,
            pressure: Float
        ): Int {
            lastTouchX = xNorm
            lastTouchY = yNorm
            lastTouchPressure = pressure
            return LpFfiStatus.OK.code
        }

        override fun sendMouseAbs(ctxPtr: Long, x: Short, y: Short, refWidth: Short, refHeight: Short): Int =
            LpFfiStatus.OK.code

        override fun sendKey(ctxPtr: Long, vkCode: Short, pressed: Boolean, modifiers: Byte): Int =
            LpFfiStatus.OK.code

        override fun clipboardSyncText(ctxPtr: Long, targetDeviceId: String, text: String): Int =
            LpFfiStatus.OK.code

        override fun fileTransferEnqueueJson(ctxPtr: Long, transferRequestJson: String): NativeJsonResult =
            NativeJsonResult(LpFfiStatus.OK.code, "{}")

        override fun terminalOpenJson(ctxPtr: Long, openRequestJson: String): NativeJsonResult =
            NativeJsonResult(LpFfiStatus.OK.code, "{}")

        override fun terminalWriteB64(ctxPtr: Long, terminalId: String, dataB64: String): Int =
            LpFfiStatus.OK.code

        override fun terminalResize(ctxPtr: Long, terminalId: String, cols: Int, rows: Int): Int =
            LpFfiStatus.OK.code

        override fun terminalClose(ctxPtr: Long, terminalId: String): Int = LpFfiStatus.OK.code
    }
}
