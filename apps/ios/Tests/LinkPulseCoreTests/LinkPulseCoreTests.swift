import XCTest
import CoreGraphics
@testable import LinkPulseCore
@testable import LinkPulseStreaming

final class LinkPulseCoreTests: XCTestCase {
    private let validHex64 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

    func testSpkiValidatorNormalizesAndRejectsTruncatedFingerprints() throws {
        let upper = "SPKI-" + validHex64.uppercased()
        let normalized = try SpkiValidator.normalize(upper)
        XCTAssertEqual(normalized, "spki-\(validHex64)")

        let bare = try SpkiValidator.normalize(validHex64)
        XCTAssertEqual(bare, "spki-\(validHex64)")

        XCTAssertThrowsError(try SpkiValidator.normalize("spki-0123456789abcdef"))
        XCTAssertThrowsError(try SpkiValidator.normalize(""))
        XCTAssertThrowsError(try SpkiValidator.normalize("spki-\(String(repeating: "z", count: 64))"))
    }

    func testPairQrUriParserEnforcesFullSpkiPresence() throws {
        let uri = "linkpulse://pair?v=1&id=host-win-01&host=192.168.1.42&port=48191&code=482-910&fp=spki-\(validHex64)"
        let parsed = try PairQrUriParser.parse(uri)
        XCTAssertEqual(parsed.hostDeviceId, "host-win-01")
        XCTAssertEqual(parsed.targetAddr, "192.168.1.42:48191")
        XCTAssertEqual(parsed.code, "482910")
        XCTAssertEqual(parsed.hostSpkiSha256, "spki-\(validHex64)")

        let missingFp = "linkpulse://pair?v=1&id=host-win-01&host=192.168.1.42&port=48191&code=482910"
        XCTAssertThrowsError(try PairQrUriParser.parse(missingFp))

        let truncatedFp = "linkpulse://pair?v=1&id=host-win-01&host=192.168.1.42&port=48191&code=482910&fp=spki-abcd"
        XCTAssertThrowsError(try PairQrUriParser.parse(truncatedFp))
    }

    func testLocalNetworkDiscoverySkipsControllerOnlyPeers() {
        let controllerTxt: [String: String] = [
            "v": "2",
            "id": "ios-peer-1",
            "name": "Other iPhone",
            "os": "ios",
            "role": "controller"
        ]
        XCTAssertNil(LocalNetworkDiscovery.parseTxtDictionary(controllerTxt, fallbackServiceName: "Other iPhone"))

        let hostTxt: [String: String] = [
            "v": "2",
            "id": "desktop-01",
            "name": "Studio Mac",
            "os": "macos",
            "arch": "aarch64",
            "role": "host",
            "hp": "48189",
            "sp": "48184",
            "cp": "48191",
            "ar": "1",
            "codecs": "hevc,h264",
            "fp": "spki-\(validHex64)",
            "pol": "lan"
        ]
        let parsed = LocalNetworkDiscovery.parseTxtDictionary(
            hostTxt,
            fallbackServiceName: "Studio Mac",
            resolvedAddress: "192.168.1.50"
        )
        XCTAssertEqual(parsed?.deviceId, "desktop-01")
        XCTAssertEqual(parsed?.os, .macos)
        XCTAssertEqual(parsed?.lanCtrlPort, 48191)
        XCTAssertEqual(parsed?.hostSpkiSha256, "spki-\(validHex64)")
        XCTAssertEqual(parsed?.authPolicy, .lanLocalTrust)
    }

    func testSessionEventDedupGuardRejectsStaleAttemptsAndOutOfOrderSeq() {
        var guardState = SessionEventDedupGuard()
        guardState.beginAttempt(attemptId: "attempt-2", sessionId: "session-2")

        XCTAssertFalse(guardState.shouldAccept(LinkPulseEvent(event: "session_state", sessionId: "session-1", attemptId: "attempt-1", seq: 99)))
        XCTAssertTrue(guardState.shouldAccept(LinkPulseEvent(event: "session_state", sessionId: "session-2", attemptId: "attempt-2", seq: 1)))
        XCTAssertTrue(guardState.shouldAccept(LinkPulseEvent(event: "session_state", sessionId: "session-2", attemptId: "attempt-2", seq: 3)))
        XCTAssertFalse(guardState.shouldAccept(LinkPulseEvent(event: "session_state", sessionId: "session-2", attemptId: "attempt-2", seq: 2)))
        XCTAssertFalse(guardState.shouldAccept(LinkPulseEvent(event: "session_state", sessionId: "session-2", attemptId: "attempt-2", seq: 3)))
    }

    func testAnnexBParserExtractsH264ParameterSetsAndConvertsToAvcc() {
        let annexB = Data([
            0x00, 0x00, 0x00, 0x01, 0x67, 0x64, 0x00, 0x28, // SPS (type 7)
            0x00, 0x00, 0x01, 0x68, 0xEE, 0x3C,             // PPS (type 8)
            0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0x84, 0x21  // IDR (type 5)
        ])

        let unit = AnnexBParser.parseAccessUnit(codec: .h264, data: annexB)
        XCTAssertTrue(unit.hasCompleteParameterSets)
        XCTAssertTrue(unit.hasIdr)
        XCTAssertEqual(unit.sps.count, 1)
        XCTAssertEqual(unit.pps.count, 1)
        XCTAssertEqual(unit.sampleNalus.count, 1)

        let avcc = unit.toLengthPrefixedSampleData()
        XCTAssertEqual(avcc, Data([0x00, 0x00, 0x00, 0x04, 0x65, 0x88, 0x84, 0x21]))
    }

    func testAnnexBParserExtractsHevcParameterSetsAndIdr() {
        let annexB = Data([
            0x00, 0x00, 0x00, 0x01, 0x40, 0x01, 0x0C,       // VPS (type 32)
            0x00, 0x00, 0x00, 0x01, 0x42, 0x01, 0x01,       // SPS (type 33)
            0x00, 0x00, 0x01, 0x44, 0x01, 0xC0,             // PPS (type 34)
            0x00, 0x00, 0x00, 0x01, 0x26, 0x01, 0xAF, 0x02  // IDR_W_RADL (type 19)
        ])

        let unit = AnnexBParser.parseAccessUnit(codec: .hevc, data: annexB)
        XCTAssertTrue(unit.hasCompleteParameterSets)
        XCTAssertTrue(unit.hasIdr)
        XCTAssertEqual(unit.vps.count, 1)
        XCTAssertEqual(unit.sps.count, 1)
        XCTAssertEqual(unit.pps.count, 1)
        XCTAssertEqual(unit.toLengthPrefixedSampleData(), Data([0x00, 0x00, 0x00, 0x04, 0x26, 0x01, 0xAF, 0x02]))
    }

    func testCoordinateMapperHandlesPillarboxAndClamping() {
        // 16:9 video centered inside a wider 2000x1000 landscape view (rect x=111.11, w=1777.78).
        let viewSize = CGSize(width: 2000, height: 1000)
        let videoSize = CGSize(width: 1920, height: 1080)

        let center = VideoCoordinateMapper.mapToNormalized(
            point: CGPoint(x: 1000, y: 500),
            viewSize: viewSize,
            videoSize: videoSize
        )
        XCTAssertNotNil(center)
        XCTAssertTrue(center!.insideVideo)
        XCTAssertEqual(center!.xNorm, 0.5, accuracy: 0.001)
        XCTAssertEqual(center!.yNorm, 0.5, accuracy: 0.001)

        let leftMargin = VideoCoordinateMapper.mapToAbsoluteMouse(
            point: CGPoint(x: 5, y: 500),
            viewSize: viewSize,
            videoSize: videoSize
        )
        XCTAssertNotNil(leftMargin)
        XCTAssertFalse(leftMargin!.insideVideo)
        XCTAssertEqual(leftMargin!.x, 0)
        XCTAssertEqual(leftMargin!.refWidth, 1920)
        XCTAssertEqual(leftMargin!.refHeight, 1080)
    }

    @MainActor
    func testLifecycleRecoveryPreservesPinnedSpkiAcrossNetworkHandover() async throws {
        let recovery = AppLifecycleRecovery(maxReconnectAttempts: 1)
        let expectation = XCTestExpectation(description: "Reconnect invoked with pinned SPKI")
        var observedSpki: String?

        recovery.onReconnectSession = { anchor in
            observedSpki = anchor.pinnedHostSpkiSha256
            expectation.fulfill()
        }

        let anchor = try PinnedSessionAnchor(
            targetDeviceId: "host-01",
            pinnedHostSpkiSha256: validHex64,
            request: LinkPulseSessionRequest(targetDeviceId: "host-01")
        )
        recovery.registerActiveSession(anchor)

        let wifi = NetworkPathFingerprint(
            isSatisfied: true,
            usesWifi: true,
            usesCellular: false,
            usesWiredEthernet: false,
            interfaceSignature: "en0:wifi"
        )
        let cellular = NetworkPathFingerprint(
            isSatisfied: true,
            usesWifi: false,
            usesCellular: true,
            usesWiredEthernet: false,
            interfaceSignature: "pdp_ip0:cellular"
        )

        recovery.handleNetworkPathChange(wifi)
        recovery.handleNetworkPathChange(cellular)

        await fulfillment(of: [expectation], timeout: 2.0)
        XCTAssertEqual(observedSpki, "spki-\(validHex64)")
    }

    func testNativeSessionDescriptorDecodesHostSpkiSha256AndFailsClosed() throws {
        let validSpki = "spki-\(validHex64)"
        let otherHex = String(repeating: "f", count: 64)
        let otherSpki = "spki-\(otherHex)"

        // Decodes exact Rust field `host_spki_sha256` and succeeds when matching pinned SPKI.
        let validJson = """
        {
          "session_id": "11111111-1111-1111-1111-111111111111",
          "attempt_id": "22222222-2222-2222-2222-222222222222",
          "target_device_id": "host-01",
          "host_spki_sha256": "\(validSpki)",
          "view_only": false,
          "quality": "balanced"
        }
        """.data(using: .utf8)!
        let desc = try JSONDecoder().decode(NativeSessionDescriptor.self, from: validJson)
        XCTAssertEqual(desc.hostSpkiSha256, validSpki)
        XCTAssertEqual(try desc.verifiedHostSpkiSha256(matching: validSpki), validSpki)

        // Legacy/wrong field name `target_spki_sha256` MUST NOT satisfy verification (fail closed).
        let legacyJson = """
        {
          "session_id": "11111111-1111-1111-1111-111111111111",
          "target_device_id": "host-01",
          "target_spki_sha256": "\(validSpki)"
        }
        """.data(using: .utf8)!
        let legacyDesc = try JSONDecoder().decode(NativeSessionDescriptor.self, from: legacyJson)
        XCTAssertNil(legacyDesc.hostSpkiSha256)
        XCTAssertThrowsError(try legacyDesc.verifiedHostSpkiSha256(matching: validSpki))

        // Missing, empty, malformed, and mismatched `host_spki_sha256` MUST ALL fail closed.
        for bad in [nil, "", "   ", "spki-deadbeef", otherSpki] as [String?] {
            let badDesc = NativeSessionDescriptor(
                sessionId: "sess-bad",
                targetDeviceId: "host-01",
                hostSpkiSha256: bad
            )
            XCTAssertThrowsError(try badDesc.verifiedHostSpkiSha256(matching: validSpki))
        }
    }

    func testAudioQueueFreeBufferPoolPreventsInFlightReuseAndTracksOverruns() {
        let pool = AudioQueueFreeBufferPool<Int>()
        pool.install(buffers: [1, 2])
        XCTAssertEqual(pool.availableCount, 2)
        XCTAssertEqual(pool.overrunFrameCount, 0)

        let b1 = pool.dequeueOrRecordOverrun()
        let b2 = pool.dequeueOrRecordOverrun()
        XCTAssertEqual(b1, 1)
        XCTAssertEqual(b2, 2)
        XCTAssertEqual(pool.availableCount, 0)

        // All buffers in-flight -> MUST drop cleanly & increment overrun counter instead of reusing!
        XCTAssertNil(pool.dequeueOrRecordOverrun())
        XCTAssertEqual(pool.overrunFrameCount, 1)

        // Returning buffer via completion callback restores availability; duplicates/unknowns rejected.
        XCTAssertFalse(pool.returnBuffer(99))
        XCTAssertTrue(pool.returnBuffer(1))
        XCTAssertFalse(pool.returnBuffer(1))
        XCTAssertEqual(pool.availableCount, 1)
        XCTAssertEqual(pool.dequeueOrRecordOverrun(), 1)

        // Invalidate empties pool and ignores late teardown callbacks.
        pool.invalidate()
        XCTAssertEqual(pool.availableCount, 0)
        XCTAssertFalse(pool.returnBuffer(2))
        XCTAssertNil(pool.dequeueOrRecordOverrun())
    }

    func testNegotiatedVideoCodecAndFormatDecodingFromDescriptorAndEvent() throws {
        // C17: Descriptor decodes explicit video_codec / video_format without blind HEVC default.
        let h264DescJson = """
        {
          "session_id": "11111111-1111-1111-1111-111111111111",
          "attempt_id": "22222222-2222-2222-2222-222222222222",
          "target_device_id": "host-01",
          "host_spki_sha256": "spki-\(validHex64)",
          "video_codec": "h264",
          "video_format": 1,
          "media_connected": true
        }
        """.data(using: .utf8)!
        let h264Desc = try JSONDecoder().decode(NativeSessionDescriptor.self, from: h264DescJson)
        XCTAssertEqual(h264Desc.videoCodec, "h264")
        XCTAssertEqual(h264Desc.videoFormat, 0x0001)
        XCTAssertEqual(h264Desc.negotiatedVideoCodec, .h264)
        XCTAssertEqual(h264Desc.negotiatedIs10Bit, false)
        XCTAssertEqual(h264Desc.codec, .h264)

        let hevc10DescJson = """
        {
          "session_id": "11111111-1111-1111-1111-111111111111",
          "target_device_id": "host-01",
          "video_codec": "hevc",
          "video_format": 512,
          "media_connected": true
        }
        """.data(using: .utf8)!
        let hevc10Desc = try JSONDecoder().decode(NativeSessionDescriptor.self, from: hevc10DescJson)
        XCTAssertEqual(hevc10Desc.negotiatedVideoCodec, .hevc)
        XCTAssertEqual(hevc10Desc.negotiatedIs10Bit, true)

        let absentDescJson = """
        {
          "session_id": "11111111-1111-1111-1111-111111111111",
          "target_device_id": "host-01",
          "media_connected": false
        }
        """.data(using: .utf8)!
        let absentDesc = try JSONDecoder().decode(NativeSessionDescriptor.self, from: absentDescJson)
        XCTAssertNil(absentDesc.videoCodec)
        XCTAssertNil(absentDesc.videoFormat)
        XCTAssertNil(absentDesc.negotiatedVideoCodec)

        // C17: `video_format_negotiated` event decodes codec, mask, resolution, fps, and 10-bit flag.
        let eventJson = """
        {
          "type": "video_format_negotiated",
          "attempt_id": "22222222-2222-2222-2222-222222222222",
          "session_id": "11111111-1111-1111-1111-111111111111",
          "seq": 2,
          "video_format": 4096,
          "video_codec": "av1",
          "width": 3840,
          "height": 2160,
          "fps": 60,
          "is_10bit": false
        }
        """.data(using: .utf8)!
        let ev = try JSONDecoder().decode(LinkPulseEvent.self, from: eventJson)
        XCTAssertEqual(ev.event, "video_format_negotiated")
        XCTAssertEqual(ev.negotiatedVideoFormat?.videoCodec, .av1)
        XCTAssertEqual(ev.negotiatedVideoFormat?.videoFormat, 0x1000)
        XCTAssertEqual(ev.negotiatedVideoFormat?.width, 3840)
        XCTAssertEqual(ev.negotiatedVideoFormat?.height, 2160)
        XCTAssertEqual(ev.negotiatedVideoFormat?.fps, 60)
        XCTAssertEqual(ev.negotiatedVideoFormat?.is10Bit, false)
    }
}
