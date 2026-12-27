import Foundation
import CoreMedia
import CoreVideo
import VideoToolbox
import LinkPulseCore

// MARK: - Annex-B NALU Parser & AVCC/HVCC Converter

public enum AnnexBParser {
    // H.264 NALU types (`header & 0x1F`)
    public static let h264NalIdrSlice: UInt8 = 5
    public static let h264NalSei: UInt8 = 6
    public static let h264NalSps: UInt8 = 7
    public static let h264NalPps: UInt8 = 8
    public static let h264NalAud: UInt8 = 9

    // HEVC NALU types (`(header >> 1) & 0x3F`)
    public static let hevcNalBlaWLp: UInt8 = 16
    public static let hevcNalCraNut: UInt8 = 21
    public static let hevcNalVps: UInt8 = 32
    public static let hevcNalSps: UInt8 = 33
    public static let hevcNalPps: UInt8 = 34
    public static let hevcNalAud: UInt8 = 35

    public struct ParsedAccessUnit: Equatable, Sendable {
        public let codec: VideoCodec
        public var vps: [Data] = []
        public var sps: [Data] = []
        public var pps: [Data] = []
        public var sampleNalus: [Data] = []
        public var hasIdr: Bool = false

        public var hasCompleteParameterSets: Bool {
            switch codec {
            case .h264:
                return !sps.isEmpty && !pps.isEmpty
            case .hevc:
                return !vps.isEmpty && !sps.isEmpty && !pps.isEmpty
            case .av1:
                return true
            }
        }

        /// Encodes all non-parameter-set NALUs into a 4-byte big-endian length-prefixed AVCC/HVCC payload.
        public func toLengthPrefixedSampleData() -> Data {
            AnnexBParser.encodeLengthPrefixed(nalus: sampleNalus)
        }
    }

    /// Splits an Annex-B bitstream (`00 00 01` and `00 00 00 01`) into raw NALUs without start codes.
    public static func splitNalus(_ bytes: UnsafeBufferPointer<UInt8>) -> [Data] {
        guard let base = bytes.baseAddress, bytes.count >= 4 else { return [] }
        let count = bytes.count

        guard var current = findStartCode(base: base, count: count, from: 0) else {
            return []
        }

        var result: [Data] = []
        result.reserveCapacity(8)

        while true {
            let naluStart = current.offset + current.length
            if let next = findStartCode(base: base, count: count, from: naluStart) {
                var naluEnd = next.offset
                // Strip trailing zero_byte padding before a 3-byte start code.
                while naluEnd > naluStart && base[naluEnd - 1] == 0x00 {
                    naluEnd -= 1
                }
                if naluEnd > naluStart {
                    result.append(Data(bytes: base.advanced(by: naluStart), count: naluEnd - naluStart))
                }
                current = next
            } else {
                if naluStart < count {
                    result.append(Data(bytes: base.advanced(by: naluStart), count: count - naluStart))
                }
                break
            }
        }
        return result
    }

    public static func splitNalus(_ data: Data) -> [Data] {
        data.withUnsafeBytes { rawBuf in
            let typed = rawBuf.bindMemory(to: UInt8.self)
            return splitNalus(typed)
        }
    }

    /// Extracts parameter sets (SPS/PPS or VPS/SPS/PPS) and sample NALUs from an Annex-B access unit.
    public static func parseAccessUnit(codec: VideoCodec, bytes: UnsafeBufferPointer<UInt8>) -> ParsedAccessUnit {
        var unit = ParsedAccessUnit(codec: codec)
        if codec == .av1 {
            if let base = bytes.baseAddress, bytes.count > 0 {
                unit.sampleNalus.append(Data(bytes: base, count: bytes.count))
            }
            return unit
        }

        for nalu in splitNalus(bytes) {
            guard !nalu.isEmpty else { continue }
            switch codec {
            case .h264:
                let nalType = nalu[0] & 0x1F
                switch nalType {
                case h264NalSps:
                    unit.sps.append(nalu)
                case h264NalPps:
                    unit.pps.append(nalu)
                case h264NalAud:
                    continue
                case h264NalIdrSlice:
                    unit.hasIdr = true
                    unit.sampleNalus.append(nalu)
                default:
                    unit.sampleNalus.append(nalu)
                }

            case .hevc:
                guard nalu.count >= 2 else { continue }
                let nalType = (nalu[0] >> 1) & 0x3F
                switch nalType {
                case hevcNalVps:
                    unit.vps.append(nalu)
                case hevcNalSps:
                    unit.sps.append(nalu)
                case hevcNalPps:
                    unit.pps.append(nalu)
                case hevcNalAud:
                    continue
                case hevcNalBlaWLp...hevcNalCraNut:
                    unit.hasIdr = true
                    unit.sampleNalus.append(nalu)
                default:
                    unit.sampleNalus.append(nalu)
                }

            case .av1:
                break
            }
        }
        return unit
    }

    public static func parseAccessUnit(codec: VideoCodec, data: Data) -> ParsedAccessUnit {
        data.withUnsafeBytes { rawBuf in
            let typed = rawBuf.bindMemory(to: UInt8.self)
            return parseAccessUnit(codec: codec, bytes: typed)
        }
    }

    /// Packs raw NALUs into 4-byte big-endian length-prefixed AVCC/HVCC format for `CMBlockBuffer`.
    public static func encodeLengthPrefixed(nalus: [Data]) -> Data {
        var totalLength = 0
        for nalu in nalus where !nalu.isEmpty {
            totalLength += 4 + nalu.count
        }
        var out = Data(capacity: totalLength)
        for nalu in nalus where !nalu.isEmpty {
            var bigEndianLen = UInt32(nalu.count).bigEndian
            withUnsafeBytes(of: &bigEndianLen) { out.append(contentsOf: $0) }
            out.append(nalu)
        }
        return out
    }

    private static func findStartCode(
        base: UnsafePointer<UInt8>,
        count: Int,
        from: Int
    ) -> (offset: Int, length: Int)? {
        guard from + 3 <= count else { return nil }
        var i = from
        while i + 3 <= count {
            if base[i] == 0x00 && base[i + 1] == 0x00 {
                if base[i + 2] == 0x01 {
                    return (i, 3)
                }
                if i + 4 <= count && base[i + 2] == 0x00 && base[i + 3] == 0x01 {
                    return (i, 4)
                }
            }
            i += 1
        }
        return nil
    }
}

// MARK: - Decoded Frame Output

public struct DecodedVideoFrame: @unchecked Sendable {
    public let pixelBuffer: CVPixelBuffer
    public let ptsUs: UInt64
    public let decodeTimestampNs: UInt64
    public let isIdr: Bool
}

// MARK: - VideoToolbox Zero-Copy Hardware Decoder

/// Low-latency hardware H.264 / HEVC decoder outputting Metal-compatible zero-copy `CVPixelBuffer`s.
///
/// Handles Annex-B -> AVCC/HVCC conversion, dynamic parameter-set reconfiguration, background
/// session invalidation recovery, and throttled IDR recovery signaling on decode errors.
public final class VideoToolboxDecoder: @unchecked Sendable {
    public var onDecodedFrame: ((DecodedVideoFrame) -> Void)?
    public var onRequestIDR: ((String) -> Void)?

    private let lock = NSLock()
    private var codec: VideoCodec
    private var prefer10BitP010: Bool

    private var session: VTDecompressionSession?
    private var formatDescription: CMVideoFormatDescription?

    private var cachedVps: [Data] = []
    private var cachedSps: [Data] = []
    private var cachedPps: [Data] = []

    private var awaitingIdr = true
    private var consecutiveErrors = 0
    private var lastIdrRequestTimeNs: UInt64 = 0
    private let idrRequestCooldownNs: UInt64 = 250_000_000 // 250 ms
    private let rebuildErrorThreshold = 6

    public init(codec: VideoCodec = .hevc, prefer10BitP010: Bool = false) {
        self.codec = codec
        self.prefer10BitP010 = prefer10BitP010
    }

    deinit {
        invalidate()
    }

    public func configure(codec: VideoCodec, prefer10BitP010: Bool = false) {
        lock.lock()
        defer { lock.unlock() }
        if self.codec != codec || self.prefer10BitP010 != prefer10BitP010 {
            self.codec = codec
            self.prefer10BitP010 = prefer10BitP010
            teardownSessionLocked()
            cachedVps.removeAll()
            cachedSps.removeAll()
            cachedPps.removeAll()
            awaitingIdr = true
        }
    }

    /// Tears down the active `VTDecompressionSession` cleanly when iOS backgrounds the app.
    public func suspendForBackground() {
        lock.lock()
        teardownSessionLocked()
        awaitingIdr = true
        lock.unlock()
    }

    public func invalidate() {
        lock.lock()
        teardownSessionLocked()
        cachedVps.removeAll()
        cachedSps.removeAll()
        cachedPps.removeAll()
        awaitingIdr = true
        lock.unlock()
    }

    /// Synchronously parses a borrowed Annex-B frame slice from `LpVideoFrameCallback`, converts
    /// VCL slices to 4-byte length-prefixed AVCC/HVCC, and submits to `VTDecompressionSession`.
    public func decodeAnnexB(
        bytes: UnsafeBufferPointer<UInt8>,
        ptsUs: UInt64,
        isIdr: Bool
    ) {
        lock.lock()
        let activeCodec = self.codec
        let unit = AnnexBParser.parseAccessUnit(codec: activeCodec, bytes: bytes)
        let effectiveIsIdr = isIdr || unit.hasIdr

        // Refresh cached parameter sets whenever present in-band.
        var parameterSetsChanged = false
        if !unit.vps.isEmpty && unit.vps != cachedVps {
            cachedVps = unit.vps
            parameterSetsChanged = true
        }
        if !unit.sps.isEmpty && unit.sps != cachedSps {
            cachedSps = unit.sps
            parameterSetsChanged = true
        }
        if !unit.pps.isEmpty && unit.pps != cachedPps {
            cachedPps = unit.pps
            parameterSetsChanged = true
        }

        if parameterSetsChanged || session == nil || formatDescription == nil {
            if hasRequiredParameterSetsLocked() {
                let rebuilt = rebuildSessionLocked()
                if !rebuilt {
                    awaitingIdr = true
                    lock.unlock()
                    emitThrottledIdrRequest(reason: "vt_session_rebuild_failed")
                    return
                }
            } else {
                awaitingIdr = true
                lock.unlock()
                emitThrottledIdrRequest(reason: "missing_parameter_sets")
                return
            }
        }

        if awaitingIdr && !effectiveIsIdr {
            lock.unlock()
            emitThrottledIdrRequest(reason: "awaiting_idr_keyframe")
            return
        }

        let payload = unit.toLengthPrefixedSampleData()
        guard !payload.isEmpty, let activeSession = session, let activeFormat = formatDescription else {
            lock.unlock()
            return
        }

        if effectiveIsIdr {
            awaitingIdr = false
        }

        let decodeStatus = submitSampleLocked(
            avccPayload: payload,
            formatDescription: activeFormat,
            session: activeSession,
            ptsUs: ptsUs,
            isIdr: effectiveIsIdr
        )

        var shouldRequestIdrReason: String?
        if decodeStatus != noErr {
            consecutiveErrors += 1
            if decodeStatus == kVTInvalidSessionErr
                || decodeStatus == kVTVideoDecoderMalfunctionErr
                || consecutiveErrors >= rebuildErrorThreshold {
                teardownSessionLocked()
                awaitingIdr = true
                consecutiveErrors = 0
                shouldRequestIdrReason = "vt_decode_error_\(decodeStatus)"
            } else {
                awaitingIdr = true
                shouldRequestIdrReason = "vt_corrupt_frame_\(decodeStatus)"
            }
        } else {
            consecutiveErrors = 0
        }

        lock.unlock()

        if let reason = shouldRequestIdrReason {
            emitThrottledIdrRequest(reason: reason)
        }
    }

    // MARK: - Private Session Management (Lock Held)

    private func hasRequiredParameterSetsLocked() -> Bool {
        switch codec {
        case .h264:
            return !cachedSps.isEmpty && !cachedPps.isEmpty
        case .hevc:
            return !cachedVps.isEmpty && !cachedSps.isEmpty && !cachedPps.isEmpty
        case .av1:
            return false
        }
    }

    private func teardownSessionLocked() {
        if let active = session {
            VTDecompressionSessionInvalidate(active)
        }
        session = nil
        formatDescription = nil
    }

    private func rebuildSessionLocked() -> Bool {
        teardownSessionLocked()

        guard let newFormat = createFormatDescriptionLocked() else {
            return false
        }

        let pixelFormat: OSType = prefer10BitP010
            ? kCVPixelFormatType_420YpCbCr10BiPlanarVideoRange
            : kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange

        let destinationAttrs: [CFString: Any] = [
            kCVPixelBufferPixelFormatTypeKey: pixelFormat,
            kCVPixelBufferMetalCompatibilityKey: true,
            kCVPixelBufferIOSurfacePropertiesKey: [:] as [String: Any]
        ]

        var newSession: VTDecompressionSession?
        let status = VTDecompressionSessionCreate(
            allocator: kCFAllocatorDefault,
            formatDescription: newFormat,
            decoderSpecification: nil,
            imageBufferAttributes: destinationAttrs as CFDictionary,
            outputCallback: nil,
            decompressionSessionOut: &newSession
        )

        guard status == noErr, let createdSession = newSession else {
            return false
        }

        VTSessionSetProperty(createdSession, key: kVTDecompressionPropertyKey_RealTime, value: kCFBooleanTrue)

        self.formatDescription = newFormat
        self.session = createdSession
        return true
    }

    private func createFormatDescriptionLocked() -> CMVideoFormatDescription? {
        switch codec {
        case .h264:
            let sets = cachedSps + cachedPps
            return createFormatDescription(parameterSets: sets) { pointers, sizes, count, outFormat in
                CMVideoFormatDescriptionCreateFromH264ParameterSets(
                    allocator: kCFAllocatorDefault,
                    parameterSetCount: count,
                    parameterSetPointers: pointers,
                    parameterSetSizes: sizes,
                    nalUnitHeaderLength: 4,
                    formatDescriptionOut: outFormat
                )
            }

        case .hevc:
            let sets = cachedVps + cachedSps + cachedPps
            return createFormatDescription(parameterSets: sets) { pointers, sizes, count, outFormat in
                CMVideoFormatDescriptionCreateFromHEVCParameterSets(
                    allocator: kCFAllocatorDefault,
                    parameterSetCount: count,
                    parameterSetPointers: pointers,
                    parameterSetSizes: sizes,
                    nalUnitHeaderLength: 4,
                    extensions: nil,
                    formatDescriptionOut: outFormat
                )
            }

        case .av1:
            return nil
        }
    }

    private func createFormatDescription(
        parameterSets: [Data],
        creator: (
            UnsafePointer<UnsafePointer<UInt8>>,
            UnsafePointer<Int>,
            Int,
            UnsafeMutablePointer<CMFormatDescription?>
        ) -> OSStatus
    ) -> CMVideoFormatDescription? {
        guard !parameterSets.isEmpty else { return nil }
        let count = parameterSets.count
        var sizes = parameterSets.map(\.count)
        var pointers: [UnsafePointer<UInt8>] = []
        pointers.reserveCapacity(count)

        // Pin all Data backing buffers simultaneously during the CoreMedia C call.
        func recurse(_ index: Int, _ body: ([UnsafePointer<UInt8>]) -> CMVideoFormatDescription?) -> CMVideoFormatDescription? {
            if index == count {
                return body(pointers)
            }
            return parameterSets[index].withUnsafeBytes { rawBuf in
                guard let base = rawBuf.bindMemory(to: UInt8.self).baseAddress else { return nil }
                pointers.append(base)
                defer { pointers.removeLast() }
                return recurse(index + 1, body)
            }
        }

        return recurse(0) { pinnedPointers in
            var formatDesc: CMFormatDescription?
            let status = pinnedPointers.withUnsafeBufferPointer { ptrBuf in
                sizes.withUnsafeBufferPointer { sizeBuf in
                    creator(ptrBuf.baseAddress!, sizeBuf.baseAddress!, count, &formatDesc)
                }
            }
            guard status == noErr else { return nil }
            return formatDesc
        }
    }

    private func submitSampleLocked(
        avccPayload: Data,
        formatDescription: CMVideoFormatDescription,
        session: VTDecompressionSession,
        ptsUs: UInt64,
        isIdr: Bool
    ) -> OSStatus {
        let payloadLen = avccPayload.count
        var blockBuffer: CMBlockBuffer?
        let allocStatus = CMBlockBufferCreateWithMemoryBlock(
            allocator: kCFAllocatorDefault,
            memoryBlock: nil,
            blockLength: payloadLen,
            blockAllocator: kCFAllocatorDefault,
            customBlockSource: nil,
            offsetToData: 0,
            dataLength: payloadLen,
            flags: 0,
            blockBufferOut: &blockBuffer
        )
        guard allocStatus == kCMBlockBufferNoErr, let validBlock = blockBuffer else {
            return allocStatus
        }

        let copyStatus = avccPayload.withUnsafeBytes { rawBuf in
            CMBlockBufferReplaceDataBytes(
                with: rawBuf.baseAddress!,
                blockBuffer: validBlock,
                offsetIntoDestination: 0,
                dataLength: payloadLen
            )
        }
        guard copyStatus == kCMBlockBufferNoErr else {
            return copyStatus
        }

        var timing = CMSampleTimingInfo(
            duration: .invalid,
            presentationTimeStamp: CMTime(value: CMTimeValue(ptsUs), timescale: 1_000_000),
            decodeTimeStamp: .invalid
        )
        var sampleSize = payloadLen
        var sampleBuffer: CMSampleBuffer?
        let sampleStatus = CMSampleBufferCreateReady(
            allocator: kCFAllocatorDefault,
            dataBuffer: validBlock,
            formatDescription: formatDescription,
            sampleCount: 1,
            sampleTimingEntryCount: 1,
            sampleTimingArray: &timing,
            sampleSizeEntryCount: 1,
            sampleSizeArray: &sampleSize,
            sampleBufferOut: &sampleBuffer
        )
        guard sampleStatus == noErr, let validSample = sampleBuffer else {
            return sampleStatus
        }

        let decodeFlags: VTDecodeFrameFlags = [._1xRealTimePlayback]
        var infoFlags = VTDecodeInfoFlags()
        var callbackError: OSStatus = noErr
        let frameHandler = self.onDecodedFrame

        let status = VTDecompressionSessionDecodeFrameWithOutputHandler(
            session,
            sampleBuffer: validSample,
            flags: decodeFlags,
            infoFlagsOut: &infoFlags
        ) { status, _, imageBuffer, _, _ in
            if status != noErr {
                callbackError = status
                return
            }
            guard let pixelBuffer = imageBuffer else { return }
            let nowNs = DispatchTime.now().uptimeNanoseconds
            let frame = DecodedVideoFrame(
                pixelBuffer: pixelBuffer,
                ptsUs: ptsUs,
                decodeTimestampNs: nowNs,
                isIdr: isIdr
            )
            frameHandler?(frame)
        }

        return status != noErr ? status : callbackError
    }

    private func emitThrottledIdrRequest(reason: String) {
        let nowNs = DispatchTime.now().uptimeNanoseconds
        lock.lock()
        let elapsed = nowNs >= lastIdrRequestTimeNs ? (nowNs - lastIdrRequestTimeNs) : idrRequestCooldownNs
        let shouldFire = elapsed >= idrRequestCooldownNs
        if shouldFire {
            lastIdrRequestTimeNs = nowNs
        }
        let callback = onRequestIDR
        lock.unlock()

        if shouldFire {
            callback?(reason)
        }
    }
}
