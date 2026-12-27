import Foundation
import AVFoundation
import AudioToolbox

/// Playback-only low-latency Opus -> PCM `AudioToolbox` player for remote desktop audio.
///
/// Strictly uses `AVAudioSession.Category.playback` (never requests microphone permissions).
public final class AudioToolboxOpusPlayer: @unchecked Sendable {
    private let lock = NSLock()
    private var isMuted = false
    private var isRunning = false

    private var audioConverter: AudioConverterRef?
    private var audioQueue: AudioQueueRef?
    private var buffers: [AudioQueueBufferRef] = []
    private var nextBufferIndex = 0

    private let bufferCount = 12
    private let maxOpusFrames: UInt32 = 5760 // 120 ms @ 48 kHz
    private let pcmBytesPerFrame: UInt32 = 4 // 16-bit interleaved stereo

    private var routeObserver: NSObjectProtocol?
    private var interruptionObserver: NSObjectProtocol?

    public init() {}

    deinit {
        stop()
    }

    public func setMuted(_ muted: Bool) {
        lock.lock()
        isMuted = muted
        if let queue = audioQueue {
            AudioQueueSetParameter(queue, kAudioQueueParam_Volume, muted ? 0.0 : 1.0)
        }
        lock.unlock()
    }

    public func start() {
        lock.lock()
        defer { lock.unlock() }
        guard !isRunning else { return }

        configureAudioSession()
        installNotificationsLocked()
        setupPipelineLocked()
        isRunning = true
    }

    public func stop() {
        lock.lock()
        defer { lock.unlock() }
        isRunning = false
        removeNotificationsLocked()
        teardownPipelineLocked()
    }

    /// Synchronously decodes a borrowed Opus packet slice from `LpAudioPacketCallback` and
    /// enqueues PCM into the AudioQueue before returning.
    public func enqueueOpusPacket(_ bytes: UnsafeBufferPointer<UInt8>, ptsUs _: UInt64) {
        lock.lock()
        defer { lock.unlock() }

        guard isRunning, !isMuted,
              let converter = audioConverter,
              let queue = audioQueue,
              !buffers.isEmpty,
              let base = bytes.baseAddress,
              bytes.count > 0 else {
            return
        }

        let buf = buffers[nextBufferIndex]
        nextBufferIndex = (nextBufferIndex + 1) % buffers.count

        struct OpusInputContext {
            var ptr: UnsafePointer<UInt8>
            var len: UInt32
            var consumed: Bool
            var packetDesc: AudioStreamPacketDescription
        }

        var inputCtx = OpusInputContext(
            ptr: base,
            len: UInt32(bytes.count),
            consumed: false,
            packetDesc: AudioStreamPacketDescription(
                mStartOffset: 0,
                mVariableFramesInPacket: 0,
                mDataByteSize: UInt32(bytes.count)
            )
        )

        var outputFrames = maxOpusFrames
        var outBufferList = AudioBufferList(
            mNumberBuffers: 1,
            mBuffers: AudioBuffer(
                mNumberChannels: 2,
                mDataByteSize: maxOpusFrames * pcmBytesPerFrame,
                mData: buf.pointee.mAudioData
            )
        )

        let status = withUnsafeMutablePointer(to: &inputCtx) { ctxPtr in
            AudioConverterFillComplexBuffer(
                converter,
                { _, ioNumberDataPackets, ioData, outDataPacketDescription, inUserData in
                    guard let inUserData else { return -50 }
                    let ctx = inUserData.assumingMemoryBound(to: OpusInputContext.self)
                    if ctx.pointee.consumed {
                        ioNumberDataPackets.pointee = 0
                        return 0x6C70646E // 'lpdn' single-packet consumed sentinel
                    }
                    ctx.pointee.consumed = true
                    ioNumberDataPackets.pointee = 1
                    ioData.pointee.mNumberBuffers = 1
                    ioData.pointee.mBuffers.mNumberChannels = 2
                    ioData.pointee.mBuffers.mDataByteSize = ctx.pointee.len
                    ioData.pointee.mBuffers.mData = UnsafeMutableRawPointer(mutating: ctx.pointee.ptr)
                    if let outDesc = outDataPacketDescription,
                       let offset = MemoryLayout<OpusInputContext>.offset(of: \.packetDesc) {
                        outDesc.pointee = inUserData
                            .advanced(by: offset)
                            .assumingMemoryBound(to: AudioStreamPacketDescription.self)
                    }
                    return noErr
                },
                ctxPtr,
                &outputFrames,
                &outBufferList,
                nil
            )
        }

        guard (status == noErr || status == 0x6C70646E), outputFrames > 0 else {
            return
        }

        buf.pointee.mAudioDataByteSize = outputFrames * pcmBytesPerFrame
        AudioQueueEnqueueBuffer(queue, buf, 0, nil)
    }

    // MARK: - Private AudioToolbox Pipeline

    private func configureAudioSession() {
        let session = AVAudioSession.sharedInstance()
        try? session.setCategory(.playback, mode: .default, options: [.mixWithOthers])
        try? session.setPreferredIOBufferDuration(0.005)
        try? session.setActive(true)
    }

    private func setupPipelineLocked() {
        teardownPipelineLocked()

        var opusFormat = AudioStreamBasicDescription(
            mSampleRate: 48_000,
            mFormatID: kAudioFormatOpus,
            mFormatFlags: 0,
            mBytesPerPacket: 0,
            mFramesPerPacket: 960,
            mBytesPerFrame: 0,
            mChannelsPerFrame: 2,
            mBitsPerChannel: 0,
            mReserved: 0
        )

        var pcmFormat = AudioStreamBasicDescription(
            mSampleRate: 48_000,
            mFormatID: kAudioFormatLinearPCM,
            mFormatFlags: kLinearPCMFormatFlagIsSignedInteger | kLinearPCMFormatFlagIsPacked,
            mBytesPerPacket: pcmBytesPerFrame,
            mFramesPerPacket: 1,
            mBytesPerFrame: pcmBytesPerFrame,
            mChannelsPerFrame: 2,
            mBitsPerChannel: 16,
            mReserved: 0
        )

        var converter: AudioConverterRef?
        guard AudioConverterNew(&opusFormat, &pcmFormat, &converter) == noErr,
              let validConverter = converter else {
            return
        }
        self.audioConverter = validConverter

        var queue: AudioQueueRef?
        let queueStatus = AudioQueueNewOutput(
            &pcmFormat,
            { _, _, _ in },
            nil,
            nil,
            nil,
            0,
            &queue
        )
        guard queueStatus == noErr, let validQueue = queue else {
            AudioConverterDispose(validConverter)
            self.audioConverter = nil
            return
        }

        let bufferBytes = maxOpusFrames * pcmBytesPerFrame
        var allocated: [AudioQueueBufferRef] = []
        allocated.reserveCapacity(bufferCount)
        for _ in 0..<bufferCount {
            var buf: AudioQueueBufferRef?
            if AudioQueueAllocateBuffer(validQueue, bufferBytes, &buf) == noErr, let buf {
                allocated.append(buf)
            }
        }

        AudioQueueSetParameter(validQueue, kAudioQueueParam_Volume, isMuted ? 0.0 : 1.0)
        AudioQueueStart(validQueue, nil)

        self.audioQueue = validQueue
        self.buffers = allocated
        self.nextBufferIndex = 0
    }

    private func teardownPipelineLocked() {
        if let queue = audioQueue {
            AudioQueueStop(queue, true)
            AudioQueueDispose(queue, true)
        }
        audioQueue = nil
        buffers.removeAll()

        if let converter = audioConverter {
            AudioConverterDispose(converter)
        }
        audioConverter = nil
    }

    private func installNotificationsLocked() {
        let center = NotificationCenter.default
        routeObserver = center.addObserver(
            forName: AVAudioSession.routeChangeNotification,
            object: nil,
            queue: nil
        ) { [weak self] _ in
            self?.handleRouteOrInterruptionChange()
        }
        interruptionObserver = center.addObserver(
            forName: AVAudioSession.interruptionNotification,
            object: nil,
            queue: nil
        ) { [weak self] _ in
            self?.handleRouteOrInterruptionChange()
        }
    }

    private func removeNotificationsLocked() {
        let center = NotificationCenter.default
        if let routeObserver { center.removeObserver(routeObserver) }
        if let interruptionObserver { center.removeObserver(interruptionObserver) }
        routeObserver = nil
        interruptionObserver = nil
    }

    private func handleRouteOrInterruptionChange() {
        lock.lock()
        defer { lock.unlock() }
        guard isRunning else { return }
        configureAudioSession()
        if let queue = audioQueue {
            AudioQueueStart(queue, nil)
        }
    }
}
