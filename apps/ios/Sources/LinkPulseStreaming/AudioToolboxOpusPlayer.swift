import Foundation
import AVFoundation
import AudioToolbox

/// Thread-safe free-buffer pool enforcing strict AudioQueue buffer ownership (C20).
///
/// Ownership invariant:
/// - Allocated buffers start inside `availableBuffers`.
/// - Producers dequeue ONLY from `availableBuffers`; if empty (all buffers are in-flight inside
///   `AudioQueue`), frames are dropped cleanly and `droppedOverrunFrames` is incremented instead of
///   overwriting memory still owned by CoreAudio.
/// - Enqueued buffers are returned to `availableBuffers` EXCLUSIVELY when `AudioQueueOutputCallback`
///   completes (or immediately rolled back if `AudioConverter` / `AudioQueueEnqueueBuffer` fails
///   before AudioQueue takes ownership).
public final class AudioQueueFreeBufferPool<Buffer: Hashable>: @unchecked Sendable {
    private let poolLock = NSLock()
    private var active = false
    private var allocatedSet: Set<Buffer> = []
    private var availableBuffers: [Buffer] = []
    private var droppedOverrunFrames: UInt64 = 0

    public init() {}

    public var overrunFrameCount: UInt64 {
        poolLock.lock()
        defer { poolLock.unlock() }
        return droppedOverrunFrames
    }

    public var availableCount: Int {
        poolLock.lock()
        defer { poolLock.unlock() }
        return availableBuffers.count
    }

    public func install(buffers: [Buffer]) {
        poolLock.lock()
        active = true
        allocatedSet = Set(buffers)
        availableBuffers = buffers
        poolLock.unlock()
    }

    /// Dequeues a free buffer exclusively owned by the caller, or returns `nil` and increments the
    /// overrun counter when all buffers are currently in-flight.
    public func dequeueOrRecordOverrun() -> Buffer? {
        poolLock.lock()
        defer { poolLock.unlock() }
        guard active else { return nil }
        guard !availableBuffers.isEmpty else {
            droppedOverrunFrames &+= 1
            return nil
        }
        return availableBuffers.removeFirst()
    }

    /// Returns a buffer to the free pool (invoked by `AudioQueueOutputCallback` or on pre-enqueue
    /// error rollback). Rejects unknown or already-free buffers and ignores callbacks after teardown.
    @discardableResult
    public func returnBuffer(_ buffer: Buffer) -> Bool {
        poolLock.lock()
        defer { poolLock.unlock() }
        guard active, allocatedSet.contains(buffer), !availableBuffers.contains(buffer) else {
            return false
        }
        availableBuffers.append(buffer)
        return true
    }

    /// Invalidates the pool prior to `AudioQueueStop`/`AudioQueueDispose` so any synchronous
    /// CoreAudio drain callbacks return immediately without deadlocking on the outer player lock.
    public func invalidate() {
        poolLock.lock()
        active = false
        availableBuffers.removeAll()
        allocatedSet.removeAll()
        poolLock.unlock()
    }
}

private final class AudioQueueCallbackContext {
    let pool = AudioQueueFreeBufferPool<AudioQueueBufferRef>()
    private let queueLock = NSLock()
    private var queueRef: AudioQueueRef?

    func bind(queue: AudioQueueRef, buffers: [AudioQueueBufferRef]) {
        queueLock.lock()
        queueRef = queue
        queueLock.unlock()
        pool.install(buffers: buffers)
    }

    func invalidate() {
        pool.invalidate()
        queueLock.lock()
        queueRef = nil
        queueLock.unlock()
    }

    func handleOutputComplete(queue: AudioQueueRef, buffer: AudioQueueBufferRef) {
        queueLock.lock()
        let expectedQueue = queueRef
        queueLock.unlock()
        guard expectedQueue == queue else { return }
        pool.returnBuffer(buffer)
    }
}

private let linkPulseAudioQueueOutputCallback: AudioQueueOutputCallback = { inUserData, inAQ, inBuffer in
    guard let inUserData else { return }
    let ctx = Unmanaged<AudioQueueCallbackContext>.fromOpaque(inUserData).takeUnretainedValue()
    ctx.handleOutputComplete(queue: inAQ, buffer: inBuffer)
}

/// Playback-only low-latency Opus -> PCM `AudioToolbox` player for remote desktop audio.
///
/// Strictly uses `AVAudioSession.Category.playback` (never requests microphone permissions).
/// Guards AudioQueue buffer lifetimes via `AudioQueueFreeBufferPool` so in-flight buffers are
/// never overwritten concurrently (C20).
public final class AudioToolboxOpusPlayer: @unchecked Sendable {
    private let lock = NSLock()
    private var isMuted = false
    private var isRunning = false

    private var audioConverter: AudioConverterRef?
    private var audioQueue: AudioQueueRef?
    private var callbackContext: AudioQueueCallbackContext?
    private var retainedCallbackContextPtr: UnsafeMutableRawPointer?

    private let bufferCount = 12
    private let maxOpusFrames: UInt32 = 5760 // 120 ms @ 48 kHz
    private let pcmBytesPerFrame: UInt32 = 4 // 16-bit interleaved stereo

    private var routeObserver: NSObjectProtocol?
    private var interruptionObserver: NSObjectProtocol?

    public init() {}

    deinit {
        stop()
    }

    /// Number of decoded Opus packets cleanly dropped because every allocated AudioQueue buffer
    /// was still in-flight (zero concurrent overwrite of AudioQueue-owned memory).
    public var droppedOverrunFrames: UInt64 {
        lock.lock()
        let ctx = callbackContext
        lock.unlock()
        return ctx?.pool.overrunFrameCount ?? 0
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
        isRunning = false
        removeNotificationsLocked()
        let teardown = detachPipelineLocked()
        lock.unlock()

        disposeDetachedPipeline(teardown)
    }

    /// Synchronously decodes a borrowed Opus packet slice from `LpAudioPacketCallback` and
    /// enqueues PCM into the AudioQueue using ONLY an idle buffer from `availableBuffers`.
    public func enqueueOpusPacket(_ bytes: UnsafeBufferPointer<UInt8>, ptsUs _: UInt64) {
        lock.lock()
        defer { lock.unlock() }

        guard isRunning, !isMuted,
              let converter = audioConverter,
              let queue = audioQueue,
              let ctx = callbackContext,
              let base = bytes.baseAddress,
              bytes.count > 0 else {
            return
        }

        // C20: Dequeue strictly from the free pool; drop frame cleanly if all buffers are in-flight.
        guard let buf = ctx.pool.dequeueOrRecordOverrun() else {
            return
        }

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
            // Buffer was never handed to AudioQueue; return it immediately so the pool never leaks.
            ctx.pool.returnBuffer(buf)
            return
        }

        buf.pointee.mAudioDataByteSize = outputFrames * pcmBytesPerFrame
        let enqueueStatus = AudioQueueEnqueueBuffer(queue, buf, 0, nil)
        if enqueueStatus != noErr {
            // AudioQueue rejected the buffer and will not invoke the completion callback.
            ctx.pool.returnBuffer(buf)
        }
    }

    // MARK: - Private AudioToolbox Pipeline

    private struct DetachedPipeline {
        let queue: AudioQueueRef?
        let converter: AudioConverterRef?
        let context: AudioQueueCallbackContext?
        let retainedPtr: UnsafeMutableRawPointer?
    }

    private func configureAudioSession() {
        let session = AVAudioSession.sharedInstance()
        try? session.setCategory(.playback, mode: .default, options: [.mixWithOthers])
        try? session.setPreferredIOBufferDuration(0.005)
        try? session.setActive(true)
    }

    private func setupPipelineLocked() {
        let previous = detachPipelineLocked()
        disposeDetachedPipeline(previous)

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

        let ctx = AudioQueueCallbackContext()
        let retainedPtr = Unmanaged.passRetained(ctx).toOpaque()

        var queue: AudioQueueRef?
        let queueStatus = AudioQueueNewOutput(
            &pcmFormat,
            linkPulseAudioQueueOutputCallback,
            retainedPtr,
            nil,
            nil,
            0,
            &queue
        )
        guard queueStatus == noErr, let validQueue = queue else {
            AudioConverterDispose(validConverter)
            Unmanaged<AudioQueueCallbackContext>.fromOpaque(retainedPtr).release()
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

        ctx.bind(queue: validQueue, buffers: allocated)
        AudioQueueSetParameter(validQueue, kAudioQueueParam_Volume, isMuted ? 0.0 : 1.0)
        AudioQueueStart(validQueue, nil)

        self.audioConverter = validConverter
        self.audioQueue = validQueue
        self.callbackContext = ctx
        self.retainedCallbackContextPtr = retainedPtr
    }

    private func detachPipelineLocked() -> DetachedPipeline {
        let detached = DetachedPipeline(
            queue: audioQueue,
            converter: audioConverter,
            context: callbackContext,
            retainedPtr: retainedCallbackContextPtr
        )
        audioQueue = nil
        audioConverter = nil
        callbackContext = nil
        retainedCallbackContextPtr = nil
        return detached
    }

    private func disposeDetachedPipeline(_ pipeline: DetachedPipeline) {
        // Invalidate callback pool first so any synchronous CoreAudio drain callback exits cleanly
        // without contending on `self.lock`.
        pipeline.context?.invalidate()
        if let queue = pipeline.queue {
            AudioQueueStop(queue, true)
            AudioQueueDispose(queue, true)
        }
        // Release retained context ONLY after `AudioQueueDispose` completes (zero UAF).
        if let retainedPtr = pipeline.retainedPtr {
            Unmanaged<AudioQueueCallbackContext>.fromOpaque(retainedPtr).release()
        }
        if let converter = pipeline.converter {
            AudioConverterDispose(converter)
        }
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
