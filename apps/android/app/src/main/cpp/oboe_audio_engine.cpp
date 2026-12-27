/*
 * LinkPulse Android Low-Latency Oboe Audio Engine (C++17, Apache-2.0 Oboe).
 *
 * Accepts decoded 16-bit interleaved PCM frames from `OboeAudioPlayer.kt` (decoded from
 * incoming Opus packets via Android's built-in `audio/opus` MediaCodec) into a lock-free
 * SPSC ring buffer and renders them on Oboe's realtime AAudio/OpenSL ES callback thread.
 *
 * Automatically recovers from audio device hot-swaps (Bluetooth/USB-C/wired headset connect
 * or disconnect) inside `onErrorAfterClose` without interrupting the remote video stream.
 */

#include <jni.h>
#include <oboe/Oboe.h>

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <memory>
#include <mutex>
#include <vector>

namespace linkpulse {

// Power-of-two capacity: 65,536 int16 samples (~682 ms max headroom at 48 kHz stereo;
// typical active latency is kept within 1-2 bursts by the player).
constexpr size_t kRingCapacitySamples = 65536;
constexpr size_t kRingMask = kRingCapacitySamples - 1;

class SpscPcmRingBuffer {
public:
    SpscPcmRingBuffer() : buffer_(kRingCapacitySamples, 0) {}

    void reset() {
        read_index_.store(0, std::memory_order_release);
        write_index_.store(0, std::memory_order_release);
    }

    size_t write(const int16_t *samples, size_t count) {
        const size_t w = write_index_.load(std::memory_order_relaxed);
        const size_t r = read_index_.load(std::memory_order_acquire);
        const size_t used = w - r;
        const size_t avail = kRingCapacitySamples - used;
        const size_t to_write = std::min(count, avail);
        if (to_write == 0) {
            return 0;
        }

        const size_t first_part = std::min(to_write, kRingCapacitySamples - (w & kRingMask));
        std::memcpy(&buffer_[w & kRingMask], samples, first_part * sizeof(int16_t));
        if (to_write > first_part) {
            std::memcpy(
                &buffer_[0],
                samples + first_part,
                (to_write - first_part) * sizeof(int16_t)
            );
        }
        write_index_.store(w + to_write, std::memory_order_release);
        return to_write;
    }

    size_t read(int16_t *dest, size_t count) {
        const size_t r = read_index_.load(std::memory_order_relaxed);
        const size_t w = write_index_.load(std::memory_order_acquire);
        const size_t avail = w - r;
        const size_t to_read = std::min(count, avail);
        if (to_read == 0) {
            return 0;
        }

        const size_t first_part = std::min(to_read, kRingCapacitySamples - (r & kRingMask));
        std::memcpy(dest, &buffer_[r & kRingMask], first_part * sizeof(int16_t));
        if (to_read > first_part) {
            std::memcpy(
                dest + first_part,
                &buffer_[0],
                (to_read - first_part) * sizeof(int16_t)
            );
        }
        read_index_.store(r + to_read, std::memory_order_release);
        return to_read;
    }

private:
    std::vector<int16_t> buffer_;
    std::atomic<size_t> read_index_{0};
    std::atomic<size_t> write_index_{0};
};

class OboeAudioEngine : public oboe::AudioStreamDataCallback,
                        public oboe::AudioStreamErrorCallback {
public:
    OboeAudioEngine(int32_t sample_rate, int32_t channel_count)
        : sample_rate_(sample_rate > 0 ? sample_rate : 48000),
          channel_count_(channel_count == 1 ? 1 : 2) {}

    ~OboeAudioEngine() override {
        stop();
    }

    int32_t start() {
        std::lock_guard<std::mutex> guard(stream_mutex_);
        running_.store(true, std::memory_order_release);
        return openAndStartLocked();
    }

    void stop() {
        std::lock_guard<std::mutex> guard(stream_mutex_);
        running_.store(false, std::memory_order_release);
        closeStreamLocked();
        ring_.reset();
    }

    int32_t restartForRouteChange() {
        std::lock_guard<std::mutex> guard(stream_mutex_);
        if (!running_.load(std::memory_order_acquire)) {
            return static_cast<int32_t>(oboe::Result::OK);
        }
        closeStreamLocked();
        ring_.reset();
        return openAndStartLocked();
    }

    int32_t writePcm16(const int16_t *samples, size_t sample_count) {
        if (samples == nullptr || sample_count == 0) {
            return 0;
        }
        return static_cast<int32_t>(ring_.write(samples, sample_count));
    }

    void setMuted(bool muted) {
        muted_.store(muted, std::memory_order_release);
    }

    int32_t underrunCount() const {
        return underruns_.load(std::memory_order_acquire);
    }

    int32_t currentSampleRate() const {
        return active_sample_rate_.load(std::memory_order_acquire);
    }

    oboe::DataCallbackResult onAudioReady(
        oboe::AudioStream *audio_stream,
        void *audio_data,
        int32_t num_frames
    ) override {
        auto *out = static_cast<int16_t *>(audio_data);
        const int32_t channels = audio_stream->getChannelCount();
        const size_t total_samples = static_cast<size_t>(num_frames) * static_cast<size_t>(channels);

        const size_t read_samples = ring_.read(out, total_samples);
        if (read_samples < total_samples) {
            std::memset(out + read_samples, 0, (total_samples - read_samples) * sizeof(int16_t));
            underruns_.fetch_add(1, std::memory_order_relaxed);
        }

        if (muted_.load(std::memory_order_acquire)) {
            std::memset(out, 0, total_samples * sizeof(int16_t));
        }
        return oboe::DataCallbackResult::Continue;
    }

    void onErrorAfterClose(oboe::AudioStream * /*stream*/, oboe::Result error) override {
        if (error == oboe::Result::ErrorDisconnected &&
            running_.load(std::memory_order_acquire)) {
            // Audio output device hot-swapped (headphones / Bluetooth). Rebuild stream cleanly.
            (void)restartForRouteChange();
        }
    }

private:
    int32_t openAndStartLocked() {
        closeStreamLocked();

        oboe::AudioStreamBuilder builder;
        builder.setDirection(oboe::Direction::Output)
            ->setPerformanceMode(oboe::PerformanceMode::LowLatency)
            ->setSharingMode(oboe::SharingMode::Exclusive)
            ->setFormat(oboe::AudioFormat::I16)
            ->setChannelCount(channel_count_)
            ->setSampleRate(sample_rate_)
            ->setUsage(oboe::Usage::Game)
            ->setContentType(oboe::ContentType::Sonification)
            ->setDataCallback(this)
            ->setErrorCallback(this);

        oboe::Result result = builder.openStream(stream_);
        if (result != oboe::Result::OK || !stream_) {
            // Fall back to Shared mode if Exclusive low-latency stream is busy.
            builder.setSharingMode(oboe::SharingMode::Shared);
            result = builder.openStream(stream_);
        }
        if (result != oboe::Result::OK || !stream_) {
            return static_cast<int32_t>(result);
        }

        // Tune buffer to 2 bursts for minimal interactive jitter.
        const int32_t burst = stream_->getFramesPerBurst();
        if (burst > 0) {
            (void)stream_->setBufferSizeInFrames(burst * 2);
        }
        active_sample_rate_.store(stream_->getSampleRate(), std::memory_order_release);

        result = stream_->requestStart();
        if (result != oboe::Result::OK) {
            closeStreamLocked();
        }
        return static_cast<int32_t>(result);
    }

    void closeStreamLocked() {
        if (stream_) {
            (void)stream_->stop();
            (void)stream_->close();
            stream_.reset();
        }
    }

    int32_t sample_rate_;
    int32_t channel_count_;
    std::mutex stream_mutex_;
    std::shared_ptr<oboe::AudioStream> stream_;
    SpscPcmRingBuffer ring_;
    std::atomic<bool> running_{false};
    std::atomic<bool> muted_{false};
    std::atomic<int32_t> underruns_{0};
    std::atomic<int32_t> active_sample_rate_{48000};
};

static OboeAudioEngine *engineFromPtr(jlong ptr) {
    return ptr == 0 ? nullptr : reinterpret_cast<OboeAudioEngine *>(static_cast<uintptr_t>(ptr));
}

} // namespace linkpulse

extern "C" {

JNIEXPORT jlong JNICALL
Java_dev_linkpulse_android_streaming_OboeNativeBridge_nativeCreate(
    JNIEnv * /*env*/,
    jobject /*thiz*/,
    jint sampleRate,
    jint channelCount
) {
    auto *engine = new (std::nothrow) linkpulse::OboeAudioEngine(sampleRate, channelCount);
    return reinterpret_cast<jlong>(engine);
}

JNIEXPORT jint JNICALL
Java_dev_linkpulse_android_streaming_OboeNativeBridge_nativeStart(
    JNIEnv * /*env*/,
    jobject /*thiz*/,
    jlong enginePtr
) {
    auto *engine = linkpulse::engineFromPtr(enginePtr);
    if (engine == nullptr) {
        return static_cast<jint>(oboe::Result::ErrorNull);
    }
    return engine->start();
}

JNIEXPORT jint JNICALL
Java_dev_linkpulse_android_streaming_OboeNativeBridge_nativeRestartRoute(
    JNIEnv * /*env*/,
    jobject /*thiz*/,
    jlong enginePtr
) {
    auto *engine = linkpulse::engineFromPtr(enginePtr);
    if (engine == nullptr) {
        return static_cast<jint>(oboe::Result::ErrorNull);
    }
    return engine->restartForRouteChange();
}

JNIEXPORT void JNICALL
Java_dev_linkpulse_android_streaming_OboeNativeBridge_nativeStop(
    JNIEnv * /*env*/,
    jobject /*thiz*/,
    jlong enginePtr
) {
    auto *engine = linkpulse::engineFromPtr(enginePtr);
    if (engine != nullptr) {
        engine->stop();
    }
}

JNIEXPORT void JNICALL
Java_dev_linkpulse_android_streaming_OboeNativeBridge_nativeDestroy(
    JNIEnv * /*env*/,
    jobject /*thiz*/,
    jlong enginePtr
) {
    auto *engine = linkpulse::engineFromPtr(enginePtr);
    delete engine;
}

JNIEXPORT jint JNICALL
Java_dev_linkpulse_android_streaming_OboeNativeBridge_nativeWritePcm16(
    JNIEnv *env,
    jobject /*thiz*/,
    jlong enginePtr,
    jobject pcmBuffer,
    jint byteOffset,
    jint byteLength
) {
    auto *engine = linkpulse::engineFromPtr(enginePtr);
    if (engine == nullptr || pcmBuffer == nullptr || byteOffset < 0 || byteLength <= 0) {
        return 0;
    }

    auto *base = static_cast<const uint8_t *>(env->GetDirectBufferAddress(pcmBuffer));
    const jlong capacity = env->GetDirectBufferCapacity(pcmBuffer);
    if (base == nullptr || capacity <= 0 ||
        static_cast<jlong>(byteOffset) + static_cast<jlong>(byteLength) > capacity) {
        return 0;
    }

    const auto *samples = reinterpret_cast<const int16_t *>(base + byteOffset);
    const size_t sample_count = static_cast<size_t>(byteLength) / sizeof(int16_t);
    return engine->writePcm16(samples, sample_count);
}

JNIEXPORT void JNICALL
Java_dev_linkpulse_android_streaming_OboeNativeBridge_nativeSetMuted(
    JNIEnv * /*env*/,
    jobject /*thiz*/,
    jlong enginePtr,
    jboolean muted
) {
    auto *engine = linkpulse::engineFromPtr(enginePtr);
    if (engine != nullptr) {
        engine->setMuted(muted == JNI_TRUE);
    }
}

JNIEXPORT jint JNICALL
Java_dev_linkpulse_android_streaming_OboeNativeBridge_nativeGetUnderrunCount(
    JNIEnv * /*env*/,
    jobject /*thiz*/,
    jlong enginePtr
) {
    auto *engine = linkpulse::engineFromPtr(enginePtr);
    return engine == nullptr ? 0 : engine->underrunCount();
}

JNIEXPORT jint JNICALL
Java_dev_linkpulse_android_streaming_OboeNativeBridge_nativeGetCurrentSampleRate(
    JNIEnv * /*env*/,
    jobject /*thiz*/,
    jlong enginePtr
) {
    auto *engine = linkpulse::engineFromPtr(enginePtr);
    return engine == nullptr ? 48000 : engine->currentSampleRate();
}

} // extern "C"
