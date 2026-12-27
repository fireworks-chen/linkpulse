/*
 * LinkPulse Android JNI Bridge (Pure Controller, C11).
 *
 * Strictly binds ALL 21 exported C-ABI symbols of the frozen header
 * `crates/linkpulse-ffi/include/linkpulse_ffi.h`:
 *   1. lp_ffi_abi_version
 *   2. lp_ffi_free_string
 *   3. lp_ffi_client_create
 *   4. lp_ffi_client_destroy
 *   5. lp_ffi_set_callbacks
 *   6. lp_ffi_list_devices_json
 *   7. lp_ffi_get_auth_state_json
 *   8. lp_ffi_get_capabilities_json
 *   9. lp_ffi_redeem_lan_pair_json
 *  10. lp_ffi_revoke_host
 *  11. lp_ffi_start_session_json
 *  12. lp_ffi_stop_session
 *  13. lp_ffi_send_touch
 *  14. lp_ffi_send_mouse_abs
 *  15. lp_ffi_send_key
 *  16. lp_ffi_clipboard_sync_text
 *  17. lp_ffi_file_transfer_enqueue_json
 *  18. lp_ffi_terminal_open_json
 *  19. lp_ffi_terminal_write_b64
 *  20. lp_ffi_terminal_resize
 *  21. lp_ffi_terminal_close
 *
 * Memory & concurrency guarantees:
 * - Every `char *` returned by Rust is converted to a JVM `jstring` using real RFC-3629 UTF-8
 *   and unconditionally released via `lp_ffi_free_string` (zero leaks, even under OOM).
 * - Video and audio hot-path callbacks wrap borrowed slices via zero-copy `NewDirectByteBuffer`
 *   and immediately release local refs via `DeleteLocalRef` once the synchronous Java receiver returns.
 * - Background Rust threads attach safely to `JavaVM` and detach cleanly on thread exit.
 */

#include "linkpulse_ffi.h"

#include <jni.h>
#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#ifdef __ANDROID__
#include <android/log.h>
#define LP_LOGE(fmt, ...) __android_log_print(ANDROID_LOG_ERROR, "LinkPulseJNI", fmt, ##__VA_ARGS__)
#define LP_LOGW(fmt, ...) __android_log_print(ANDROID_LOG_WARN, "LinkPulseJNI", fmt, ##__VA_ARGS__)
#else
#define LP_LOGE(fmt, ...) ((void)0)
#define LP_LOGW(fmt, ...) ((void)0)
#endif

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
typedef CRITICAL_SECTION lp_mutex_t;
static void lp_mutex_init(lp_mutex_t *m) { InitializeCriticalSection(m); }
static void lp_mutex_lock(lp_mutex_t *m) { EnterCriticalSection(m); }
static void lp_mutex_unlock(lp_mutex_t *m) { LeaveCriticalSection(m); }
static void lp_mutex_destroy(lp_mutex_t *m) { DeleteCriticalSection(m); }
#else
#include <pthread.h>
typedef pthread_mutex_t lp_mutex_t;
static void lp_mutex_init(lp_mutex_t *m) { (void)pthread_mutex_init(m, NULL); }
static void lp_mutex_lock(lp_mutex_t *m) { (void)pthread_mutex_lock(m); }
static void lp_mutex_unlock(lp_mutex_t *m) { (void)pthread_mutex_unlock(m); }
static void lp_mutex_destroy(lp_mutex_t *m) { (void)pthread_mutex_destroy(m); }
#endif

typedef struct LpJniClientContext {
    LpClientHandle *handle;
    lp_mutex_t cb_lock;
    jobject callback_ref; /* GlobalRef to NativeCallbackDispatcher or NULL */
} LpJniClientContext;

static JavaVM *g_jvm = NULL;

/* Cached global classes & method IDs populated in JNI_OnLoad */
static jclass g_cls_json_result = NULL;
static jmethodID g_mid_json_result_ctor = NULL;

static jclass g_cls_callback_dispatcher = NULL;
static jmethodID g_mid_on_event = NULL;
static jmethodID g_mid_on_video = NULL;
static jmethodID g_mid_on_audio = NULL;

static jclass g_cls_string = NULL;
static jmethodID g_mid_string_ctor_bytes_charset = NULL;
static jmethodID g_mid_string_get_bytes_charset = NULL;
static jobject g_utf8_charset = NULL;

#ifndef _WIN32
static pthread_key_t g_detach_key;
static bool g_detach_key_ready = false;

static void detach_thread_destructor(void *attached_marker) {
    if (attached_marker != NULL && g_jvm != NULL) {
        (*g_jvm)->DetachCurrentThread(g_jvm);
    }
}
#endif

static LpJniClientContext *ctx_from_handle(jlong ptr) {
    if (ptr == 0) {
        return NULL;
    }
    return (LpJniClientContext *)(uintptr_t)ptr;
}

static bool attach_current_thread(JNIEnv **out_env, bool *must_detach_immediately) {
    *out_env = NULL;
    *must_detach_immediately = false;

    JavaVM *jvm = g_jvm;
    if (jvm == NULL) {
        return false;
    }

    JNIEnv *env = NULL;
    jint rc = (*jvm)->GetEnv(jvm, (void **)&env, JNI_VERSION_1_6);
    if (rc == JNI_OK && env != NULL) {
        *out_env = env;
        return true;
    }
    if (rc != JNI_EDETACHED) {
        return false;
    }

    JavaVMAttachArgs args;
    args.version = JNI_VERSION_1_6;
    args.name = "linkpulse-ffi-cb";
    args.group = NULL;

#ifdef __ANDROID__
    rc = (*jvm)->AttachCurrentThread(jvm, &env, &args);
#else
    void *raw_env = NULL;
    rc = (*jvm)->AttachCurrentThread(jvm, &raw_env, &args);
    env = (JNIEnv *)raw_env;
#endif
    if (rc != JNI_OK || env == NULL) {
        return false;
    }

#ifndef _WIN32
    if (g_detach_key_ready) {
        if (pthread_setspecific(g_detach_key, (void *)1) == 0) {
            *must_detach_immediately = false;
        } else {
            *must_detach_immediately = true;
        }
    } else {
        *must_detach_immediately = true;
    }
#else
    *must_detach_immediately = true;
#endif

    *out_env = env;
    return true;
}

static void maybe_detach_thread(bool must_detach_immediately) {
    if (must_detach_immediately && g_jvm != NULL) {
        (*g_jvm)->DetachCurrentThread(g_jvm);
    }
}

static void clear_pending_exception(JNIEnv *env, const char *context_label) {
    (void)context_label;
    if ((*env)->ExceptionCheck(env)) {
        LP_LOGE("Unhandled Java exception during %s", context_label);
        (*env)->ExceptionDescribe(env);
        (*env)->ExceptionClear(env);
    }
}

/*
 * Converts a Java String into a newly heap-allocated NUL-terminated RFC-3629 UTF-8 C string.
 * Avoids Modified UTF-8 (CESU-8) corruption for 4-byte Unicode characters (e.g. clipboard emoji).
 * Caller MUST free the returned pointer with `free()`.
 */
static char *jstring_to_utf8_alloc(JNIEnv *env, jstring input) {
    if (input == NULL) {
        return NULL;
    }

    if (g_mid_string_get_bytes_charset != NULL && g_utf8_charset != NULL) {
        jbyteArray bytes = (jbyteArray)(*env)->CallObjectMethod(
            env, input, g_mid_string_get_bytes_charset, g_utf8_charset
        );
        if (!(*env)->ExceptionCheck(env) && bytes != NULL) {
            jsize len = (*env)->GetArrayLength(env, bytes);
            char *out = (char *)malloc((size_t)len + 1u);
            if (out != NULL) {
                if (len > 0) {
                    (*env)->GetByteArrayRegion(env, bytes, 0, len, (jbyte *)out);
                }
                out[len] = '\0';
            }
            (*env)->DeleteLocalRef(env, bytes);
            return out;
        }
        if ((*env)->ExceptionCheck(env)) {
            (*env)->ExceptionClear(env);
        }
        if (bytes != NULL) {
            (*env)->DeleteLocalRef(env, bytes);
        }
    }

    /* Fallback when JNI_OnLoad charset cache is unavailable */
    const char *mutf8 = (*env)->GetStringUTFChars(env, input, NULL);
    if (mutf8 == NULL) {
        return NULL;
    }
    size_t len = strlen(mutf8);
    char *copy = (char *)malloc(len + 1u);
    if (copy != NULL) {
        memcpy(copy, mutf8, len + 1u);
    }
    (*env)->ReleaseStringUTFChars(env, input, mutf8);
    return copy;
}

/*
 * Converts a NUL-terminated RFC-3629 UTF-8 C string into a JVM `jstring` safely without
 * triggering Android ART CheckJNI aborts on 4-byte UTF-8 sequences.
 */
static jstring utf8_to_jstring(JNIEnv *env, const char *utf8) {
    if (utf8 == NULL) {
        return NULL;
    }

    size_t len = strlen(utf8);
    if (g_cls_string != NULL && g_mid_string_ctor_bytes_charset != NULL &&
        g_utf8_charset != NULL && len <= (size_t)INT32_MAX) {
        jbyteArray arr = (*env)->NewByteArray(env, (jsize)len);
        if (arr != NULL) {
            if (len > 0) {
                (*env)->SetByteArrayRegion(env, arr, 0, (jsize)len, (const jbyte *)utf8);
            }
            jstring str = (jstring)(*env)->NewObject(
                env, g_cls_string, g_mid_string_ctor_bytes_charset, arr, g_utf8_charset
            );
            (*env)->DeleteLocalRef(env, arr);
            if (!(*env)->ExceptionCheck(env) && str != NULL) {
                return str;
            }
            if ((*env)->ExceptionCheck(env)) {
                (*env)->ExceptionClear(env);
            }
            if (str != NULL) {
                (*env)->DeleteLocalRef(env, str);
            }
        }
    }

    return (*env)->NewStringUTF(env, utf8);
}

/*
 * Converts a Rust-allocated UTF-8 JSON `char *` to `jstring` and ALWAYS releases `rust_str`
 * via `lp_ffi_free_string` (guaranteeing zero native leaks across all code paths).
 */
static jstring take_rust_json_string(JNIEnv *env, char *rust_str) {
    if (rust_str == NULL) {
        return NULL;
    }
    jstring result = utf8_to_jstring(env, rust_str);
    lp_ffi_free_string(rust_str);
    return result;
}

static jobject make_json_result(JNIEnv *env, LpFfiStatus status, char *rust_json) {
    jstring j_json = take_rust_json_string(env, rust_json);
    if (g_cls_json_result == NULL || g_mid_json_result_ctor == NULL) {
        if (j_json != NULL) {
            (*env)->DeleteLocalRef(env, j_json);
        }
        return NULL;
    }
    jobject obj = (*env)->NewObject(
        env, g_cls_json_result, g_mid_json_result_ctor, (jint)status, j_json
    );
    if (j_json != NULL) {
        (*env)->DeleteLocalRef(env, j_json);
    }
    return obj;
}

/* Safely obtains a local ref to the active callback dispatcher without holding `cb_lock` during Java calls. */
static jobject acquire_callback_local_ref(JNIEnv *env, LpJniClientContext *ctx) {
    if (ctx == NULL) {
        return NULL;
    }
    jobject local_cb = NULL;
    lp_mutex_lock(&ctx->cb_lock);
    if (ctx->callback_ref != NULL) {
        local_cb = (*env)->NewLocalRef(env, ctx->callback_ref);
    }
    lp_mutex_unlock(&ctx->cb_lock);
    return local_cb;
}

/* -------------------------------------------------------------------------
 * Rust -> JVM Callback Trampolines
 * ------------------------------------------------------------------------- */

static void on_event_trampoline(void *user_data, const char *event_json) {
    LpJniClientContext *ctx = (LpJniClientContext *)user_data;
    if (ctx == NULL || event_json == NULL || g_mid_on_event == NULL) {
        return;
    }

    JNIEnv *env = NULL;
    bool detach_now = false;
    if (!attach_current_thread(&env, &detach_now)) {
        return;
    }

    jobject local_cb = acquire_callback_local_ref(env, ctx);
    if (local_cb != NULL) {
        jstring j_event = utf8_to_jstring(env, event_json);
        if (j_event != NULL) {
            (*env)->CallVoidMethod(env, local_cb, g_mid_on_event, j_event);
            clear_pending_exception(env, "onNativeEvent");
            (*env)->DeleteLocalRef(env, j_event);
        }
        (*env)->DeleteLocalRef(env, local_cb);
    }

    maybe_detach_thread(detach_now);
}

static void on_video_trampoline(
    void *user_data,
    const uint8_t *annex_b_ptr,
    size_t annex_b_len,
    uint64_t pts_us,
    bool is_idr
) {
    LpJniClientContext *ctx = (LpJniClientContext *)user_data;
    if (ctx == NULL || annex_b_ptr == NULL || annex_b_len == 0 ||
        annex_b_len > (size_t)INT32_MAX || g_mid_on_video == NULL) {
        return;
    }

    JNIEnv *env = NULL;
    bool detach_now = false;
    if (!attach_current_thread(&env, &detach_now)) {
        return;
    }

    jobject local_cb = acquire_callback_local_ref(env, ctx);
    if (local_cb != NULL) {
        /* Zero-copy borrowed DirectByteBuffer valid synchronously until CallVoidMethod returns */
        jobject direct_buf = (*env)->NewDirectByteBuffer(
            env, (void *)(uintptr_t)annex_b_ptr, (jlong)annex_b_len
        );
        if (direct_buf != NULL) {
            (*env)->CallVoidMethod(
                env,
                local_cb,
                g_mid_on_video,
                direct_buf,
                (jlong)pts_us,
                (jboolean)(is_idr ? JNI_TRUE : JNI_FALSE)
            );
            clear_pending_exception(env, "onNativeVideoFrame");
            (*env)->DeleteLocalRef(env, direct_buf);
        } else {
            clear_pending_exception(env, "NewDirectByteBuffer(video)");
        }
        (*env)->DeleteLocalRef(env, local_cb);
    }

    maybe_detach_thread(detach_now);
}

static void on_audio_trampoline(
    void *user_data,
    const uint8_t *opus_ptr,
    size_t opus_len,
    uint64_t pts_us
) {
    LpJniClientContext *ctx = (LpJniClientContext *)user_data;
    if (ctx == NULL || opus_ptr == NULL || opus_len == 0 ||
        opus_len > (size_t)INT32_MAX || g_mid_on_audio == NULL) {
        return;
    }

    JNIEnv *env = NULL;
    bool detach_now = false;
    if (!attach_current_thread(&env, &detach_now)) {
        return;
    }

    jobject local_cb = acquire_callback_local_ref(env, ctx);
    if (local_cb != NULL) {
        /* Zero-copy borrowed DirectByteBuffer valid synchronously until CallVoidMethod returns */
        jobject direct_buf = (*env)->NewDirectByteBuffer(
            env, (void *)(uintptr_t)opus_ptr, (jlong)opus_len
        );
        if (direct_buf != NULL) {
            (*env)->CallVoidMethod(
                env,
                local_cb,
                g_mid_on_audio,
                direct_buf,
                (jlong)pts_us
            );
            clear_pending_exception(env, "onNativeAudioPacket");
            (*env)->DeleteLocalRef(env, direct_buf);
        } else {
            clear_pending_exception(env, "NewDirectByteBuffer(audio)");
        }
        (*env)->DeleteLocalRef(env, local_cb);
    }

    maybe_detach_thread(detach_now);
}

/* -------------------------------------------------------------------------
 * JNI_OnLoad / JNI_OnUnload
 * ------------------------------------------------------------------------- */

static jclass cache_global_class(JNIEnv *env, const char *name) {
    jclass local = (*env)->FindClass(env, name);
    if (local == NULL) {
        return NULL;
    }
    jclass global = (jclass)(*env)->NewGlobalRef(env, local);
    (*env)->DeleteLocalRef(env, local);
    return global;
}

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved) {
    (void)reserved;
    g_jvm = vm;

    JNIEnv *env = NULL;
    if ((*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6) != JNI_OK || env == NULL) {
        return JNI_ERR;
    }

#ifndef _WIN32
    if (pthread_key_create(&g_detach_key, detach_thread_destructor) == 0) {
        g_detach_key_ready = true;
    }
#endif

    g_cls_json_result = cache_global_class(env, "dev/linkpulse/android/ffi/NativeJsonResult");
    if (g_cls_json_result == NULL) {
        return JNI_ERR;
    }
    g_mid_json_result_ctor = (*env)->GetMethodID(
        env, g_cls_json_result, "<init>", "(ILjava/lang/String;)V"
    );
    if (g_mid_json_result_ctor == NULL) {
        return JNI_ERR;
    }

    g_cls_callback_dispatcher =
        cache_global_class(env, "dev/linkpulse/android/ffi/NativeCallbackDispatcher");
    if (g_cls_callback_dispatcher == NULL) {
        return JNI_ERR;
    }
    g_mid_on_event = (*env)->GetMethodID(
        env, g_cls_callback_dispatcher, "onNativeEvent", "(Ljava/lang/String;)V"
    );
    g_mid_on_video = (*env)->GetMethodID(
        env, g_cls_callback_dispatcher, "onNativeVideoFrame", "(Ljava/nio/ByteBuffer;JZ)V"
    );
    g_mid_on_audio = (*env)->GetMethodID(
        env, g_cls_callback_dispatcher, "onNativeAudioPacket", "(Ljava/nio/ByteBuffer;J)V"
    );
    if (g_mid_on_event == NULL || g_mid_on_video == NULL || g_mid_on_audio == NULL) {
        return JNI_ERR;
    }

    /* Cache StandardCharsets.UTF_8 & String byte conversion methods for strict RFC-3629 UTF-8 */
    g_cls_string = cache_global_class(env, "java/lang/String");
    if (g_cls_string != NULL) {
        g_mid_string_ctor_bytes_charset = (*env)->GetMethodID(
            env, g_cls_string, "<init>", "([BLjava/nio/charset/Charset;)V"
        );
        g_mid_string_get_bytes_charset = (*env)->GetMethodID(
            env, g_cls_string, "getBytes", "(Ljava/nio/charset/Charset;)[B"
        );
    }

    jclass cls_std_charsets = (*env)->FindClass(env, "java/nio/charset/StandardCharsets");
    if (cls_std_charsets != NULL) {
        jfieldID fid_utf8 = (*env)->GetStaticFieldID(
            env, cls_std_charsets, "UTF_8", "Ljava/nio/charset/Charset;"
        );
        if (fid_utf8 != NULL) {
            jobject local_utf8 = (*env)->GetStaticObjectField(env, cls_std_charsets, fid_utf8);
            if (local_utf8 != NULL) {
                g_utf8_charset = (*env)->NewGlobalRef(env, local_utf8);
                (*env)->DeleteLocalRef(env, local_utf8);
            }
        }
        (*env)->DeleteLocalRef(env, cls_std_charsets);
    }
    if ((*env)->ExceptionCheck(env)) {
        (*env)->ExceptionClear(env);
    }

    return JNI_VERSION_1_6;
}

JNIEXPORT void JNICALL JNI_OnUnload(JavaVM *vm, void *reserved) {
    (void)reserved;
    JNIEnv *env = NULL;
    if ((*vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6) == JNI_OK && env != NULL) {
        if (g_cls_json_result != NULL) {
            (*env)->DeleteGlobalRef(env, g_cls_json_result);
            g_cls_json_result = NULL;
        }
        if (g_cls_callback_dispatcher != NULL) {
            (*env)->DeleteGlobalRef(env, g_cls_callback_dispatcher);
            g_cls_callback_dispatcher = NULL;
        }
        if (g_cls_string != NULL) {
            (*env)->DeleteGlobalRef(env, g_cls_string);
            g_cls_string = NULL;
        }
        if (g_utf8_charset != NULL) {
            (*env)->DeleteGlobalRef(env, g_utf8_charset);
            g_utf8_charset = NULL;
        }
    }
#ifndef _WIN32
    if (g_detach_key_ready) {
        (void)pthread_key_delete(g_detach_key);
        g_detach_key_ready = false;
    }
#endif
    g_jvm = NULL;
}

/* -------------------------------------------------------------------------
 * Lifecycle & Memory Management (linkpulse_ffi.h)
 * ------------------------------------------------------------------------- */

JNIEXPORT jint JNICALL
Java_dev_linkpulse_android_ffi_LinkPulseNative_nativeAbiVersion(JNIEnv *env, jobject thiz) {
    (void)env;
    (void)thiz;
    return (jint)lp_ffi_abi_version();
}

JNIEXPORT jlong JNICALL
Java_dev_linkpulse_android_ffi_LinkPulseNative_nativeClientCreate(
    JNIEnv *env,
    jobject thiz,
    jstring dataDir,
    jstring deviceName
) {
    (void)thiz;
    char *data_dir_c = jstring_to_utf8_alloc(env, dataDir);
    char *device_name_c = jstring_to_utf8_alloc(env, deviceName);
    if (data_dir_c == NULL || device_name_c == NULL) {
        free(data_dir_c);
        free(device_name_c);
        return 0;
    }

    LpClientHandle *handle = lp_ffi_client_create(data_dir_c, device_name_c);
    free(data_dir_c);
    free(device_name_c);

    if (handle == NULL) {
        return 0;
    }

    LpJniClientContext *ctx = (LpJniClientContext *)calloc(1u, sizeof(LpJniClientContext));
    if (ctx == NULL) {
        lp_ffi_client_destroy(handle);
        return 0;
    }

    ctx->handle = handle;
    ctx->callback_ref = NULL;
    lp_mutex_init(&ctx->cb_lock);

    return (jlong)(uintptr_t)ctx;
}

JNIEXPORT void JNICALL
Java_dev_linkpulse_android_ffi_LinkPulseNative_nativeClientDestroy(
    JNIEnv *env,
    jobject thiz,
    jlong ctxPtr
) {
    (void)thiz;
    LpJniClientContext *ctx = ctx_from_handle(ctxPtr);
    if (ctx == NULL) {
        return;
    }

    /* Detach native callbacks first and destroy Rust handle before freeing context/global ref */
    if (ctx->handle != NULL) {
        (void)lp_ffi_set_callbacks(ctx->handle, NULL, NULL, NULL, NULL);
        lp_ffi_client_destroy(ctx->handle);
        ctx->handle = NULL;
    }

    jobject old_ref = NULL;
    lp_mutex_lock(&ctx->cb_lock);
    old_ref = ctx->callback_ref;
    ctx->callback_ref = NULL;
    lp_mutex_unlock(&ctx->cb_lock);

    if (old_ref != NULL) {
        (*env)->DeleteGlobalRef(env, old_ref);
    }

    lp_mutex_destroy(&ctx->cb_lock);
    free(ctx);
}

JNIEXPORT jint JNICALL
Java_dev_linkpulse_android_ffi_LinkPulseNative_nativeSetCallbacks(
    JNIEnv *env,
    jobject thiz,
    jlong ctxPtr,
    jobject dispatcher
) {
    (void)thiz;
    LpJniClientContext *ctx = ctx_from_handle(ctxPtr);
    if (ctx == NULL || ctx->handle == NULL) {
        return (jint)LP_FFI_ERR_NULL_PTR;
    }

    jobject new_ref = NULL;
    if (dispatcher != NULL) {
        new_ref = (*env)->NewGlobalRef(env, dispatcher);
        if (new_ref == NULL) {
            return (jint)LP_FFI_ERR_INTERNAL;
        }
    }

    /* Swap callback reference under mutex so in-flight callbacks retain valid local refs */
    lp_mutex_lock(&ctx->cb_lock);
    jobject old_ref = ctx->callback_ref;
    ctx->callback_ref = new_ref;
    lp_mutex_unlock(&ctx->cb_lock);

    LpFfiStatus status;
    if (new_ref != NULL) {
        status = lp_ffi_set_callbacks(
            ctx->handle,
            ctx,
            on_event_trampoline,
            on_video_trampoline,
            on_audio_trampoline
        );
    } else {
        status = lp_ffi_set_callbacks(ctx->handle, NULL, NULL, NULL, NULL);
    }

    if (old_ref != NULL) {
        (*env)->DeleteGlobalRef(env, old_ref);
    }
    return (jint)status;
}

/* -------------------------------------------------------------------------
 * Discovery, Auth, Trust & Session Control (JSON DTOs)
 * ------------------------------------------------------------------------- */

JNIEXPORT jstring JNICALL
Java_dev_linkpulse_android_ffi_LinkPulseNative_nativeListDevicesJson(
    JNIEnv *env,
    jobject thiz,
    jlong ctxPtr
) {
    (void)thiz;
    LpJniClientContext *ctx = ctx_from_handle(ctxPtr);
    if (ctx == NULL || ctx->handle == NULL) {
        return NULL;
    }
    return take_rust_json_string(env, lp_ffi_list_devices_json(ctx->handle));
}

JNIEXPORT jstring JNICALL
Java_dev_linkpulse_android_ffi_LinkPulseNative_nativeGetAuthStateJson(
    JNIEnv *env,
    jobject thiz,
    jlong ctxPtr
) {
    (void)thiz;
    LpJniClientContext *ctx = ctx_from_handle(ctxPtr);
    if (ctx == NULL || ctx->handle == NULL) {
        return NULL;
    }
    return take_rust_json_string(env, lp_ffi_get_auth_state_json(ctx->handle));
}

JNIEXPORT jstring JNICALL
Java_dev_linkpulse_android_ffi_LinkPulseNative_nativeGetCapabilitiesJson(
    JNIEnv *env,
    jobject thiz,
    jlong ctxPtr
) {
    (void)thiz;
    LpJniClientContext *ctx = ctx_from_handle(ctxPtr);
    if (ctx == NULL || ctx->handle == NULL) {
        return NULL;
    }
    return take_rust_json_string(env, lp_ffi_get_capabilities_json(ctx->handle));
}

JNIEXPORT jobject JNICALL
Java_dev_linkpulse_android_ffi_LinkPulseNative_nativeRedeemLanPairJson(
    JNIEnv *env,
    jobject thiz,
    jlong ctxPtr,
    jstring targetAddr,
    jstring code,
    jstring expectedSpki
) {
    (void)thiz;
    LpJniClientContext *ctx = ctx_from_handle(ctxPtr);
    if (ctx == NULL || ctx->handle == NULL) {
        return make_json_result(env, LP_FFI_ERR_NULL_PTR, NULL);
    }

    char *addr_c = jstring_to_utf8_alloc(env, targetAddr);
    char *code_c = jstring_to_utf8_alloc(env, code);
    char *spki_c = jstring_to_utf8_alloc(env, expectedSpki);
    if (addr_c == NULL || code_c == NULL || spki_c == NULL) {
        free(addr_c);
        free(code_c);
        free(spki_c);
        return make_json_result(env, LP_FFI_ERR_NULL_PTR, NULL);
    }

    char *out_record = NULL;
    LpFfiStatus status = lp_ffi_redeem_lan_pair_json(
        ctx->handle, addr_c, code_c, spki_c, &out_record
    );
    free(addr_c);
    free(code_c);
    free(spki_c);

    return make_json_result(env, status, out_record);
}

JNIEXPORT jint JNICALL
Java_dev_linkpulse_android_ffi_LinkPulseNative_nativeRevokeHost(
    JNIEnv *env,
    jobject thiz,
    jlong ctxPtr,
    jstring deviceId
) {
    (void)thiz;
    LpJniClientContext *ctx = ctx_from_handle(ctxPtr);
    if (ctx == NULL || ctx->handle == NULL) {
        return (jint)LP_FFI_ERR_NULL_PTR;
    }

    char *device_id_c = jstring_to_utf8_alloc(env, deviceId);
    if (device_id_c == NULL) {
        return (jint)LP_FFI_ERR_NULL_PTR;
    }
    LpFfiStatus status = lp_ffi_revoke_host(ctx->handle, device_id_c);
    free(device_id_c);
    return (jint)status;
}

JNIEXPORT jobject JNICALL
Java_dev_linkpulse_android_ffi_LinkPulseNative_nativeStartSessionJson(
    JNIEnv *env,
    jobject thiz,
    jlong ctxPtr,
    jstring sessionRequestJson
) {
    (void)thiz;
    LpJniClientContext *ctx = ctx_from_handle(ctxPtr);
    if (ctx == NULL || ctx->handle == NULL) {
        return make_json_result(env, LP_FFI_ERR_NULL_PTR, NULL);
    }

    char *req_c = jstring_to_utf8_alloc(env, sessionRequestJson);
    if (req_c == NULL) {
        return make_json_result(env, LP_FFI_ERR_NULL_PTR, NULL);
    }

    char *out_desc = NULL;
    LpFfiStatus status = lp_ffi_start_session_json(ctx->handle, req_c, &out_desc);
    free(req_c);

    return make_json_result(env, status, out_desc);
}

JNIEXPORT jint JNICALL
Java_dev_linkpulse_android_ffi_LinkPulseNative_nativeStopSession(
    JNIEnv *env,
    jobject thiz,
    jlong ctxPtr
) {
    (void)env;
    (void)thiz;
    LpJniClientContext *ctx = ctx_from_handle(ctxPtr);
    if (ctx == NULL || ctx->handle == NULL) {
        return (jint)LP_FFI_ERR_NULL_PTR;
    }
    return (jint)lp_ffi_stop_session(ctx->handle);
}

/* -------------------------------------------------------------------------
 * Hot-Path Controller Input (Touch, Absolute Mouse, Keyboard)
 * ------------------------------------------------------------------------- */

JNIEXPORT jint JNICALL
Java_dev_linkpulse_android_ffi_LinkPulseNative_nativeSendTouch(
    JNIEnv *env,
    jobject thiz,
    jlong ctxPtr,
    jint pointerId,
    jint action,
    jfloat xNorm,
    jfloat yNorm,
    jfloat pressure
) {
    (void)env;
    (void)thiz;
    LpJniClientContext *ctx = ctx_from_handle(ctxPtr);
    if (ctx == NULL || ctx->handle == NULL) {
        return (jint)LP_FFI_ERR_NULL_PTR;
    }
    if (pointerId < 0 || action < (jint)LP_TOUCH_DOWN || action > (jint)LP_TOUCH_CANCEL) {
        return (jint)LP_FFI_ERR_INVALID_ARG;
    }
    return (jint)lp_ffi_send_touch(
        ctx->handle,
        (uint32_t)pointerId,
        (LpTouchAction)action,
        (float)xNorm,
        (float)yNorm,
        (float)pressure
    );
}

JNIEXPORT jint JNICALL
Java_dev_linkpulse_android_ffi_LinkPulseNative_nativeSendMouseAbs(
    JNIEnv *env,
    jobject thiz,
    jlong ctxPtr,
    jshort x,
    jshort y,
    jshort refWidth,
    jshort refHeight
) {
    (void)env;
    (void)thiz;
    LpJniClientContext *ctx = ctx_from_handle(ctxPtr);
    if (ctx == NULL || ctx->handle == NULL) {
        return (jint)LP_FFI_ERR_NULL_PTR;
    }
    return (jint)lp_ffi_send_mouse_abs(
        ctx->handle,
        (int16_t)x,
        (int16_t)y,
        (int16_t)refWidth,
        (int16_t)refHeight
    );
}

JNIEXPORT jint JNICALL
Java_dev_linkpulse_android_ffi_LinkPulseNative_nativeSendKey(
    JNIEnv *env,
    jobject thiz,
    jlong ctxPtr,
    jshort vkCode,
    jboolean pressed,
    jbyte modifiers
) {
    (void)env;
    (void)thiz;
    LpJniClientContext *ctx = ctx_from_handle(ctxPtr);
    if (ctx == NULL || ctx->handle == NULL) {
        return (jint)LP_FFI_ERR_NULL_PTR;
    }
    return (jint)lp_ffi_send_key(
        ctx->handle,
        (int16_t)vkCode,
        pressed == JNI_TRUE,
        (uint8_t)modifiers
    );
}

/* -------------------------------------------------------------------------
 * Ordinary-User Host Tools Bridged for Mobile Controllers
 * ------------------------------------------------------------------------- */

JNIEXPORT jint JNICALL
Java_dev_linkpulse_android_ffi_LinkPulseNative_nativeClipboardSyncText(
    JNIEnv *env,
    jobject thiz,
    jlong ctxPtr,
    jstring targetDeviceId,
    jstring text
) {
    (void)thiz;
    LpJniClientContext *ctx = ctx_from_handle(ctxPtr);
    if (ctx == NULL || ctx->handle == NULL) {
        return (jint)LP_FFI_ERR_NULL_PTR;
    }

    char *device_id_c = jstring_to_utf8_alloc(env, targetDeviceId);
    char *text_c = jstring_to_utf8_alloc(env, text);
    if (device_id_c == NULL || text_c == NULL) {
        free(device_id_c);
        free(text_c);
        return (jint)LP_FFI_ERR_NULL_PTR;
    }

    LpFfiStatus status = lp_ffi_clipboard_sync_text(ctx->handle, device_id_c, text_c);
    free(device_id_c);
    free(text_c);
    return (jint)status;
}

JNIEXPORT jobject JNICALL
Java_dev_linkpulse_android_ffi_LinkPulseNative_nativeFileTransferEnqueueJson(
    JNIEnv *env,
    jobject thiz,
    jlong ctxPtr,
    jstring transferRequestJson
) {
    (void)thiz;
    LpJniClientContext *ctx = ctx_from_handle(ctxPtr);
    if (ctx == NULL || ctx->handle == NULL) {
        return make_json_result(env, LP_FFI_ERR_NULL_PTR, NULL);
    }

    char *req_c = jstring_to_utf8_alloc(env, transferRequestJson);
    if (req_c == NULL) {
        return make_json_result(env, LP_FFI_ERR_NULL_PTR, NULL);
    }

    char *out_item = NULL;
    LpFfiStatus status = lp_ffi_file_transfer_enqueue_json(ctx->handle, req_c, &out_item);
    free(req_c);

    return make_json_result(env, status, out_item);
}

JNIEXPORT jobject JNICALL
Java_dev_linkpulse_android_ffi_LinkPulseNative_nativeTerminalOpenJson(
    JNIEnv *env,
    jobject thiz,
    jlong ctxPtr,
    jstring openRequestJson
) {
    (void)thiz;
    LpJniClientContext *ctx = ctx_from_handle(ctxPtr);
    if (ctx == NULL || ctx->handle == NULL) {
        return make_json_result(env, LP_FFI_ERR_NULL_PTR, NULL);
    }

    char *req_c = jstring_to_utf8_alloc(env, openRequestJson);
    if (req_c == NULL) {
        return make_json_result(env, LP_FFI_ERR_NULL_PTR, NULL);
    }

    char *out_session = NULL;
    LpFfiStatus status = lp_ffi_terminal_open_json(ctx->handle, req_c, &out_session);
    free(req_c);

    return make_json_result(env, status, out_session);
}

JNIEXPORT jint JNICALL
Java_dev_linkpulse_android_ffi_LinkPulseNative_nativeTerminalWriteB64(
    JNIEnv *env,
    jobject thiz,
    jlong ctxPtr,
    jstring terminalId,
    jstring dataB64
) {
    (void)thiz;
    LpJniClientContext *ctx = ctx_from_handle(ctxPtr);
    if (ctx == NULL || ctx->handle == NULL) {
        return (jint)LP_FFI_ERR_NULL_PTR;
    }

    char *term_id_c = jstring_to_utf8_alloc(env, terminalId);
    char *data_b64_c = jstring_to_utf8_alloc(env, dataB64);
    if (term_id_c == NULL || data_b64_c == NULL) {
        free(term_id_c);
        free(data_b64_c);
        return (jint)LP_FFI_ERR_NULL_PTR;
    }

    LpFfiStatus status = lp_ffi_terminal_write_b64(ctx->handle, term_id_c, data_b64_c);
    free(term_id_c);
    free(data_b64_c);
    return (jint)status;
}

JNIEXPORT jint JNICALL
Java_dev_linkpulse_android_ffi_LinkPulseNative_nativeTerminalResize(
    JNIEnv *env,
    jobject thiz,
    jlong ctxPtr,
    jstring terminalId,
    jint cols,
    jint rows
) {
    (void)thiz;
    LpJniClientContext *ctx = ctx_from_handle(ctxPtr);
    if (ctx == NULL || ctx->handle == NULL) {
        return (jint)LP_FFI_ERR_NULL_PTR;
    }
    if (cols <= 0 || cols > (jint)UINT16_MAX || rows <= 0 || rows > (jint)UINT16_MAX) {
        return (jint)LP_FFI_ERR_INVALID_ARG;
    }

    char *term_id_c = jstring_to_utf8_alloc(env, terminalId);
    if (term_id_c == NULL) {
        return (jint)LP_FFI_ERR_NULL_PTR;
    }

    LpFfiStatus status = lp_ffi_terminal_resize(
        ctx->handle, term_id_c, (uint16_t)cols, (uint16_t)rows
    );
    free(term_id_c);
    return (jint)status;
}

JNIEXPORT jint JNICALL
Java_dev_linkpulse_android_ffi_LinkPulseNative_nativeTerminalClose(
    JNIEnv *env,
    jobject thiz,
    jlong ctxPtr,
    jstring terminalId
) {
    (void)thiz;
    LpJniClientContext *ctx = ctx_from_handle(ctxPtr);
    if (ctx == NULL || ctx->handle == NULL) {
        return (jint)LP_FFI_ERR_NULL_PTR;
    }

    char *term_id_c = jstring_to_utf8_alloc(env, terminalId);
    if (term_id_c == NULL) {
        return (jint)LP_FFI_ERR_NULL_PTR;
    }

    LpFfiStatus status = lp_ffi_terminal_close(ctx->handle, term_id_c);
    free(term_id_c);
    return (jint)status;
}
