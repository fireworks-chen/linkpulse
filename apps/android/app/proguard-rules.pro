# Keep all JNI native methods and JavaVM callback dispatchers invoked from linkpulse_jni.c
-keep class dev.linkpulse.android.ffi.LinkPulseNative { *; }
-keep class dev.linkpulse.android.ffi.NativeCallbackDispatcher { *; }
-keep class dev.linkpulse.android.ffi.NativeJsonResult { *; }
-keep class dev.linkpulse.android.streaming.OboeNativeBridge { *; }
-keepclasseswithmembernames class * {
    native <methods>;
}
