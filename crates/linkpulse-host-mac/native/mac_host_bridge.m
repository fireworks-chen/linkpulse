#import "mac_host_bridge.h"

#import <AppKit/AppKit.h>
#import <ApplicationServices/ApplicationServices.h>
#import <CoreGraphics/CoreGraphics.h>
#import <Foundation/Foundation.h>
#import <IOKit/pwr_mgt/IOPMLib.h>
#import <Security/Security.h>
#import <math.h>
#import <os/lock.h>
#import <pthread.h>
#import <stdlib.h>
#import <string.h>
#import <sys/sysctl.h>

// ============================================================================
// Private SPI Protocols for Optional Soft-Reflected CGVirtualDisplay
// (Zero link-time private symbol references; guarded by NSClassFromString +
// respondsToSelector: + @try/@catch so unsupported OS versions degrade cleanly.)
// ============================================================================

@protocol LPCGVirtualDisplayDescriptorSPI <NSObject>
@optional
@property (nonatomic, copy) NSString *name;
@property (nonatomic, assign) uint32_t maxPixelsWide;
@property (nonatomic, assign) uint32_t maxPixelsHigh;
@property (nonatomic, assign) CGSize sizeInMillimeters;
@property (nonatomic, assign) uint32_t vendorID;
@property (nonatomic, assign) uint32_t productID;
@property (nonatomic, assign) uint32_t serialNum;
@property (nonatomic, strong) dispatch_queue_t queue;
@property (nonatomic, copy) void (^terminationHandler)(id, id);
@end

@protocol LPCGVirtualDisplayModeSPI <NSObject>
@optional
- (instancetype)initWithWidth:(NSUInteger)width
                       height:(NSUInteger)height
                  refreshRate:(CGFloat)refreshRate;
@end

@protocol LPCGVirtualDisplaySettingsSPI <NSObject>
@optional
@property (nonatomic, assign) NSUInteger hiDPI;
@property (nonatomic, copy) NSArray *modes;
@end

@protocol LPCGVirtualDisplaySPI <NSObject>
@optional
- (instancetype)initWithDescriptor:(id)descriptor;
- (BOOL)applySettings:(id)settings;
@property (nonatomic, readonly) CGDirectDisplayID displayID;
@end

// ============================================================================
// Hardware & OS Version Probe
// ============================================================================

void lp_mac_probe_system_info(LPMacSystemInfo *out_info) {
    if (out_info == NULL) {
        return;
    }
    memset(out_info, 0, sizeof(LPMacSystemInfo));

    // Detect Rosetta 2 translation explicitly first: `hw.optional.arm64` returns 1 even
    // for x86_64 binaries running under Rosetta 2 on Apple Silicon.
    int rosettaFlag = 0;
    size_t rosettaSize = sizeof(rosettaFlag);
    if (sysctlbyname("sysctl.proc_translated", &rosettaFlag, &rosettaSize, NULL, 0) == 0) {
        out_info->is_rosetta = (rosettaFlag == 1);
    } else {
        out_info->is_rosetta = false;
    }

    int arm64Flag = 0;
    size_t arm64Size = sizeof(arm64Flag);
    if (sysctlbyname("hw.optional.arm64", &arm64Flag, &arm64Size, NULL, 0) == 0) {
        out_info->is_arm64 = (arm64Flag != 0) && !out_info->is_rosetta;
    } else {
#if defined(__arm64__) || defined(__aarch64__)
        out_info->is_arm64 = !out_info->is_rosetta;
#else
        out_info->is_arm64 = false;
#endif
    }

    size_t brandLen = sizeof(out_info->chip_brand) - 1;
    if (sysctlbyname("machdep.cpu.brand_string", out_info->chip_brand, &brandLen, NULL, 0) == 0) {
        out_info->chip_brand[sizeof(out_info->chip_brand) - 1] = '\0';
    } else {
        out_info->chip_brand[0] = '\0';
    }

    @autoreleasepool {
        NSOperatingSystemVersion ver = [[NSProcessInfo processInfo] operatingSystemVersion];
        out_info->os_major = (int32_t)ver.majorVersion;
        out_info->os_minor = (int32_t)ver.minorVersion;
        out_info->os_patch = (int32_t)ver.patchVersion;
    }
}

void lp_mac_probe_bundle_info(LPMacBundleInfo *out_info) {
    if (out_info == NULL) {
        return;
    }
    memset(out_info, 0, sizeof(LPMacBundleInfo));

    @autoreleasepool {
        NSBundle *bundle = [NSBundle mainBundle];
        NSString *bundlePath = bundle.bundlePath;
        NSString *bundleId = bundle.bundleIdentifier;
        NSString *execPath = bundle.executablePath;

        bool hasAppSuffix = (bundlePath != nil && [[bundlePath lowercaseString] hasSuffix:@".app"]);
        bool hasBundleId = (bundleId != nil && bundleId.length > 0);
        out_info->running_in_app_bundle = (hasAppSuffix && hasBundleId);

        if (hasBundleId) {
            const char *utf8 = [bundleId UTF8String];
            if (utf8 != NULL) {
                strncpy(out_info->bundle_id, utf8, sizeof(out_info->bundle_id) - 1);
                out_info->bundle_id[sizeof(out_info->bundle_id) - 1] = '\0';
            }
        }
        if (execPath != nil && execPath.length > 0) {
            const char *utf8 = [execPath UTF8String];
            if (utf8 != NULL) {
                strncpy(out_info->executable_path, utf8, sizeof(out_info->executable_path) - 1);
                out_info->executable_path[sizeof(out_info->executable_path) - 1] = '\0';
            }
        }
    }
}

bool lp_mac_probe_main_display_mode(LPMacDisplayModeInfo *out_info) {
    if (out_info == NULL) {
        return false;
    }
    memset(out_info, 0, sizeof(LPMacDisplayModeInfo));

    CGDirectDisplayID mainDisplay = CGMainDisplayID();
    if (mainDisplay == kCGNullDirectDisplay) {
        return false;
    }

    CGDisplayModeRef mode = CGDisplayCopyDisplayMode(mainDisplay);
    if (mode == NULL) {
        return false;
    }

    size_t pixelWidth = CGDisplayModeGetPixelWidth(mode);
    size_t pixelHeight = CGDisplayModeGetPixelHeight(mode);
    double refreshRate = CGDisplayModeGetRefreshRate(mode);
    CGDisplayModeRelease(mode);

    if (pixelWidth == 0 || pixelHeight == 0) {
        return false;
    }

    // Built-in Retina LCD panels (e.g. 60 Hz MacBook Air) commonly report 0.0 Hz
    // from CGDisplayModeGetRefreshRate; safely fall back to 60.0 Hz.
    if (!isfinite(refreshRate) || refreshRate <= 0.0) {
        refreshRate = 60.0;
    }

    out_info->pixel_width = (uint32_t)pixelWidth;
    out_info->pixel_height = (uint32_t)pixelHeight;
    out_info->refresh_rate = refreshRate;
    return true;
}

// ============================================================================
// Privacy Permissions Preflight, Request & Deep-Links
// ============================================================================

bool lp_mac_preflight_screen_capture(void) {
    return CGPreflightScreenCaptureAccess();
}

bool lp_mac_request_screen_capture(void) {
    return CGRequestScreenCaptureAccess();
}

bool lp_mac_preflight_accessibility(void) {
    // Dual-check CoreGraphics PostEvent and ApplicationServices AX trust
    // to avoid brief TCC cache lag immediately after authorization on macOS 15/26/27.
    return CGPreflightPostEventAccess() || AXIsProcessTrusted();
}

bool lp_mac_request_accessibility(void) {
    @autoreleasepool {
        // Trigger ApplicationServices AX prompt first (`kAXTrustedCheckOptionPrompt = @YES`) so
        // macOS displays the native prompt and registers the bundle in System Settings ->
        // Privacy & Security -> Accessibility / "系统与 App 保护覆盖" (macOS 27.3+).
        NSDictionary *options = @{ (__bridge id)kAXTrustedCheckOptionPrompt: @YES };
        bool axTrusted = AXIsProcessTrustedWithOptions((__bridge CFDictionaryRef)options) ? true : false;
        // Also ensure CoreGraphics PostEvent TCC registration is populated.
        bool postEventTrusted = CGRequestPostEventAccess();
        return axTrusted || postEventTrusted;
    }
}

bool lp_mac_open_privacy_settings(uint32_t pane) {
    @autoreleasepool {
        NSString *urlString = nil;
        switch (pane) {
            case LP_MAC_PRIVACY_SCREEN_CAPTURE:
            case LP_MAC_PRIVACY_SYSTEM_AUDIO:
                urlString = @"x-apple.systempreferences:com.apple.preference.security?Privacy_ScreenCapture";
                break;
            case LP_MAC_PRIVACY_ACCESSIBILITY:
                urlString = @"x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility";
                break;
            case LP_MAC_PRIVACY_LOCAL_NETWORK:
                urlString = @"x-apple.systempreferences:com.apple.preference.security?Privacy_LocalNetwork";
                break;
            case LP_MAC_PRIVACY_INPUT_MONITORING:
                urlString = @"x-apple.systempreferences:com.apple.preference.security?Privacy_ListenEvent";
                break;
            case LP_MAC_PRIVACY_FULL_DISK:
                urlString = @"x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles";
                break;
            default:
                urlString = @"x-apple.systempreferences:com.apple.preference.security?Privacy_ScreenCapture";
                break;
        }
        NSURL *url = [NSURL URLWithString:urlString];
        if (url == nil) {
            return false;
        }
        return [[NSWorkspace sharedWorkspace] openURL:url] ? true : false;
    }
}

// ============================================================================
// Screen Lock Detection, Active Displays & Power Assertions
// ============================================================================

bool lp_mac_is_screen_locked(void) {
    CFDictionaryRef sessionDict = CGSessionCopyCurrentDictionary();
    if (sessionDict == NULL) {
        return false;
    }
    bool locked = false;
    CFTypeRef lockedVal = CFDictionaryGetValue(sessionDict, CFSTR("CGSSessionScreenIsLocked"));
    if (lockedVal != NULL && CFGetTypeID(lockedVal) == CFBooleanGetTypeID()) {
        locked = CFBooleanGetValue((CFBooleanRef)lockedVal) ? true : false;
    }
    CFRelease(sessionDict);
    return locked;
}

uint32_t lp_mac_active_display_count(void) {
    uint32_t count = 0;
    CGError err = CGGetActiveDisplayList(0, NULL, &count);
    if (err != kCGErrorSuccess) {
        return 0;
    }
    return count;
}

static os_unfair_lock s_wakeAssertionLock = OS_UNFAIR_LOCK_INIT;
static IOPMAssertionID s_wakeAssertionID = kIOPMNullAssertionID;
static uint64_t s_wakeAssertionGen = 0;

bool lp_mac_wake_display(void) {
    os_unfair_lock_lock(&s_wakeAssertionLock);
    if (s_wakeAssertionID != kIOPMNullAssertionID) {
        IOPMAssertionRelease(s_wakeAssertionID);
        s_wakeAssertionID = kIOPMNullAssertionID;
    }

    IOPMAssertionID assertionID = kIOPMNullAssertionID;
    IOReturn ret = IOPMAssertionDeclareUserActivity(
        CFSTR("LinkPulse remote session display wake"),
        kIOPMUserActiveLocal,
        &assertionID
    );
    uint64_t myGen = 0;
    if (ret == kIOReturnSuccess && assertionID != kIOPMNullAssertionID) {
        s_wakeAssertionID = assertionID;
        s_wakeAssertionGen += 1;
        myGen = s_wakeAssertionGen;
    }
    os_unfair_lock_unlock(&s_wakeAssertionLock);

    // Automatically release the transient wake assertion after 5 seconds so repeated calls
    // or clamshell wake failures never leak IOPMAssertionID entries in powerd.
    if (myGen != 0) {
        dispatch_after(
            dispatch_time(DISPATCH_TIME_NOW, (int64_t)(5 * NSEC_PER_SEC)),
            dispatch_get_global_queue(QOS_CLASS_UTILITY, 0),
            ^{
                os_unfair_lock_lock(&s_wakeAssertionLock);
                if (s_wakeAssertionGen == myGen && s_wakeAssertionID != kIOPMNullAssertionID) {
                    IOPMAssertionRelease(s_wakeAssertionID);
                    s_wakeAssertionID = kIOPMNullAssertionID;
                }
                os_unfair_lock_unlock(&s_wakeAssertionLock);
            }
        );
    }

    return (ret == kIOReturnSuccess);
}

void lp_mac_release_wake_assertion(void) {
    os_unfair_lock_lock(&s_wakeAssertionLock);
    s_wakeAssertionGen += 1;
    if (s_wakeAssertionID != kIOPMNullAssertionID) {
        IOPMAssertionRelease(s_wakeAssertionID);
        s_wakeAssertionID = kIOPMNullAssertionID;
    }
    os_unfair_lock_unlock(&s_wakeAssertionLock);
}

@interface LPMacScreenLockObserverBox : NSObject {
    pthread_mutex_t _lock;
    BOOL _cancelled;
    LPMacScreenLockCallback _callback;
    void *_context;
}
@property (nonatomic, strong) id<NSObject> lockObserver;
@property (nonatomic, strong) id<NSObject> unlockObserver;
- (instancetype)initWithCallback:(LPMacScreenLockCallback)callback context:(void *)context;
- (void)dispatchLocked:(BOOL)locked;
- (void)invalidate;
@end

@implementation LPMacScreenLockObserverBox

- (instancetype)initWithCallback:(LPMacScreenLockCallback)callback context:(void *)context {
    self = [super init];
    if (self != nil) {
        pthread_mutex_init(&_lock, NULL);
        _cancelled = NO;
        _callback = callback;
        _context = context;
    }
    return self;
}

- (void)dispatchLocked:(BOOL)locked {
    pthread_mutex_lock(&_lock);
    if (!_cancelled && _callback != NULL) {
        _callback(locked ? true : false, _context);
    }
    pthread_mutex_unlock(&_lock);
}

- (void)invalidate {
    id<NSObject> lockObs = nil;
    id<NSObject> unlockObs = nil;
    pthread_mutex_lock(&_lock);
    _cancelled = YES;
    _callback = NULL;
    _context = NULL;
    lockObs = _lockObserver;
    _lockObserver = nil;
    unlockObs = _unlockObserver;
    _unlockObserver = nil;
    pthread_mutex_unlock(&_lock);

    NSDistributedNotificationCenter *center = [NSDistributedNotificationCenter defaultCenter];
    if (lockObs != nil) {
        [center removeObserver:lockObs];
    }
    if (unlockObs != nil) {
        [center removeObserver:unlockObs];
    }
}

- (void)dealloc {
    [self invalidate];
    pthread_mutex_destroy(&_lock);
}

@end

LPMacScreenLockObserverHandle *lp_mac_screen_lock_observer_create(
    LPMacScreenLockCallback callback,
    void *context
) {
    if (callback == NULL) {
        return NULL;
    }
    @autoreleasepool {
        LPMacScreenLockObserverBox *box =
            [[LPMacScreenLockObserverBox alloc] initWithCallback:callback context:context];
        if (box == nil) {
            return NULL;
        }
        __weak LPMacScreenLockObserverBox *weakBox = box;
        NSDistributedNotificationCenter *center = [NSDistributedNotificationCenter defaultCenter];
        box.lockObserver = [center addObserverForName:@"com.apple.screenIsLocked"
                                               object:nil
                                                queue:nil
                                           usingBlock:^(NSNotification * __unused note) {
            LPMacScreenLockObserverBox *strongBox = weakBox;
            [strongBox dispatchLocked:YES];
        }];
        box.unlockObserver = [center addObserverForName:@"com.apple.screenIsUnlocked"
                                                 object:nil
                                                  queue:nil
                                             usingBlock:^(NSNotification * __unused note) {
            LPMacScreenLockObserverBox *strongBox = weakBox;
            [strongBox dispatchLocked:NO];
        }];
        return (__bridge_retained LPMacScreenLockObserverHandle *)box;
    }
}

void lp_mac_screen_lock_observer_destroy(LPMacScreenLockObserverHandle *handle) {
    if (handle == NULL) {
        return;
    }
    @autoreleasepool {
        LPMacScreenLockObserverBox *box =
            (__bridge_transfer LPMacScreenLockObserverBox *)handle;
        [box invalidate];
    }
}

uint32_t lp_mac_create_display_sleep_assertion(const char *reason) {
    @autoreleasepool {
        NSString *name = (reason != NULL && reason[0] != '\0')
            ? [NSString stringWithUTF8String:reason]
            : @"LinkPulse Remote Host Active";
        if (name == nil) {
            name = @"LinkPulse Remote Host Active";
        }
        IOPMAssertionID assertionID = kIOPMNullAssertionID;
        IOReturn ret = IOPMAssertionCreateWithName(
            kIOPMAssertionTypePreventUserIdleDisplaySleep,
            kIOPMAssertionLevelOn,
            (__bridge CFStringRef)name,
            &assertionID
        );
        if (ret != kIOReturnSuccess) {
            return 0;
        }
        return (uint32_t)assertionID;
    }
}

void lp_mac_release_power_assertion(uint32_t assertion_id) {
    if (assertion_id == 0) {
        return;
    }
    IOPMAssertionRelease((IOPMAssertionID)assertion_id);
}

// ============================================================================
// Optional CGVirtualDisplay Soft Reflection (Circuit-Breaker Safe)
// ============================================================================

bool lp_mac_virtual_display_is_available(void) {
    @autoreleasepool {
        Class descCls = NSClassFromString(@"CGVirtualDisplayDescriptor");
        Class displayCls = NSClassFromString(@"CGVirtualDisplay");
        Class settingsCls = NSClassFromString(@"CGVirtualDisplaySettings");
        Class modeCls = NSClassFromString(@"CGVirtualDisplayMode");
        if (descCls == Nil || displayCls == Nil || settingsCls == Nil || modeCls == Nil) {
            return false;
        }
        if (![displayCls instancesRespondToSelector:@selector(initWithDescriptor:)] ||
            ![displayCls instancesRespondToSelector:@selector(applySettings:)] ||
            ![displayCls instancesRespondToSelector:@selector(displayID)] ||
            ![modeCls instancesRespondToSelector:@selector(initWithWidth:height:refreshRate:)]) {
            return false;
        }
        return true;
    }
}

LPMacVirtualDisplayHandle *lp_mac_virtual_display_create(
    uint32_t width,
    uint32_t height,
    uint32_t refresh_rate,
    bool hidpi,
    uint32_t *out_display_id
) {
    if (out_display_id != NULL) {
        *out_display_id = 0;
    }
    if (width == 0 || height == 0 || refresh_rate == 0) {
        return NULL;
    }

    @autoreleasepool {
        @try {
            if (!lp_mac_virtual_display_is_available()) {
                return NULL;
            }

            Class descCls = NSClassFromString(@"CGVirtualDisplayDescriptor");
            Class displayCls = NSClassFromString(@"CGVirtualDisplay");
            Class settingsCls = NSClassFromString(@"CGVirtualDisplaySettings");
            Class modeCls = NSClassFromString(@"CGVirtualDisplayMode");

            id<LPCGVirtualDisplayDescriptorSPI> desc =
                (id<LPCGVirtualDisplayDescriptorSPI>)[[descCls alloc] init];
            if (desc == nil) {
                return NULL;
            }

            if ([desc respondsToSelector:@selector(setName:)]) {
                desc.name = @"LinkPulse Virtual Display";
            }
            if ([desc respondsToSelector:@selector(setMaxPixelsWide:)]) {
                desc.maxPixelsWide = width;
            }
            if ([desc respondsToSelector:@selector(setMaxPixelsHigh:)]) {
                desc.maxPixelsHigh = height;
            }
            if ([desc respondsToSelector:@selector(setSizeInMillimeters:)]) {
                desc.sizeInMillimeters = CGSizeMake(597.0, 336.0);
            }
            if ([desc respondsToSelector:@selector(setVendorID:)]) {
                desc.vendorID = 0x1E6D;
            }
            if ([desc respondsToSelector:@selector(setProductID:)]) {
                desc.productID = 0x5B11;
            }
            if ([desc respondsToSelector:@selector(setSerialNum:)]) {
                desc.serialNum = 0x0001;
            }
            if ([desc respondsToSelector:@selector(setQueue:)]) {
                desc.queue = dispatch_get_global_queue(QOS_CLASS_UTILITY, 0);
            }

            id<LPCGVirtualDisplaySPI> display =
                [(id<LPCGVirtualDisplaySPI>)[displayCls alloc] initWithDescriptor:desc];
            if (display == nil) {
                return NULL;
            }

            id<LPCGVirtualDisplayModeSPI> mode =
                [(id<LPCGVirtualDisplayModeSPI>)[modeCls alloc]
                    initWithWidth:(NSUInteger)width
                           height:(NSUInteger)height
                      refreshRate:(CGFloat)refresh_rate];
            if (mode == nil) {
                return NULL;
            }

            id<LPCGVirtualDisplaySettingsSPI> settings =
                (id<LPCGVirtualDisplaySettingsSPI>)[[settingsCls alloc] init];
            if (settings == nil) {
                return NULL;
            }
            if ([settings respondsToSelector:@selector(setHiDPI:)]) {
                settings.hiDPI = hidpi ? 1 : 0;
            }
            if ([settings respondsToSelector:@selector(setModes:)]) {
                settings.modes = @[mode];
            }

            if (![display applySettings:settings]) {
                return NULL;
            }

            CGDirectDisplayID dispID = display.displayID;
            if (dispID == kCGNullDirectDisplay) {
                return NULL;
            }
            if (out_display_id != NULL) {
                *out_display_id = (uint32_t)dispID;
            }
            return (__bridge_retained LPMacVirtualDisplayHandle *)display;
        } @catch (NSException * __unused exception) {
            return NULL;
        }
    }
}

void lp_mac_virtual_display_destroy(LPMacVirtualDisplayHandle *handle) {
    if (handle == NULL) {
        return;
    }
    @autoreleasepool {
        id obj = (__bridge_transfer id)handle;
        (void)obj;
    }
}

// ============================================================================
// Security.framework Keychain CRUD
// ============================================================================

int32_t lp_mac_keychain_get(
    const char *service,
    const char *account,
    uint8_t **out_data,
    size_t *out_len
) {
    if (service == NULL || account == NULL || out_data == NULL || out_len == NULL) {
        return -50; // paramErr
    }
    *out_data = NULL;
    *out_len = 0;

    @autoreleasepool {
        NSString *serviceStr = [NSString stringWithUTF8String:service];
        NSString *accountStr = [NSString stringWithUTF8String:account];
        if (serviceStr == nil || accountStr == nil) {
            return -50;
        }

        NSDictionary *query = @{
            (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
            (__bridge id)kSecAttrService: serviceStr,
            (__bridge id)kSecAttrAccount: accountStr,
            (__bridge id)kSecReturnData: @YES,
            (__bridge id)kSecMatchLimit: (__bridge id)kSecMatchLimitOne,
        };

        CFTypeRef result = NULL;
        OSStatus status = SecItemCopyMatching((__bridge CFDictionaryRef)query, &result);
        if (status == errSecItemNotFound) {
            return 1;
        }
        if (status != errSecSuccess) {
            if (result != NULL) {
                CFRelease(result);
            }
            return (int32_t)status;
        }

        NSData *data = (__bridge_transfer NSData *)result;
        if (![data isKindOfClass:[NSData class]]) {
            return -1;
        }

        size_t length = data.length;
        if (length > 0) {
            uint8_t *buf = (uint8_t *)malloc(length);
            if (buf == NULL) {
                return -108; // memFullErr
            }
            memcpy(buf, data.bytes, length);
            *out_data = buf;
            *out_len = length;
        }
        return 0;
    }
}

int32_t lp_mac_keychain_set(
    const char *service,
    const char *account,
    const uint8_t *data,
    size_t len
) {
    if (service == NULL || account == NULL || (data == NULL && len > 0)) {
        return -50; // paramErr
    }

    @autoreleasepool {
        NSString *serviceStr = [NSString stringWithUTF8String:service];
        NSString *accountStr = [NSString stringWithUTF8String:account];
        if (serviceStr == nil || accountStr == nil) {
            return -50;
        }
        NSData *payload = (len > 0) ? [NSData dataWithBytes:data length:len] : [NSData data];

        NSDictionary *addQuery = @{
            (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
            (__bridge id)kSecAttrService: serviceStr,
            (__bridge id)kSecAttrAccount: accountStr,
            (__bridge id)kSecAttrAccessible: (__bridge id)kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
            (__bridge id)kSecValueData: payload,
        };

        OSStatus status = SecItemAdd((__bridge CFDictionaryRef)addQuery, NULL);
        if (status == errSecDuplicateItem) {
            NSDictionary *matchQuery = @{
                (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
                (__bridge id)kSecAttrService: serviceStr,
                (__bridge id)kSecAttrAccount: accountStr,
            };
            NSDictionary *updateAttrs = @{
                (__bridge id)kSecValueData: payload,
            };
            status = SecItemUpdate(
                (__bridge CFDictionaryRef)matchQuery,
                (__bridge CFDictionaryRef)updateAttrs
            );
        }
        return (status == errSecSuccess) ? 0 : (int32_t)status;
    }
}

int32_t lp_mac_keychain_delete(
    const char *service,
    const char *account
) {
    if (service == NULL || account == NULL) {
        return -50; // paramErr
    }

    @autoreleasepool {
        NSString *serviceStr = [NSString stringWithUTF8String:service];
        NSString *accountStr = [NSString stringWithUTF8String:account];
        if (serviceStr == nil || accountStr == nil) {
            return -50;
        }

        NSDictionary *query = @{
            (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
            (__bridge id)kSecAttrService: serviceStr,
            (__bridge id)kSecAttrAccount: accountStr,
        };

        OSStatus status = SecItemDelete((__bridge CFDictionaryRef)query);
        if (status == errSecSuccess || status == errSecItemNotFound) {
            return 0;
        }
        return (int32_t)status;
    }
}

void lp_mac_free_buffer(uint8_t *ptr) {
    free(ptr);
}
