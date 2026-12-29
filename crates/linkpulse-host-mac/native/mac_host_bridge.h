#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct LPMacSystemInfo {
    bool is_arm64;
    bool is_rosetta;
    int32_t os_major;
    int32_t os_minor;
    int32_t os_patch;
    char chip_brand[128];
} LPMacSystemInfo;

typedef struct LPMacDisplayModeInfo {
    uint32_t pixel_width;
    uint32_t pixel_height;
    double refresh_rate;
} LPMacDisplayModeInfo;

typedef struct LPMacBundleInfo {
    bool running_in_app_bundle;
    char bundle_id[256];
    char executable_path[1024];
} LPMacBundleInfo;

typedef enum LPMacPrivacyPane {
    LP_MAC_PRIVACY_SCREEN_CAPTURE = 0,
    LP_MAC_PRIVACY_ACCESSIBILITY = 1,
    LP_MAC_PRIVACY_SYSTEM_AUDIO = 2,
    LP_MAC_PRIVACY_LOCAL_NETWORK = 3,
    LP_MAC_PRIVACY_INPUT_MONITORING = 4,
    LP_MAC_PRIVACY_FULL_DISK = 5,
} LPMacPrivacyPane;

typedef struct LPMacVirtualDisplayHandle LPMacVirtualDisplayHandle;
typedef struct LPMacScreenLockObserverHandle LPMacScreenLockObserverHandle;
typedef void (*LPMacScreenLockCallback)(bool is_locked, void *context);

// Hardware / OS baseline probe (sysctlbyname("sysctl.proc_translated" + "hw.optional.arm64") + NSProcessInfo).
void lp_mac_probe_system_info(LPMacSystemInfo *out_info);

// Main bundle identity probe (NSBundle.mainBundle bundleIdentifier / .app check).
void lp_mac_probe_bundle_info(LPMacBundleInfo *out_info);

// Main physical display pixel resolution and refresh rate probe.
bool lp_mac_probe_main_display_mode(LPMacDisplayModeInfo *out_info);

// TCC permission preflight, interactive request, and System Settings deep-links.
bool lp_mac_preflight_screen_capture(void);
bool lp_mac_request_screen_capture(void);
bool lp_mac_preflight_accessibility(void);
bool lp_mac_request_accessibility(void);
bool lp_mac_open_privacy_settings(uint32_t pane);

// Screen lock detection, lock/unlock observer, active display count, wake & display sleep prevention.
bool lp_mac_is_screen_locked(void);
uint32_t lp_mac_active_display_count(void);
bool lp_mac_wake_display(void);
void lp_mac_release_wake_assertion(void);
LPMacScreenLockObserverHandle *lp_mac_screen_lock_observer_create(
    LPMacScreenLockCallback callback,
    void *context
);
void lp_mac_screen_lock_observer_destroy(LPMacScreenLockObserverHandle *handle);
uint32_t lp_mac_create_display_sleep_assertion(const char *reason);
void lp_mac_release_power_assertion(uint32_t assertion_id);

// Optional soft-reflected CGVirtualDisplay (never crashes if unavailable).
bool lp_mac_virtual_display_is_available(void);
LPMacVirtualDisplayHandle *lp_mac_virtual_display_create(
    uint32_t width,
    uint32_t height,
    uint32_t refresh_rate,
    bool hidpi,
    uint32_t *out_display_id
);
void lp_mac_virtual_display_destroy(LPMacVirtualDisplayHandle *handle);

// Security.framework Keychain CRUD (returns 0 on success, 1 on not found, <0 on OSStatus error).
int32_t lp_mac_keychain_get(
    const char *service,
    const char *account,
    uint8_t **out_data,
    size_t *out_len
);
int32_t lp_mac_keychain_set(
    const char *service,
    const char *account,
    const uint8_t *data,
    size_t len
);
int32_t lp_mac_keychain_delete(
    const char *service,
    const char *account
);
void lp_mac_free_buffer(uint8_t *ptr);

#ifdef __cplusplus
}
#endif
