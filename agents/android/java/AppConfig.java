package __APP_PACKAGE__;

public final class AppConfig {
    private AppConfig() {}

    public static final String PACKAGE_ID = "__APP_PACKAGE__";
    public static final String TENANT_KEY = "__TENANT_KEY__";
    public static final String APP_NAME = "__APP_NAME__";
    public static final String SHORT_NAME = "__SHORT_NAME__";
    public static final String BASE_URL = "__BASE_URL__";
    public static final String AUTH_URL = "__AUTH_URL__";
    /** RustDesk web client, empty when not installed: remote control then uses the RustDesk app. */
    public static final String RMT_URL = "__RMT_URL__";
    public static final String ACCENT_HEX = "__ACCENT_HEX__";
    public static final String ACCENT2_HEX = "__ACCENT2_HEX__";
    public static final String BG_HEX = "__BG_HEX__";
    public static final String VERSION_NAME = "__VERSION_NAME__";
    public static final int VERSION_CODE = __VERSION_CODE__;

    public static final String PREFS_NAME = "rmm_mobile_prefs";
    public static final String PREF_BIOMETRIC_ENABLED = "biometric_enabled";
    public static final String PREF_SCREEN_SECURITY = "screen_security_enabled";
    public static final String PREF_PIKETT_ENABLED = "pikett_enabled";
    public static final String PREF_PIKETT_STARTED_MS = "pikett_started_ms";
    public static final String PREF_PIKETT_SEEN_KEYS = "pikett_seen_keys";
    public static final String PREF_PIKETT_TOKEN = "pikett_ro_token";
    public static final String PREF_RECENT_REMOTES = "recent_remotes_json";
    public static final String PREF_LANGUAGE = "language";
}
