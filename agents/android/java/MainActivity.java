package __APP_PACKAGE__;

import android.app.Activity;
import android.app.AlertDialog;
import android.app.DownloadManager;
import android.app.KeyguardManager;
import android.app.PendingIntent;
import android.content.ClipData;
import android.content.ClipDescription;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.DialogInterface;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.ActivityInfo;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.content.res.Configuration;
import android.graphics.Bitmap;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.hardware.biometrics.BiometricManager;
import android.hardware.biometrics.BiometricPrompt;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.CancellationSignal;
import android.os.Environment;
import android.os.Handler;
import android.os.Looper;
import android.os.PersistableBundle;
import android.os.VibrationEffect;
import android.os.Vibrator;
import android.text.InputType;
import android.text.TextUtils;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.HapticFeedbackConstants;
import android.view.View;
import android.view.ViewGroup;
import android.view.Window;
import android.view.WindowManager;
import android.webkit.ConsoleMessage;
import android.webkit.CookieManager;
import android.webkit.DownloadListener;
import android.webkit.JavascriptInterface;
import android.webkit.PermissionRequest;
import android.webkit.ValueCallback;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceError;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.Button;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.HorizontalScrollView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

public class MainActivity extends Activity {
    private static final int REQ_POST_NOTIF = 701;
    private static final int REQ_CONFIRM_CRED = 702;
    private static final long LOCK_TIMEOUT_MS = 45000L;
    private static final long CLIPBOARD_CLEAR_DELAY_MS = 60000L;

    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private SharedPreferences prefs;

    private String rmmHostLower = "";
    private String authHostLower = "";
    private String rmtHostLower = "";
    private String rmtAuthHostLower = "";


    private FrameLayout rootFrame;
    private FrameLayout leftPane;
    private LinearLayout autheliaBanner;
    private TextView autheliaBannerText;
    private WebView appWebView;
    private Button backToMobilePill;

    // Direct Full-Screen / Split Overlay Embedded RustDesk WebClient Layer (ohne 0dp LinearLayout-Kollaps!)
    private FrameLayout remoteContainer;
    private FrameLayout remoteWebHolder;
    private LinearLayout remoteKeysStrip;
    private TextView remoteTitleLabel;
    private Button btnRemoteSplitToggle;
    private Button btnRemoteOrientToggle;
    private WebView remoteWebView;
    private TextView remoteLoadingLabel;
    private Button remoteMinimizedPill;

    private final List<String> remoteDiagLogs = new ArrayList<String>();
    private int remoteSessionSeq = 0;
    private boolean awaitingRmtAutheliaLogin = false;
    private boolean rmtAuthFallbackTried = false;
    private int rmtAuthRetryCount = 0;
    private int lastRemoteMainFrameHttpErr = 0;

    // Biometric Lock Shield Layer
    private LinearLayout lockOverlay;
    private CancellationSignal biometricCancel;

    private boolean inAutheliaLoginFlow = false;
    private boolean inFullWebDashboardMode = false;
    private boolean mobileCockpitLoaded = false;
    private boolean isLocked = false;
    private long lastPauseTimestamp = 0L;

    private String activeRemoteHost = "";
    private String activeRemoteId = "";
    private boolean remoteMinimized = false;
    private boolean remoteSplitMode = false;
    private boolean forcedLandscape = false;

    private String pendingDeepLinkTab = "";
    private String pendingDeepLinkHost = "";
    private String cachedMobileHtml = null;

    private final Runnable clearSensitiveClipboardTask = new Runnable() {
        @Override
        public void run() {
            try {
                ClipboardManager cbm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
                if (cbm != null) {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                        cbm.clearPrimaryClip();
                    } else {
                        cbm.setPrimaryClip(ClipData.newPlainText("", ""));
                    }
                }
            } catch (Exception ignored) {}
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        prefs = getSharedPreferences(AppConfig.PREFS_NAME, Context.MODE_PRIVATE);
        initAllowedHosts();

        if (!prefs.contains(AppConfig.PREF_BIOMETRIC_ENABLED)) {
            prefs.edit().putBoolean(AppConfig.PREF_BIOMETRIC_ENABLED, isDeviceSecureAvailable()).apply();
        }
        // FLAG_SECURE standardmaessig dauerhaft aktiv (schuetzt Task-Switcher-Vorschau & Passwoerter/Terminals)
        if (!prefs.contains(AppConfig.PREF_SCREEN_SECURITY)) {
            prefs.edit().putBoolean(AppConfig.PREF_SCREEN_SECURITY, true).apply();
        }

        configureSystemBars();
        applyWindowSecurityFlags();
        buildNativeLayout();
        configureCookieSharing();
        extractIntentExtras(getIntent());

        if (prefs.getBoolean(AppConfig.PREF_PIKETT_ENABLED, false)) {
            startOrStopPikettService(true);
        }

        String existingCookie = CookieManager.getInstance().getCookie(AppConfig.BASE_URL);
        if (isBiometricLockActive() && existingCookie != null && !existingCookie.trim().isEmpty()) {
            engageBiometricLock();
        }

        verifyAutheliaAndBoot();
    }

    private void initAllowedHosts() {
        Uri baseU = Uri.parse(AppConfig.BASE_URL);
        Uri rmtU = Uri.parse(AppConfig.RMT_URL);
        rmmHostLower = (baseU.getHost() != null ? baseU.getHost() : "").toLowerCase(Locale.ROOT);
        rmtHostLower = (rmtU.getHost() != null ? rmtU.getHost() : "").toLowerCase(Locale.ROOT);
        Uri authU = Uri.parse(AppConfig.AUTH_URL);
        authHostLower = (authU.getHost() != null ? authU.getHost() : "").toLowerCase(Locale.ROOT);
        rmtAuthHostLower = authHostLower;
    }

    private boolean isAllowedAppWebViewUri(Uri u) {
        if (u == null) return false;
        String scheme = u.getScheme() != null ? u.getScheme().toLowerCase(Locale.ROOT) : "";
        if (!"https".equals(scheme)) return false;
        String h = u.getHost() != null ? u.getHost().toLowerCase(Locale.ROOT) : "";
        return !h.isEmpty() && (h.equals(rmmHostLower) || h.equals(authHostLower));
    }

    private boolean isAllowedRemoteWebViewUri(Uri u) {
        if (u == null) return false;
        String scheme = u.getScheme() != null ? u.getScheme().toLowerCase(Locale.ROOT) : "";
        if (!"https".equals(scheme)) return false;
        String h = u.getHost() != null ? u.getHost().toLowerCase(Locale.ROOT) : "";
        return !h.isEmpty() && (h.equals(rmmHostLower) || h.equals(rmtHostLower) || h.equals(authHostLower) || h.equals(rmtAuthHostLower));
    }

    /**
     * Prueft auf dem UI-Thread, ob der Aufrufer von RmmBridge strikt die eigene RMM-Origin (BASE_URL)
     * im entsperrten Zustand ist (blockiert Authelia-Seiten, Fremd-Links & gesperrten Zustand).
     */
    private boolean isTrustedBridgeOriginOnUiThread() {
        if (isLocked || inAutheliaLoginFlow || appWebView == null) return false;
        String curUrl = appWebView.getUrl();
        if (curUrl == null || curUrl.isEmpty()) return false;
        Uri u = Uri.parse(curUrl);
        String scheme = u.getScheme() != null ? u.getScheme().toLowerCase(Locale.ROOT) : "";
        String host = u.getHost() != null ? u.getHost().toLowerCase(Locale.ROOT) : "";
        return "https".equals(scheme) && !rmmHostLower.isEmpty() && rmmHostLower.equals(host);
    }

    private void applyWindowSecurityFlags() {
        Window w = getWindow();
        if (w == null) return;
        boolean wantSecure = isLocked || prefs.getBoolean(AppConfig.PREF_SCREEN_SECURITY, true);
        if (wantSecure) {
            w.addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        } else {
            w.clearFlags(WindowManager.LayoutParams.FLAG_SECURE);
        }
    }

    private void copyToClipboardSecure(String label, String text, boolean isSensitiveSecret) {
        ClipboardManager cbm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        if (cbm == null) return;
        ClipData clip = ClipData.newPlainText(label != null ? label : "RMM", text != null ? text : "");
        if (isSensitiveSecret) {
            try {
                ClipDescription desc = clip.getDescription();
                if (desc != null) {
                    PersistableBundle extras = new PersistableBundle();
                    // ClipDescription.EXTRA_IS_SENSITIVE ("android.content.extra.IS_SENSITIVE", Android 13+)
                    extras.putBoolean("android.content.extra.IS_SENSITIVE", true);
                    desc.setExtras(extras);
                }
            } catch (Exception ignored) {}
        }
        cbm.setPrimaryClip(clip);
        mainHandler.removeCallbacks(clearSensitiveClipboardTask);
        if (isSensitiveSecret) {
            mainHandler.postDelayed(clearSensitiveClipboardTask, CLIPBOARD_CLEAR_DELAY_MS);
        }
    }

    private static String sanitizeRustDeskId(String raw) {
        if (raw == null) return "";
        String s = raw.trim().replaceAll("\\s+", " ");
        String digits = s.replace(" ", "");
        if (digits.length() < 6 || digits.length() > 15 || !digits.matches("^[0-9]+$")) {
            return "";
        }
        return s;
    }

    private static String sanitizeHostName(String raw) {
        if (raw == null) return "";
        String s = raw.trim().toUpperCase(Locale.ROOT);
        if (!s.matches("^[A-Z0-9][A-Z0-9\\-_\\.]{0,62}$")) {
            return "";
        }
        return s;
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        extractIntentExtras(intent);
        dispatchPendingDeepLinkToJs();
    }

    private void extractIntentExtras(Intent intent) {
        if (intent == null) return;
        String tab = intent.getStringExtra("open_tab");
        String host = intent.getStringExtra("focus_host");
        if (tab != null && !tab.isEmpty()) pendingDeepLinkTab = tab;
        if (host != null && !host.isEmpty()) pendingDeepLinkHost = sanitizeHostName(host);
    }

    private void configureSystemBars() {
        Window w = getWindow();
        if (w == null) return;
        int bgCol = Color.parseColor(AppConfig.BG_HEX);
        w.addFlags(WindowManager.LayoutParams.FLAG_DRAWS_SYSTEM_BAR_BACKGROUNDS);
        w.setStatusBarColor(bgCol);
        w.setNavigationBarColor(bgCol);
    }

    private int dp(int val) {
        return Math.round(TypedValue.applyDimension(
                TypedValue.COMPLEX_UNIT_DIP, val, getResources().getDisplayMetrics()));
    }

    private boolean isTabletWidth() {
        Configuration cfg = getResources().getConfiguration();
        return cfg != null && cfg.screenWidthDp >= 820;
    }

    private GradientDrawable roundedBg(int fillColor, int strokeColor, int strokeWidthDp, int radiusDp) {
        GradientDrawable gd = new GradientDrawable();
        gd.setColor(fillColor);
        gd.setCornerRadius(dp(radiusDp));
        if (strokeWidthDp > 0) {
            gd.setStroke(dp(strokeWidthDp), strokeColor);
        }
        return gd;
    }

    private Button makeToolbarButton(String label, int textColor, int bgColor, int borderColor) {
        Button b = new Button(this);
        b.setAllCaps(false);
        b.setText(label);
        b.setTextColor(textColor);
        b.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f);
        b.setTypeface(Typeface.DEFAULT_BOLD);
        b.setMinHeight(0);
        b.setMinimumHeight(0);
        b.setMinWidth(0);
        b.setMinimumWidth(0);
        b.setPadding(dp(10), dp(6), dp(10), dp(6));
        b.setBackground(roundedBg(bgColor, borderColor, 1, 8));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.setMargins(dp(4), 0, 0, 0);
        b.setLayoutParams(lp);
        return b;
    }

    private void buildNativeLayout() {
        int bgCol = Color.parseColor(AppConfig.BG_HEX);
        int accentCol = Color.parseColor(AppConfig.ACCENT_HEX);
        int accent2Col = Color.parseColor(AppConfig.ACCENT2_HEX);

        rootFrame = new FrameLayout(this);
        rootFrame.setBackgroundColor(bgCol);

        // ---------------- LEFT / PRIMARY APP PANE ----------------
        leftPane = new FrameLayout(this);
        leftPane.setBackgroundColor(bgCol);
        LinearLayout leftVertical = new LinearLayout(this);
        leftVertical.setOrientation(LinearLayout.VERTICAL);

        autheliaBanner = new LinearLayout(this);
        autheliaBanner.setOrientation(LinearLayout.HORIZONTAL);
        autheliaBanner.setGravity(Gravity.CENTER_VERTICAL);
        autheliaBanner.setBackgroundColor(Color.parseColor("#0f172a"));
        autheliaBanner.setPadding(dp(12), dp(8), dp(12), dp(8));
        autheliaBanner.setVisibility(View.GONE);

        autheliaBannerText = new TextView(this);
        autheliaBannerText.setText(tr("🔐 Authelia 2FA-Login (" + AppConfig.SHORT_NAME + ") – nach Freigabe startet die App automatisch", "🔐 Authelia 2FA login (" + AppConfig.SHORT_NAME + ") – the app starts automatically afterwards"));
        autheliaBannerText.setTextColor(accent2Col);
        autheliaBannerText.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f);
        autheliaBannerText.setTypeface(Typeface.DEFAULT_BOLD);
        LinearLayout.LayoutParams bannerTxtLp = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        autheliaBanner.addView(autheliaBannerText, bannerTxtLp);

        Button btnRetryAuth = makeToolbarButton(tr("🔄 Prüfen", "🔄 Check"), Color.WHITE, Color.parseColor("#1e293b"), accentCol);
        btnRetryAuth.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                verifyAutheliaAndBoot();
            }
        });
        autheliaBanner.addView(btnRetryAuth);
        leftVertical.addView(autheliaBanner, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        appWebView = new WebView(this);
        appWebView.setBackgroundColor(bgCol);
        configurePrimaryWebView(appWebView);
        leftVertical.addView(appWebView, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));

        leftPane.addView(leftVertical, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));

        backToMobilePill = makeToolbarButton(tr("📱 App-Ansicht", "📱 App view"), Color.WHITE, Color.parseColor("#E60f172a"), accentCol);
        backToMobilePill.setPadding(dp(14), dp(9), dp(14), dp(9));
        backToMobilePill.setVisibility(View.GONE);
        FrameLayout.LayoutParams backLp = new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        backLp.gravity = Gravity.BOTTOM | Gravity.START;
        backLp.setMargins(dp(14), dp(14), dp(14), dp(18));
        backToMobilePill.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                inFullWebDashboardMode = false;
                backToMobilePill.setVisibility(View.GONE);
                loadMobileCockpitUi();
            }
        });
        leftPane.addView(backToMobilePill, backLp);

        rootFrame.addView(leftPane, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));

        // ---------------- DIRECT FULL-SCREEN EMBEDDED RUSTDESK OVERLAY ----------------
        // Wichtig: Komplette FrameLayout(MATCH_PARENT, MATCH_PARENT)-Kette direkt unter rootFrame ohne
        // jegliches 0dp/weight-LinearLayout, und remoteWebView wird ERST erzeugt, wenn remoteWebHolder
        // bereits sichtbar und voll auf dem Bildschirm vermessen ist!
        final int topBarHeightPx = dp(46);
        remoteContainer = new FrameLayout(this);
        remoteContainer.setBackgroundColor(Color.parseColor("#0b1120"));
        remoteContainer.setClickable(true);
        remoteContainer.setVisibility(View.GONE);

        remoteWebHolder = new FrameLayout(this);
        remoteWebHolder.setBackgroundColor(Color.parseColor("#0b1120"));

        remoteLoadingLabel = new TextView(this);
        remoteLoadingLabel.setText(tr("🔄 Verbinde RustDesk-Sitzung...", "🔄 Connecting RustDesk session..."));
        remoteLoadingLabel.setTextColor(Color.parseColor("#94a3b8"));
        remoteLoadingLabel.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13f);
        remoteLoadingLabel.setGravity(Gravity.CENTER);
        remoteLoadingLabel.setVisibility(View.GONE);
        FrameLayout.LayoutParams loadLp = new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        loadLp.gravity = Gravity.CENTER;
        remoteWebHolder.addView(remoteLoadingLabel, loadLp);

        FrameLayout.LayoutParams webHolderLp = new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT);
        webHolderLp.topMargin = topBarHeightPx;
        remoteContainer.addView(remoteWebHolder, webHolderLp);

        LinearLayout remoteTopBar = new LinearLayout(this);
        remoteTopBar.setOrientation(LinearLayout.HORIZONTAL);
        remoteTopBar.setGravity(Gravity.CENTER_VERTICAL);
        remoteTopBar.setBackgroundColor(Color.parseColor("#0b1324"));
        remoteTopBar.setPadding(dp(10), dp(4), dp(8), dp(4));

        remoteTitleLabel = new TextView(this);
        remoteTitleLabel.setText(tr("🖥️ Fernwartung", "🖥️ Remote control"));
        remoteTitleLabel.setTextColor(Color.WHITE);
        remoteTitleLabel.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12.0f);
        remoteTitleLabel.setTypeface(Typeface.DEFAULT_BOLD);
        remoteTitleLabel.setSingleLine(true);
        remoteTitleLabel.setEllipsize(TextUtils.TruncateAt.END);
        remoteTitleLabel.setMaxWidth(dp(135));
        LinearLayout.LayoutParams titleLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        titleLp.rightMargin = dp(6);
        remoteTopBar.addView(remoteTitleLabel, titleLp);

        HorizontalScrollView topActionsScroll = new HorizontalScrollView(this);
        topActionsScroll.setHorizontalScrollBarEnabled(false);
        LinearLayout topActionsRow = new LinearLayout(this);
        topActionsRow.setOrientation(LinearLayout.HORIZONTAL);
        topActionsRow.setGravity(Gravity.CENTER_VERTICAL);

        Button btnToggleKeys = makeToolbarButton(tr("⌨️ Tasten", "⌨️ Keys"), accent2Col, Color.parseColor("#132038"), accentCol);
        btnToggleKeys.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                boolean vis = remoteKeysStrip.getVisibility() == View.VISIBLE;
                remoteKeysStrip.setVisibility(vis ? View.GONE : View.VISIBLE);
            }
        });
        topActionsRow.addView(btnToggleKeys);

        Button btnPasteCmd = makeToolbarButton(tr("📋 Text senden", "📋 Send text"), Color.parseColor("#34d399"), Color.parseColor("#0c2922"), Color.parseColor("#10b981"));
        btnPasteCmd.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                showSendTextToRemoteDialog();
            }
        });
        topActionsRow.addView(btnPasteCmd);

        btnRemoteOrientToggle = makeToolbarButton(tr("🔄 Quer", "🔄 Landscape"), Color.WHITE, Color.parseColor("#1e293b"), Color.parseColor("#475569"));
        btnRemoteOrientToggle.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                toggleForcedLandscape();
            }
        });
        topActionsRow.addView(btnRemoteOrientToggle);

        btnRemoteSplitToggle = makeToolbarButton("◫ Split", Color.WHITE, Color.parseColor("#1e293b"), Color.parseColor("#475569"));
        btnRemoteSplitToggle.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                remoteSplitMode = !remoteSplitMode;
                applyRemotePaneLayout();
            }
        });
        topActionsRow.addView(btnRemoteSplitToggle);

        Button btnDiagRemote = makeToolbarButton("🩺", Color.parseColor("#fde68a"), Color.parseColor("#291d09"), Color.parseColor("#f59e0b"));
        btnDiagRemote.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                showRemoteDiagnosticsDialog();
            }
        });
        topActionsRow.addView(btnDiagRemote);

        Button btnOpenNativeRd = makeToolbarButton("↗ App", Color.parseColor("#bae6fd"), Color.parseColor("#0c2438"), accentCol);
        btnOpenNativeRd.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                launchNativeRustDeskWithCreds(activeRemoteHost, activeRemoteId);
            }
        });
        topActionsRow.addView(btnOpenNativeRd);

        Button btnOpenCustomTab = makeToolbarButton("🌐 Tab", Color.parseColor("#cbd5e1"), Color.parseColor("#1e293b"), Color.parseColor("#475569"));
        btnOpenCustomTab.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                if (!activeRemoteHost.isEmpty()) {
                    String digitsId = activeRemoteId != null ? activeRemoteId.replace(" ", "") : "";
                    String fullConnectUrl = AppConfig.BASE_URL + "/jobs.aspx?rdconnect=1&host="
                            + Uri.encode(activeRemoteHost) + "&id=" + Uri.encode(digitsId) + "&lang=" + tr("de", "en");
                    launchInAppCustomTabRemote(fullConnectUrl, activeRemoteHost, digitsId);
                }
            }
        });
        topActionsRow.addView(btnOpenCustomTab);

        Button btnMinRemote = makeToolbarButton("⬇", Color.WHITE, Color.parseColor("#1e293b"), Color.parseColor("#475569"));
        btnMinRemote.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                minimizeEmbeddedRustDesk();
            }
        });
        topActionsRow.addView(btnMinRemote);

        Button btnCloseRemote = makeToolbarButton("✕", Color.parseColor("#fecdd3"), Color.parseColor("#3b0d19"), Color.parseColor("#f43f5e"));
        btnCloseRemote.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                closeEmbeddedRustDesk();
            }
        });
        topActionsRow.addView(btnCloseRemote);

        topActionsScroll.addView(topActionsRow);
        remoteTopBar.addView(topActionsScroll, new LinearLayout.LayoutParams(
                0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        FrameLayout.LayoutParams topBarLp = new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, topBarHeightPx, Gravity.TOP);
        remoteContainer.addView(remoteTopBar, topBarLp);

        remoteKeysStrip = new LinearLayout(this);
        remoteKeysStrip.setOrientation(LinearLayout.HORIZONTAL);
        remoteKeysStrip.setBackgroundColor(Color.parseColor("#EB111c33"));
        remoteKeysStrip.setPadding(dp(6), dp(5), dp(6), dp(5));
        remoteKeysStrip.setVisibility(View.GONE);

        HorizontalScrollView keyScroll = new HorizontalScrollView(this);
        keyScroll.setHorizontalScrollBarEnabled(false);
        LinearLayout keyRow = new LinearLayout(this);
        keyRow.setOrientation(LinearLayout.HORIZONTAL);

        addSpecialKeyButton(keyRow, "Ctrl+Alt+Del", "CAD");
        addSpecialKeyButton(keyRow, "⊞ Win", "WIN");
        addSpecialKeyButton(keyRow, "Alt+Tab", "ALTTAB");
        addSpecialKeyButton(keyRow, "Esc", "ESC");
        addSpecialKeyButton(keyRow, "Tab", "TAB");
        addSpecialKeyButton(keyRow, "Enter ↵", "ENTER");
        addSpecialKeyButton(keyRow, "Ctrl+C", "CTRLC");
        addSpecialKeyButton(keyRow, "Ctrl+V", "CTRLV");
        addSpecialKeyButton(keyRow, "🔍 Fit Screen", "FIT");
        addSpecialKeyButton(keyRow, tr("🔄 Neu verbinden", "🔄 Reconnect"), "RELOAD");

        keyScroll.addView(keyRow);
        remoteKeysStrip.addView(keyScroll, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        FrameLayout.LayoutParams keysStripLp = new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT, Gravity.TOP);
        keysStripLp.topMargin = topBarHeightPx;
        remoteContainer.addView(remoteKeysStrip, keysStripLp);

        rootFrame.addView(remoteContainer, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));

        remoteMinimizedPill = makeToolbarButton(tr("🖥️ Aktiv: -", "🖥️ Active: -"), Color.WHITE, Color.parseColor("#F00b1324"), accentCol);
        remoteMinimizedPill.setPadding(dp(14), dp(10), dp(14), dp(10));
        remoteMinimizedPill.setVisibility(View.GONE);
        FrameLayout.LayoutParams minPillLp = new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        minPillLp.gravity = Gravity.BOTTOM | Gravity.END;
        minPillLp.setMargins(dp(14), dp(14), dp(14), dp(74));
        remoteMinimizedPill.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                restoreEmbeddedRustDesk();
            }
        });
        rootFrame.addView(remoteMinimizedPill, minPillLp);

        // ---------------- NATIVE BIOMETRIC LOCK OVERLAY ----------------
        lockOverlay = new LinearLayout(this);
        lockOverlay.setOrientation(LinearLayout.VERTICAL);
        lockOverlay.setGravity(Gravity.CENTER);
        lockOverlay.setBackgroundColor(bgCol);
        lockOverlay.setClickable(true);
        lockOverlay.setFocusable(true);
        lockOverlay.setPadding(dp(28), dp(28), dp(28), dp(28));
        lockOverlay.setVisibility(View.GONE);

        TextView lockIcon = new TextView(this);
        lockIcon.setText("🔒");
        lockIcon.setTextSize(TypedValue.COMPLEX_UNIT_SP, 48f);
        lockIcon.setGravity(Gravity.CENTER);
        lockOverlay.addView(lockIcon);

        TextView lockTitle = new TextView(this);
        lockTitle.setText(AppConfig.APP_NAME + " gesperrt");
        lockTitle.setTextColor(Color.WHITE);
        lockTitle.setTextSize(TypedValue.COMPLEX_UNIT_SP, 21f);
        lockTitle.setTypeface(Typeface.DEFAULT_BOLD);
        lockTitle.setGravity(Gravity.CENTER);
        LinearLayout.LayoutParams ltLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        ltLp.topMargin = dp(12);
        lockOverlay.addView(lockTitle, ltLp);

        TextView lockSub = new TextView(this);
        lockSub.setText(tr("Aktive Authelia-2FA Administrations-Sitzung ist durch Biometrie / Geräte-PIN geschützt.", "The active Authelia 2FA administration session is protected by biometrics / device PIN."));
        lockSub.setTextColor(Color.parseColor("#94a3b8"));
        lockSub.setTextSize(TypedValue.COMPLEX_UNIT_SP, 13.5f);
        lockSub.setGravity(Gravity.CENTER);
        LinearLayout.LayoutParams lsLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lsLp.topMargin = dp(8);
        lsLp.bottomMargin = dp(24);
        lockOverlay.addView(lockSub, lsLp);

        Button btnUnlock = makeToolbarButton(tr("🔓 Mit Fingerabdruck / Face-Unlock entsperren", "🔓 Unlock with fingerprint / face"), Color.WHITE, accentCol, accent2Col);
        btnUnlock.setPadding(dp(20), dp(13), dp(20), dp(13));
        btnUnlock.setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f);
        btnUnlock.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                promptBiometricUnlock();
            }
        });
        lockOverlay.addView(btnUnlock);

        Button btnLogoutSession = makeToolbarButton(tr("🚪 Authelia-Sitzung abmelden", "🚪 Sign out of Authelia"), Color.parseColor("#fca5a5"), Color.TRANSPARENT, Color.parseColor("#7f1d1d"));
        btnLogoutSession.setPadding(dp(16), dp(10), dp(16), dp(10));
        LinearLayout.LayoutParams loLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        loLp.topMargin = dp(16);
        btnLogoutSession.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                clearCookiesAndRestartLogin();
            }
        });
        lockOverlay.addView(btnLogoutSession, loLp);

        rootFrame.addView(lockOverlay, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));

        setContentView(rootFrame);
    }

    private void addSpecialKeyButton(LinearLayout row, String label, final String actionCode) {
        Button b = makeToolbarButton(label, Color.parseColor("#e2e8f0"), Color.parseColor("#1e293b"), Color.parseColor("#334155"));
        b.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                v.performHapticFeedback(HapticFeedbackConstants.KEYBOARD_TAP);
                sendSpecialKeyToRemote(actionCode);
            }
        });
        row.addView(b);
    }

    private void configureCookieSharing() {
        CookieManager cm = CookieManager.getInstance();
        cm.setAcceptCookie(true);
        if (appWebView != null) {
            cm.setAcceptThirdPartyCookies(appWebView, true);
        }
        if (remoteWebView != null) {
            cm.setAcceptThirdPartyCookies(remoteWebView, true);
        }
    }

    private void configurePrimaryWebView(WebView wv) {
        WebSettings s = wv.getSettings();
        s.setJavaScriptEnabled(true);
        s.setDomStorageEnabled(true);
        s.setDatabaseEnabled(true);
        s.setAllowFileAccess(false);
        s.setAllowContentAccess(false);
        s.setSupportMultipleWindows(false);
        s.setLoadWithOverviewMode(true);
        s.setUseWideViewPort(true);
        s.setSupportZoom(true);
        s.setBuiltInZoomControls(true);
        s.setDisplayZoomControls(false);
        s.setMediaPlaybackRequiresUserGesture(false);
        s.setCacheMode(WebSettings.LOAD_DEFAULT);
        s.setUserAgentString(s.getUserAgentString() + " RmmAndroidApp/" + AppConfig.VERSION_NAME + " (" + AppConfig.TENANT_KEY + ")");

        wv.addJavascriptInterface(new RmmBridge(), "RmmBridge");
        wv.setWebChromeClient(new WebChromeClient());
        wv.setDownloadListener(new DownloadListener() {
            @Override
            public void onDownloadStart(String url, String userAgent, String contentDisposition, String mimetype, long contentLength) {
                openExternalUrl(url);
            }
        });

        wv.setWebViewClient(new WebViewClient() {
            @Override
            public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
                Uri u = request != null ? request.getUrl() : null;
                if (u == null) return true;
                String scheme = u.getScheme() != null ? u.getScheme().toLowerCase(Locale.ROOT) : "";
                if ("rustdesk".equals(scheme)) {
                    openExternalUrl(u.toString());
                    return true;
                }
                // Strikte Origin-Isolation: Nur eigener RMM-Host & eigener Authelia-Host duerfen in appWebView laden!
                if (!isAllowedAppWebViewUri(u)) {
                    if ("https".equals(scheme)) {
                        openExternalUrl(u.toString());
                    }
                    return true;
                }
                String path = u.getPath() != null ? u.getPath() : "";
                String query = u.getQuery() != null ? u.getQuery() : "";
                if (path.endsWith("/jobs.aspx") && query.contains("rdconnect=1")) {
                    String h = sanitizeHostName(u.getQueryParameter("host"));
                    String id = sanitizeRustDeskId(u.getQueryParameter("id"));
                    if (!h.isEmpty()) {
                        openEmbeddedRustDeskInternal(h, id);
                    }
                    return true;
                }
                if (query.contains("android_apk=1") || query.contains("syno_spk=")) {
                    startAuthenticatedSystemDownload(u.toString());
                    return true;
                }
                return false;
            }

            @Override
            public void onPageFinished(WebView view, String url) {
                super.onPageFinished(view, url);
                CookieManager.getInstance().flush();
                if (inAutheliaLoginFlow && url != null) {
                    Uri u = Uri.parse(url);
                    if (u.getHost() != null && u.getHost().equalsIgnoreCase(rmmHostLower)) {
                        checkWhoAmIAsync(new WhoAmICallback() {
                            @Override
                            public void onResult(boolean authenticated, String username) {
                                if (authenticated) {
                                    inAutheliaLoginFlow = false;
                                    autheliaBanner.setVisibility(View.GONE);
                                    CookieManager.getInstance().flush();
                                    if (inFullWebDashboardMode) {
                                        backToMobilePill.setVisibility(View.VISIBLE);
                                    } else {
                                        loadMobileCockpitUi();
                                    }
                                }
                            }
                        });
                    }
                }
            }
        });
    }

    private static String sanitizeUrlForDiag(String rawUrl) {
        if (rawUrl == null || rawUrl.isEmpty()) return "(leer)";
        if ("about:blank".equalsIgnoreCase(rawUrl)) return "about:blank";
        try {
            Uri u = Uri.parse(rawUrl);
            String scheme = u.getScheme() != null ? u.getScheme() : "";
            String host = u.getHost() != null ? u.getHost() : "";
            int port = u.getPort();
            String path = u.getPath() != null ? u.getPath() : "/";
            boolean hasQuery = (u.getEncodedQuery() != null && !u.getEncodedQuery().isEmpty());
            return scheme + "://" + host + (port > 0 ? (":" + port) : "") + path + (hasQuery ? "?[redacted]" : "");
        } catch (Exception e) {
            return "(ungueltige-url)";
        }
    }

    private void appendRemoteDiagLog(String msg) {
        if (msg == null) return;
        String ts = new SimpleDateFormat("HH:mm:ss", Locale.ROOT).format(new Date());
        synchronized (remoteDiagLogs) {
            remoteDiagLogs.add("[" + ts + "] " + msg);
            while (remoteDiagLogs.size() > 35) {
                remoteDiagLogs.remove(0);
            }
        }
    }

    private void destroyRemoteWebView() {
        if (remoteWebView != null) {
            WebView old = remoteWebView;
            remoteWebView = null;
            try {
                old.stopLoading();
            } catch (Exception ignored) {}
            try {
                old.setWebChromeClient(null);
                old.setWebViewClient(new WebViewClient());
            } catch (Exception ignored) {}
            try {
                if (old.getParent() instanceof ViewGroup) {
                    ((ViewGroup) old.getParent()).removeView(old);
                }
            } catch (Exception ignored) {}
            try {
                old.destroy();
            } catch (Exception ignored) {}
        }
    }

    private void recreateFreshRemoteWebView(boolean clearHttpCache) {
        destroyRemoteWebView();
        WebView wv = new WebView(this);
        wv.setBackgroundColor(Color.parseColor("#0b1120"));
        CookieManager cm = CookieManager.getInstance();
        cm.setAcceptCookie(true);
        cm.setAcceptThirdPartyCookies(wv, true);
        configureRemoteWebView(wv);
        if (clearHttpCache) {
            try {
                wv.clearCache(true);
            } catch (Exception ignored) {}
        }
        remoteWebHolder.addView(wv, 0, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        remoteWebView = wv;
    }

    private void configureRemoteWebView(WebView wv) {
        final int boundSeq = remoteSessionSeq;
        wv.setLayerType(View.LAYER_TYPE_HARDWARE, null);
        WebSettings s = wv.getSettings();
        s.setJavaScriptEnabled(true);
        s.setDomStorageEnabled(true);
        s.setDatabaseEnabled(true);
        s.setAllowFileAccess(false);
        s.setAllowContentAccess(false);
        s.setSupportMultipleWindows(false);
        // Exakt wie Chrome Mobile & appWebView: <meta name="viewport"> aktivieren!
        s.setUseWideViewPort(true);
        s.setLoadWithOverviewMode(true);
        s.setSupportZoom(true);
        s.setBuiltInZoomControls(true);
        s.setDisplayZoomControls(false);
        s.setMediaPlaybackRequiresUserGesture(false);
        s.setCacheMode(WebSettings.LOAD_DEFAULT);
        s.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);

        String defUa = s.getUserAgentString();
        if (defUa != null && !defUa.isEmpty()) {
            String chromeMobileUa = defUa.replace("; wv)", ")").replace("Version/4.0 ", "");
            s.setUserAgentString(chromeMobileUa);
        }

        wv.setWebChromeClient(new WebChromeClient() {
            @Override
            public void onProgressChanged(WebView view, int newProgress) {
                super.onProgressChanged(view, newProgress);
                if (newProgress >= 55 && remoteLoadingLabel != null && remoteLoadingLabel.getVisibility() == View.VISIBLE) {
                    String cur = view != null ? view.getUrl() : null;
                    if (cur != null && !cur.contains("/jobs.aspx")) {
                        remoteLoadingLabel.setVisibility(View.GONE);
                    }
                }
            }

            @Override
            public void onPermissionRequest(final PermissionRequest request) {
                if (request == null) return;
                Uri origin = request.getOrigin();
                String h = (origin != null && origin.getHost() != null) ? origin.getHost().toLowerCase(Locale.ROOT) : "";
                if ("https".equalsIgnoreCase(origin != null ? origin.getScheme() : "") && h.equals(rmtHostLower)) {
                    List<String> safeGrants = new ArrayList<String>();
                    String[] res = request.getResources();
                    if (res != null) {
                        for (String r : res) {
                            if (PermissionRequest.RESOURCE_PROTECTED_MEDIA_ID.equals(r)
                                    || PermissionRequest.RESOURCE_MIDI_SYSEX.equals(r)) {
                                safeGrants.add(r);
                            }
                        }
                    }
                    if (!safeGrants.isEmpty()) {
                        request.grant(safeGrants.toArray(new String[0]));
                        return;
                    }
                }
                request.deny();
            }

            @Override
            public boolean onConsoleMessage(ConsoleMessage cm) {
                if (cm != null && cm.message() != null) {
                    String lvl = cm.messageLevel() != null ? cm.messageLevel().name() : "LOG";
                    if ("ERROR".equals(lvl) || "WARNING".equals(lvl) || remoteDiagLogs.size() < 20) {
                        String msg = cm.message();
                        if (msg.length() > 160) msg = msg.substring(0, 160) + "...";
                        appendRemoteDiagLog("JS-" + lvl + ": " + msg + " (:" + cm.lineNumber() + ")");
                    }
                }
                return super.onConsoleMessage(cm);
            }
        });

        wv.setWebViewClient(new WebViewClient() {
            @Override
            public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
                Uri u = request != null ? request.getUrl() : null;
                if (u == null) return true;
                if ("rustdesk".equalsIgnoreCase(u.getScheme())) {
                    openExternalUrl(u.toString());
                    return true;
                }
                if (!isAllowedRemoteWebViewUri(u)) {
                    appendRemoteDiagLog("BLOCKED-URI: " + sanitizeUrlForDiag(u.toString()));
                    return true;
                }
                if (request.isForMainFrame()) {
                    appendRemoteDiagLog("NAV -> " + sanitizeUrlForDiag(u.toString()));
                }
                return false;
            }

            @Override
            public void onPageStarted(WebView view, String url, Bitmap favicon) {
                super.onPageStarted(view, url, favicon);
                if (boundSeq == remoteSessionSeq) {
                    lastRemoteMainFrameHttpErr = 0;
                }
            }

            @Override
            public void onPageCommitVisible(WebView view, String url) {
                super.onPageCommitVisible(view, url);
                if (remoteLoadingLabel != null && url != null && !url.contains("/jobs.aspx")) {
                    remoteLoadingLabel.setVisibility(View.GONE);
                }
            }

            @Override
            public void onPageFinished(WebView view, String url) {
                super.onPageFinished(view, url);
                CookieManager.getInstance().flush();
                if (boundSeq != remoteSessionSeq) return;
                if (remoteLoadingLabel != null) {
                    remoteLoadingLabel.setVisibility(View.GONE);
                }
                appendRemoteDiagLog("DONE: " + sanitizeUrlForDiag(url) + " (wv=" + view.getWidth() + "x" + view.getHeight() + ")");
                handleRemotePageFinished(boundSeq, url);
            }

            @Override
            public void onReceivedError(WebView view, WebResourceRequest request, WebResourceError error) {
                super.onReceivedError(view, request, error);
                if (request != null && request.isForMainFrame()) {
                    String desc = (error != null && error.getDescription() != null) ? error.getDescription().toString() : "err";
                    int code = error != null ? error.getErrorCode() : -1;
                    appendRemoteDiagLog("ERR " + code + " (" + desc + ") @ " + sanitizeUrlForDiag(request.getUrl() != null ? request.getUrl().toString() : ""));
                }
            }

            @Override
            public void onReceivedHttpError(WebView view, WebResourceRequest request, WebResourceResponse errorResponse) {
                super.onReceivedHttpError(view, request, errorResponse);
                if (request != null && request.isForMainFrame() && errorResponse != null) {
                    final int sc = errorResponse.getStatusCode();
                    Uri reqUri = request.getUrl();
                    String reqUrlStr = reqUri != null ? reqUri.toString() : "";
                    appendRemoteDiagLog("HTTP " + sc + " @ " + sanitizeUrlForDiag(reqUrlStr));
                    if (boundSeq != remoteSessionSeq) return;
                    lastRemoteMainFrameHttpErr = sc;

                    final String reqHost = (reqUri != null && reqUri.getHost() != null)
                            ? reqUri.getHost().toLowerCase(Locale.ROOT) : "";
                    final String reqPath = (reqUri != null && reqUri.getPath() != null)
                            ? reqUri.getPath() : "";

                    // Cross-Domain Authelia-2FA Handoff (eigene Domain des Web-Clients / abgelaufenes Cookie):
                    // location /api-connect liefert ohne Cookie rohes 401 statt 302-Redirect zu Authelia.
                    if ((sc == 401 || sc == 403) && reqHost.equals(rmtHostLower)) {
                        if (reqPath.startsWith("/api-connect") && rmtAuthRetryCount < 1) {
                            rmtAuthRetryCount++;
                            awaitingRmtAutheliaLogin = true;
                            rmtAuthFallbackTried = false;
                            appendRemoteDiagLog(tr("Starte Authelia-2FA-Handoff fuer " + rmtHostLower + " (nach 401 auf /api-connect)", "Starting Authelia 2FA handoff for " + rmtHostLower + " (after 401 on /api-connect)"));
                            mainHandler.post(new Runnable() {
                                @Override
                                public void run() {
                                    if (boundSeq != remoteSessionSeq || remoteWebView == null) return;
                                    remoteTitleLabel.setText("🔐 2FA " + rmtHostLower);
                                    Toast.makeText(MainActivity.this,
                                            tr("🔐 Bitte einmalig an Authelia (" + rmtAuthHostLower + ") anmelden – "
                                                    + activeRemoteHost + " verbindet danach automatisch!", "🔐 Please sign in to Authelia (" + rmtAuthHostLower + ") once – "
                                                    + activeRemoteHost + " then connects automatically!"),
                                            Toast.LENGTH_LONG).show();
                                    remoteWebView.loadUrl("https://" + rmtHostLower + "/");
                                }
                            });
                            return;
                        }
                        if (!reqPath.startsWith("/api-connect") && !rmtAuthFallbackTried) {
                            rmtAuthFallbackTried = true;
                            awaitingRmtAutheliaLogin = true;
                            final String directAuthUrl = "https://" + rmtAuthHostLower + "/?rd="
                                    + Uri.encode("https://" + rmtHostLower + "/");
                            appendRemoteDiagLog(tr("Direkter Authelia-Redirect -> " + rmtAuthHostLower, "Direct Authelia redirect -> " + rmtAuthHostLower));
                            mainHandler.post(new Runnable() {
                                @Override
                                public void run() {
                                    if (boundSeq != remoteSessionSeq || remoteWebView == null) return;
                                    remoteTitleLabel.setText("🔐 2FA " + rmtHostLower);
                                    remoteWebView.loadUrl(directAuthUrl);
                                }
                            });
                            return;
                        }
                    }

                    // Lesbarkeit fuer rohe Nginx-Fehlerseiten auf dunklem WebView-Hintergrund sicherstellen
                    if (view != null) {
                        view.evaluateJavascript("(function(){try{if(document.body){document.body.style.background='#0f172a';document.body.style.color='#f8fafc';document.body.style.fontFamily='sans-serif';document.body.style.padding='24px';}}catch(e){}})();", null);
                    }
                }
            }
        });
    }

    private String buildRdConnectUrl(String host, String digitsId) {
        return AppConfig.BASE_URL + "/jobs.aspx?rdconnect=1&host=" + Uri.encode(host)
                + "&id=" + Uri.encode(digitsId != null ? digitsId : "")
                + "&lang=" + tr("de", "en") + "&_wv=" + System.currentTimeMillis();
    }

    private void handleRemotePageFinished(final int seq, final String url) {
        if (url == null || url.isEmpty() || seq != remoteSessionSeq || remoteWebView == null) return;
        Uri u = Uri.parse(url);
        String h = u.getHost() != null ? u.getHost().toLowerCase(Locale.ROOT) : "";
        String path = u.getPath() != null ? u.getPath() : "/";
        if (!h.equals(rmtHostLower)) return;

        if (lastRemoteMainFrameHttpErr == 401 || lastRemoteMainFrameHttpErr == 403) {
            return;
        }

        // Sobald der einmalige Authelia-2FA-Login fuer den Web-Client abgeschlossen ist und dessen Startseite
        // mit HTTP 200 geladen hat, automatisch den eigentlichen 1-Klick-Host-Connect (/jobs.aspx?rdconnect=1) ausloesen!
        if (awaitingRmtAutheliaLogin && !path.startsWith("/api-connect")) {
            remoteWebView.evaluateJavascript("(function(){return (document.title||'').trim();})()", new ValueCallback<String>() {
                @Override
                public void onReceiveValue(String rawTitle) {
                    if (seq != remoteSessionSeq || remoteWebView == null || !awaitingRmtAutheliaLogin) return;
                    String cleanTitle = rawTitle != null ? rawTitle.replace("\"", "").trim() : "";
                    if (cleanTitle.startsWith("401") || cleanTitle.startsWith("403")) {
                        return;
                    }
                    awaitingRmtAutheliaLogin = false;
                    CookieManager.getInstance().flush();
                    appendRemoteDiagLog(tr("Authelia-2FA fuer " + rmtHostLower + " bestaetigt -> verbinde " + activeRemoteHost, "Authelia 2FA for " + rmtHostLower + " confirmed -> connecting " + activeRemoteHost));
                    remoteTitleLabel.setText("🟢 " + activeRemoteHost);
                    if (remoteLoadingLabel != null) {
                        remoteLoadingLabel.setText(tr("🔄 Verbinde " + activeRemoteHost, "🔄 Connecting " + activeRemoteHost) + (activeRemoteId.isEmpty() ? "..." : (" (" + activeRemoteId + ")...")));
                        remoteLoadingLabel.setVisibility(View.VISIBLE);
                    }
                    Toast.makeText(MainActivity.this, tr("✅ 2FA bestätigt – verbinde " + activeRemoteHost + "...", "✅ 2FA confirmed – connecting " + activeRemoteHost + "..."), Toast.LENGTH_SHORT).show();
                    remoteWebView.loadUrl(buildRdConnectUrl(activeRemoteHost, activeRemoteId));
                }
            });
            return;
        }

        injectRemoteViewportHelper();
    }

    private void injectRemoteViewportHelper() {
        if (remoteWebView == null || activeRemoteHost.isEmpty()) return;
        remoteWebView.evaluateJavascript("window.dispatchEvent(new Event('resize'));", null);
    }

    private void showRemoteDiagnosticsDialog() {
        final int holderW = remoteWebHolder != null ? remoteWebHolder.getWidth() : -1;
        final int holderH = remoteWebHolder != null ? remoteWebHolder.getHeight() : -1;
        final int wvW = remoteWebView != null ? remoteWebView.getWidth() : -1;
        final int wvH = remoteWebView != null ? remoteWebView.getHeight() : -1;
        final String curUrlSafe = sanitizeUrlForDiag(remoteWebView != null ? remoteWebView.getUrl() : "");

        if (remoteWebView == null) {
            presentRemoteDiagnosticsAlert(buildRemoteDiagnosticsReport(holderW, holderH, wvW, wvH, curUrlSafe, tr("(kein aktives WebView)", "(no active WebView)")));
            return;
        }

        String inspectJs = "(function(){"
                + "try{"
                + "var out=[];"
                + "out.push('title='+(document.title||'')+' | state='+document.readyState);"
                + "out.push('inner='+window.innerWidth+'x'+window.innerHeight+' | client='+document.documentElement.clientWidth+'x'+document.documentElement.clientHeight+' | dpr='+window.devicePixelRatio);"
                + "var vp=document.querySelector('meta[name=\"viewport\"]');"
                + "out.push('metaViewport='+(vp?vp.getAttribute('content'):'(keins)'));"
                + "var lsKeys=[];try{for(var k=0;k<localStorage.length;k++){var key=localStorage.key(k);var v=localStorage.getItem(key)||'';lsKeys.push(key+'='+(v.length>28?('len:'+v.length):v));}}catch(e){lsKeys.push('err');}"
                + "out.push('localStorage=['+lsKeys.join(', ')+']');"
                + "var sel=document.querySelectorAll('html,body,#root,#app,canvas,video,iframe,[class*=\"video\"],[id*=\"video\"],[id*=\"screen\"]');"
                + "for(var i=0;i<sel.length&&i<18;i++){"
                + "  var el=sel[i];var r=el.getBoundingClientRect();var cs=window.getComputedStyle(el);"
                + "  var tag=el.tagName.toLowerCase()+(el.id?('#'+el.id):'')+(el.className&&typeof el.className==='string'?('.'+el.className.trim().replace(/\\s+/g,'.').slice(0,32)):'');"
                + "  var intr='';"
                + "  if(el.tagName==='CANVAS')intr=' buf='+el.width+'x'+el.height;"
                + "  if(el.tagName==='VIDEO')intr=' vid='+el.videoWidth+'x'+el.videoHeight+' rdy='+el.readyState;"
                + "  out.push('  '+tag+': rect='+Math.round(r.left)+','+Math.round(r.top)+' '+Math.round(r.width)+'x'+Math.round(r.height)+intr+' disp='+cs.display+' pos='+cs.position);"
                + "}"
                + "return out.join('\\n');"
                + "}catch(e){return 'JS-Inspect-Err: '+e.message;}"
                + "})();";

        remoteWebView.evaluateJavascript(inspectJs, new ValueCallback<String>() {
            @Override
            public void onReceiveValue(String rawJsonStr) {
                String parsedDom = "(leer)";
                if (rawJsonStr != null && !"null".equals(rawJsonStr)) {
                    try {
                        parsedDom = new JSONArray("[" + rawJsonStr + "]").optString(0, rawJsonStr);
                    } catch (Exception e) {
                        parsedDom = rawJsonStr;
                    }
                }
                String fullReport = buildRemoteDiagnosticsReport(holderW, holderH, wvW, wvH, curUrlSafe, parsedDom);
                presentRemoteDiagnosticsAlert(fullReport);
            }
        });
    }

    private String buildRemoteDiagnosticsReport(int holderW, int holderH, int wvW, int wvH, String safeUrl, String domInfo) {
        StringBuilder sb = new StringBuilder();
        sb.append("App: ").append(AppConfig.APP_NAME).append(" v").append(AppConfig.VERSION_NAME)
                .append(" (Android ").append(Build.VERSION.RELEASE).append(", SDK ").append(Build.VERSION.SDK_INT).append(")\n");
        sb.append("Host: ").append(activeRemoteHost).append("\n");
        sb.append("URL: ").append(safeUrl).append("\n");
        sb.append("Native Layout: holder=").append(holderW).append("x").append(holderH)
                .append("px | webView=").append(wvW).append("x").append(wvH).append("px\n");
        sb.append("--- DOM & Canvas Snapshot ---\n").append(domInfo).append("\n");
        sb.append(tr("--- Ereignis-Protokoll ---\n", "--- Event log ---\n"));
        synchronized (remoteDiagLogs) {
            if (remoteDiagLogs.isEmpty()) {
                sb.append(tr("(keine Eintraege)\n", "(no entries)\n"));
            } else {
                for (String line : remoteDiagLogs) {
                    sb.append(line).append("\n");
                }
            }
        }
        return sb.toString();
    }

    private void presentRemoteDiagnosticsAlert(final String reportText) {
        AlertDialog.Builder b = new AlertDialog.Builder(this, android.R.style.Theme_DeviceDefault_Dialog_Alert);
        b.setTitle(tr("🩺 Fernwartungs-Diagnose", "🩺 Remote control diagnostics"));

        ScrollView sv = new ScrollView(this);
        TextView tv = new TextView(this);
        tv.setText(reportText);
        tv.setTextColor(Color.parseColor("#e2e8f0"));
        tv.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11.0f);
        tv.setTypeface(Typeface.MONOSPACE);
        tv.setTextIsSelectable(true);
        int pad = dp(14);
        tv.setPadding(pad, pad, pad, pad);
        sv.addView(tv);
        b.setView(sv);

        b.setPositiveButton(tr("🔄 Neu verbinden", "🔄 Reconnect"), new DialogInterface.OnClickListener() {
            @Override
            public void onClick(DialogInterface dialog, int which) {
                if (!activeRemoteHost.isEmpty()) {
                    openEmbeddedRustDeskInternal(activeRemoteHost, activeRemoteId, true);
                }
            }
        });
        b.setNeutralButton(tr("📋 Diagnose kopieren", "📋 Copy diagnostics"), new DialogInterface.OnClickListener() {
            @Override
            public void onClick(DialogInterface dialog, int which) {
                copyToClipboardSecure(tr("RMM Remote Diagnose", "RMM remote diagnostics"), reportText, false);
                Toast.makeText(MainActivity.this, tr("📋 Diagnosebericht in Zwischenablage kopiert!", "📋 Diagnostics report copied to the clipboard!"), Toast.LENGTH_LONG).show();
            }
        });
        b.setNegativeButton(tr("Schliessen", "Close"), null);
        b.show();
    }

    private void sendSpecialKeyToRemote(String code) {
        if ("RELOAD".equals(code)) {
            if (!activeRemoteHost.isEmpty()) {
                openEmbeddedRustDeskInternal(activeRemoteHost, activeRemoteId, true);
            }
            return;
        }
        if (remoteWebView == null) return;
        if ("FIT".equals(code)) {
            while (remoteWebView.zoomOut()) { /* reset to overview scale */ }
            injectRemoteViewportHelper();
            return;
        }

        remoteWebView.evaluateJavascript("window.crmmRemote&&window.crmmRemote.key(" + JSONObject.quote(code) + ");", null);
    }

    private void showSendTextToRemoteDialog() {
        AlertDialog.Builder b = new AlertDialog.Builder(this, android.R.style.Theme_DeviceDefault_Dialog_Alert);
        b.setTitle(tr("📋 Text / Befehl an " + (activeRemoteHost.isEmpty() ? "Remote-Host" : activeRemoteHost) + " senden", "📋 Send text / command to " + (activeRemoteHost.isEmpty() ? "remote host" : activeRemoteHost)));

        final EditText input = new EditText(this);
        input.setHint(tr("Befehl oder Passwort hier einfügen...", "Paste command or password here..."));
        input.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_MULTI_LINE | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        input.setMinLines(2);
        input.setMaxLines(6);
        int p = dp(16);
        input.setPadding(p, p, p, p);
        b.setView(input);

        b.setPositiveButton(tr("⌨️ Direkt tippen + Clipboard", "⌨️ Type directly + clipboard"), new DialogInterface.OnClickListener() {
            @Override
            public void onClick(DialogInterface dialog, int which) {
                String text = input.getText() != null ? input.getText().toString() : "";
                if (!text.isEmpty()) {
                    sendTextToRemote(text, true);
                }
            }
        });
        b.setNeutralButton(tr("📋 Nur Remote-Clipboard", "📋 Remote clipboard only"), new DialogInterface.OnClickListener() {
            @Override
            public void onClick(DialogInterface dialog, int which) {
                String text = input.getText() != null ? input.getText().toString() : "";
                if (!text.isEmpty()) {
                    sendTextToRemote(text, false);
                }
            }
        });
        b.setNegativeButton(tr("Abbrechen", "Cancel"), null);
        b.show();
    }

    private void sendTextToRemote(String text, boolean paste) {
        if (remoteWebView == null) return;
        // Function of remote-web/static/client.js
        remoteWebView.evaluateJavascript("window.crmmRemote&&window.crmmRemote.text(" + JSONObject.quote(text) + "," + paste + ");", null);
        Toast.makeText(this, tr(paste ? "Text in Remote-Zwischenablage übertragen & Ctrl+V gesendet" : "In Remote-Zwischenablage gesetzt (im Zielfenster einfügen)", paste ? "Text copied to the remote clipboard & Ctrl+V sent" : "Copied to the remote clipboard (paste it in the target window)"), Toast.LENGTH_SHORT).show();
    }

    private void toggleForcedLandscape() {
        forcedLandscape = !forcedLandscape;
        setRequestedOrientation(forcedLandscape
                ? ActivityInfo.SCREEN_ORIENTATION_SENSOR_LANDSCAPE
                : ActivityInfo.SCREEN_ORIENTATION_UNSPECIFIED);
        btnRemoteOrientToggle.setText(forcedLandscape ? "🔄 Auto" : tr("🔄 Quer", "🔄 Landscape"));
    }

    private void applyRemotePaneLayout() {
        boolean tablet = isTabletWidth();
        btnRemoteSplitToggle.setVisibility(tablet ? View.VISIBLE : View.GONE);
        btnRemoteSplitToggle.setText(remoteSplitMode ? "⛶ Voll" : "◫ Split");

        if (activeRemoteHost.isEmpty()) {
            remoteContainer.setVisibility(View.GONE);
            leftPane.setVisibility(View.VISIBLE);
            leftPane.setLayoutParams(new FrameLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
            remoteMinimizedPill.setVisibility(View.GONE);
            return;
        }

        if (remoteMinimized) {
            remoteContainer.setVisibility(View.GONE);
            leftPane.setVisibility(View.VISIBLE);
            leftPane.setLayoutParams(new FrameLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
            remoteMinimizedPill.setText(tr("🖥️ Aktiv: " + activeRemoteHost + " ▲", "🖥️ Active: " + activeRemoteHost + " ▲"));
            remoteMinimizedPill.setVisibility(View.VISIBLE);
            return;
        }

        remoteMinimizedPill.setVisibility(View.GONE);
        remoteContainer.setVisibility(View.VISIBLE);

        if (tablet && remoteSplitMode) {
            int totalW = rootFrame != null ? rootFrame.getWidth() : 0;
            if (totalW <= 0) {
                totalW = getResources().getDisplayMetrics().widthPixels;
            }
            int leftW = Math.round(totalW * 0.40f);
            int rightW = Math.max(dp(320), totalW - leftW);
            leftPane.setVisibility(View.VISIBLE);
            leftPane.setLayoutParams(new FrameLayout.LayoutParams(
                    leftW, ViewGroup.LayoutParams.MATCH_PARENT, Gravity.START));
            remoteContainer.setLayoutParams(new FrameLayout.LayoutParams(
                    rightW, ViewGroup.LayoutParams.MATCH_PARENT, Gravity.END));
        } else {
            leftPane.setVisibility(View.GONE);
            remoteContainer.setLayoutParams(new FrameLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        }
    }

    @Override
    public void onConfigurationChanged(Configuration newConfig) {
        super.onConfigurationChanged(newConfig);
        applyRemotePaneLayout();
        if (!activeRemoteHost.isEmpty() && !remoteMinimized) {
            final int seq = remoteSessionSeq;
            mainHandler.postDelayed(new Runnable() {
                @Override
                public void run() {
                    if (seq == remoteSessionSeq) injectRemoteViewportHelper();
                }
            }, 180L);
        }
    }

    private void spawnAndLoadRemoteAfterHolderMeasured(final int seq, final String url, final boolean clearHttpCache, final int attempt) {
        if (seq != remoteSessionSeq || activeRemoteHost.isEmpty() || remoteWebHolder == null) return;
        int hw = remoteWebHolder.getWidth();
        int hh = remoteWebHolder.getHeight();
        if ((hw >= 160 && hh >= 160) || attempt >= 28) {
            recreateFreshRemoteWebView(clearHttpCache);
            remoteWebHolder.requestLayout();
            waitForWebViewMeasuredAndLoad(seq, url, 0);
            return;
        }
        rootFrame.requestLayout();
        remoteContainer.requestLayout();
        mainHandler.postDelayed(new Runnable() {
            @Override
            public void run() {
                spawnAndLoadRemoteAfterHolderMeasured(seq, url, clearHttpCache, attempt + 1);
            }
        }, 25L);
    }

    private void waitForWebViewMeasuredAndLoad(final int seq, final String url, final int attempt) {
        if (seq != remoteSessionSeq || activeRemoteHost.isEmpty() || remoteWebView == null) return;
        int ww = remoteWebView.getWidth();
        int wh = remoteWebView.getHeight();
        if ((ww >= 160 && wh >= 160) || attempt >= 24) {
            CookieManager.getInstance().flush();
            appendRemoteDiagLog("START holder="
                    + remoteWebHolder.getWidth() + "x" + remoteWebHolder.getHeight()
                    + " wv=" + ww + "x" + wh);
            remoteWebView.loadUrl(url);
            return;
        }
        remoteWebHolder.requestLayout();
        mainHandler.postDelayed(new Runnable() {
            @Override
            public void run() {
                waitForWebViewMeasuredAndLoad(seq, url, attempt + 1);
            }
        }, 20L);
    }

    private String resolveCustomTabsBrowserPackage() {
        PackageManager pm = getPackageManager();
        if (pm == null) return null;
        String[] preferred = new String[] {
                "com.android.chrome",
                "com.brave.browser",
                "com.microsoft.emmx",
                "com.chrome.beta",
                "com.sec.android.app.sbrowser"
        };
        Intent serviceIntent = new Intent("android.support.customtabs.action.CustomTabsService");
        List<ResolveInfo> services = pm.queryIntentServices(serviceIntent, 0);
        if (services != null && !services.isEmpty()) {
            for (String pref : preferred) {
                for (ResolveInfo ri : services) {
                    if (ri != null && ri.serviceInfo != null && pref.equals(ri.serviceInfo.packageName)) {
                        return pref;
                    }
                }
            }
            ResolveInfo first = services.get(0);
            if (first != null && first.serviceInfo != null) {
                return first.serviceInfo.packageName;
            }
        }
        return null;
    }

    private Bundle makeCustomTabMenuItem(String label, String action, String host, String rdId, int reqCode) {
        Intent actIntent = new Intent(this, RemoteTabActionReceiver.class);
        actIntent.setAction(action);
        actIntent.putExtra(RemoteTabActionReceiver.EXTRA_HOST, host);
        actIntent.putExtra(RemoteTabActionReceiver.EXTRA_RD_ID, rdId);
        int flags = PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE;
        PendingIntent pi = PendingIntent.getBroadcast(this, reqCode, actIntent, flags);
        Bundle item = new Bundle();
        item.putString("android.support.customtabs.customaction.MENU_ITEM_TITLE", label);
        item.putParcelable("android.support.customtabs.customaction.PENDING_INTENT", pi);
        return item;
    }

    private void openEmbeddedRustDeskInternal(final String host, final String rdId) {
        openEmbeddedRustDeskInternal(host, rdId, false);
    }

    /**
     * Startet die vollstaendig in die App integrierte RustDesk-Web-Fernwartung (inkl. nativer Techniker-Leiste):
     *   1. Macht den direkten Full-Screen-FrameLayout-Overlay sichtbar, wartet bis remoteWebHolder volle Bildschirm-
     *      Pixelmasse hat (>= 160x160px) und erzeugt erst DANN ein fabrikneues WebView mit Chrome-Mobile-Viewport.
     *   2. Laedt /jobs.aspx?rdconnect=1&host=<HOST>&id=<DIGITS> direkt im integrierten remoteWebView, sodass die
     *      komplette Redirect- & Authelia-Kette greift.
     */
    private void openEmbeddedRustDeskInternal(final String host, final String rdId, final boolean clearCache) {
        if (rmtHostLower.isEmpty()) {
            launchNativeRustDeskWithCreds(host, rdId); // no web client installed
            return;
        }
        mainHandler.post(new Runnable() {
            @Override
            public void run() {
                String cleanHost = sanitizeHostName(host);
                if (cleanHost.isEmpty()) return;
                String cleanRdId = sanitizeRustDeskId(rdId);
                String digitsRdId = cleanRdId.replace(" ", "");
                final int seq = ++remoteSessionSeq;

                activeRemoteHost = cleanHost;
                activeRemoteId = digitsRdId;
                remoteMinimized = false;
                rmtAuthFallbackTried = false;
                rmtAuthRetryCount = 0;
                lastRemoteMainFrameHttpErr = 0;
                if (isTabletWidth()) {
                    remoteSplitMode = true;
                }
                synchronized (remoteDiagLogs) {
                    remoteDiagLogs.clear();
                }
                saveRecentRemoteSession(activeRemoteHost, activeRemoteId);

                String rmtCookies = CookieManager.getInstance().getCookie("https://" + rmtHostLower + "/");
                boolean hasRmtSessionCookie = (rmtCookies != null && rmtCookies.contains("authelia_session="));

                final String initialUrl;
                if (!hasRmtSessionCookie && !rmtHostLower.isEmpty()) {
                    // Proaktiver 2FA-Handoff (Web-Client auf eigener Domain):
                    // Oeffnet sofort dessen Startseite (-> 302 Anmeldung) ohne 401 auf /api-connect
                    // und startet nach erfolgreichem Login vollautomatisch /jobs.aspx?rdconnect=1!
                    awaitingRmtAutheliaLogin = true;
                    remoteTitleLabel.setText("🔐 2FA " + rmtHostLower);
                    if (remoteLoadingLabel != null) {
                        remoteLoadingLabel.setText(tr("🔐 Einmalige Authelia-2FA-Anmeldung für " + rmtHostLower + "...", "🔐 One-time Authelia 2FA login for " + rmtHostLower + "..."));
                        remoteLoadingLabel.setVisibility(View.VISIBLE);
                    }
                    appendRemoteDiagLog(tr("Kein authelia_session-Cookie fuer " + rmtHostLower + " -> starte 2FA-Login", "No authelia_session cookie for " + rmtHostLower + " -> starting 2FA login"));
                    Toast.makeText(MainActivity.this,
                            tr("🔐 Bitte einmalig 2FA für " + rmtHostLower + " bestätigen – "
                                    + activeRemoteHost + " verbindet danach automatisch!", "🔐 Please confirm 2FA for " + rmtHostLower + " once – "
                                    + activeRemoteHost + " then connects automatically!"),
                            Toast.LENGTH_LONG).show();
                    initialUrl = "https://" + rmtHostLower + "/";
                } else {
                    awaitingRmtAutheliaLogin = false;
                    remoteTitleLabel.setText("🟢 " + activeRemoteHost);
                    if (remoteLoadingLabel != null) {
                        remoteLoadingLabel.setText(tr("🔄 Verbinde " + activeRemoteHost, "🔄 Connecting " + activeRemoteHost) + (activeRemoteId.isEmpty() ? "..." : (" (" + activeRemoteId + ")...")));
                        remoteLoadingLabel.setVisibility(View.VISIBLE);
                    }
                    initialUrl = buildRdConnectUrl(activeRemoteHost, activeRemoteId);
                }

                applyRemotePaneLayout();
                rootFrame.requestLayout();
                remoteContainer.requestLayout();

                spawnAndLoadRemoteAfterHolderMeasured(seq, initialUrl, clearCache, 0);
            }
        });
    }

    private void launchInAppCustomTabRemote(String targetUrl, String cleanHost, String cleanRdId) {
        try {
            Intent ctIntent = new Intent(Intent.ACTION_VIEW, Uri.parse(targetUrl));
            Bundle sessionExtras = new Bundle();
            sessionExtras.putBinder("android.support.customtabs.extra.SESSION", null);
            ctIntent.putExtras(sessionExtras);

            int barColor = Color.parseColor("#0b1324");
            ctIntent.putExtra("android.support.customtabs.extra.TOOLBAR_COLOR", barColor);
            ctIntent.putExtra("android.support.customtabs.extra.SECONDARY_TOOLBAR_COLOR", barColor);
            ctIntent.putExtra("android.support.customtabs.extra.NAVIGATION_BAR_COLOR", Color.BLACK);
            ctIntent.putExtra("androidx.browser.customtabs.extra.COLOR_SCHEME", 2); // COLOR_SCHEME_DARK
            ctIntent.putExtra("android.support.customtabs.extra.ENABLE_URLBAR_HIDING", true);
            ctIntent.putExtra("android.support.customtabs.extra.TITLE_VISIBILITY", 1);
            ctIntent.putExtra("androidx.browser.customtabs.extra.SHARE_STATE", 2); // SHARE_STATE_OFF
            ctIntent.putExtra("android.support.customtabs.extra.SHARE_MENU_ITEM", false);
            ctIntent.putExtra("org.chromium.chrome.browser.customtabs.EXTRA_DISABLE_STAR_BUTTON", true);
            ctIntent.putExtra("org.chromium.chrome.browser.customtabs.EXTRA_DISABLE_DOWNLOAD_BUTTON", true);

            ArrayList<Bundle> menuItems = new ArrayList<Bundle>();
            menuItems.add(makeCustomTabMenuItem(
                    tr("🔑 RustDesk-Passwort kopieren (60s Schutz)", "🔑 Copy RustDesk password (cleared after 60s)"),
                    RemoteTabActionReceiver.ACTION_COPY_PWD, cleanHost, cleanRdId, 9101));
            menuItems.add(makeCustomTabMenuItem(
                    tr("🔄 Verbindung zu " + cleanHost + " neu anstossen", "🔄 Reconnect to " + cleanHost),
                    RemoteTabActionReceiver.ACTION_RECONNECT, cleanHost, cleanRdId, 9102));
            menuItems.add(makeCustomTabMenuItem(
                    tr("↗ In nativer RustDesk-App öffnen", "↗ Open in the RustDesk app"),
                    RemoteTabActionReceiver.ACTION_OPEN_NATIVE, cleanHost, cleanRdId, 9103));
            ctIntent.putParcelableArrayListExtra("android.support.customtabs.extra.MENU_ITEMS", menuItems);

            String pkg = resolveCustomTabsBrowserPackage();
            if (pkg != null && !pkg.isEmpty()) {
                ctIntent.setPackage(pkg);
            }
            startActivity(ctIntent);
        } catch (Exception ex) {
            openExternalUrl(targetUrl);
        }
    }

    private void minimizeEmbeddedRustDesk() {
        remoteMinimized = true;
        if (forcedLandscape) {
            forcedLandscape = false;
            setRequestedOrientation(ActivityInfo.SCREEN_ORIENTATION_UNSPECIFIED);
            btnRemoteOrientToggle.setText(tr("🔄 Quer", "🔄 Landscape"));
        }
        applyRemotePaneLayout();
    }

    private void restoreEmbeddedRustDesk() {
        if (activeRemoteHost.isEmpty()) return;
        remoteMinimized = false;
        applyRemotePaneLayout();
        mainHandler.postDelayed(new Runnable() {
            @Override
            public void run() {
                injectRemoteViewportHelper();
            }
        }, 180L);
    }

    private void closeEmbeddedRustDesk() {
        remoteSessionSeq++;
        activeRemoteHost = "";
        activeRemoteId = "";
        remoteMinimized = false;
        awaitingRmtAutheliaLogin = false;
        if (forcedLandscape) {
            forcedLandscape = false;
            setRequestedOrientation(ActivityInfo.SCREEN_ORIENTATION_UNSPECIFIED);
            btnRemoteOrientToggle.setText(tr("🔄 Quer", "🔄 Landscape"));
        }
        destroyRemoteWebView();
        applyRemotePaneLayout();
        notifyJsStateChanged();
    }

    private void saveRecentRemoteSession(String host, String rdId) {
        try {
            JSONArray cur = new JSONArray(prefs.getString(AppConfig.PREF_RECENT_REMOTES, "[]"));
            JSONArray next = new JSONArray();
            JSONObject entry = new JSONObject();
            entry.put("host", sanitizeHostName(host));
            entry.put("id", sanitizeRustDeskId(rdId));
            entry.put("ts", System.currentTimeMillis());
            next.put(entry);
            for (int i = 0; i < cur.length() && next.length() < 12; i++) {
                JSONObject o = cur.optJSONObject(i);
                if (o != null && !host.equalsIgnoreCase(o.optString("host", ""))) {
                    next.put(o);
                }
            }
            prefs.edit().putString(AppConfig.PREF_RECENT_REMOTES, next.toString()).apply();
        } catch (Exception ignored) {}
    }

    private void launchNativeRustDeskWithCreds(final String host, final String fallbackId) {
        final String cleanHost = sanitizeHostName(host);
        if (cleanHost.isEmpty()) return;
        Toast.makeText(this, tr("Lade einmalige RustDesk-Zugangsdaten für " + cleanHost + "...", "Loading one-time RustDesk credentials for " + cleanHost + "..."), Toast.LENGTH_SHORT).show();
        new Thread(new Runnable() {
            @Override
            public void run() {
                String rdId = sanitizeRustDeskId(fallbackId);
                String rdPwd = "";
                HttpURLConnection conn = null;
                try {
                    String cookie = CookieManager.getInstance().getCookie(AppConfig.BASE_URL);
                    URL u = new URL(AppConfig.BASE_URL + "/jobs.aspx?rdcreds=1&host=" + Uri.encode(cleanHost));
                    conn = (HttpURLConnection) u.openConnection();
                    conn.setConnectTimeout(8000);
                    conn.setReadTimeout(10000);
                    if (cookie != null) conn.setRequestProperty("Cookie", cookie);
                    if (conn.getResponseCode() == 200) {
                        try {
                            Map<String, List<String>> hdrs = conn.getHeaderFields();
                            if (hdrs != null) {
                                boolean savedSc = false;
                                for (Map.Entry<String, List<String>> entry : hdrs.entrySet()) {
                                    if (entry.getKey() != null && "Set-Cookie".equalsIgnoreCase(entry.getKey()) && entry.getValue() != null) {
                                        for (String sc : entry.getValue()) {
                                            if (sc != null && sc.toLowerCase(Locale.ROOT).startsWith("authelia_session=")) {
                                                CookieManager.getInstance().setCookie(AppConfig.BASE_URL, sc);
                                                savedSc = true;
                                            }
                                        }
                                    }
                                }
                                if (savedSc) CookieManager.getInstance().flush();
                            }
                        } catch (Exception ignored) {}
                        BufferedReader br = new BufferedReader(new InputStreamReader(conn.getInputStream(), StandardCharsets.UTF_8));
                        StringBuilder sb = new StringBuilder();
                        String line;
                        while ((line = br.readLine()) != null) sb.append(line);
                        br.close();
                        JSONObject j = new JSONObject(sb.toString());
                        String fetchedId = sanitizeRustDeskId(j.optString("rustdeskId", ""));
                        if (!fetchedId.isEmpty()) rdId = fetchedId;
                        rdPwd = j.optString("rustdeskPwd", "").trim();
                    }
                } catch (Exception ignored) {
                } finally {
                    if (conn != null) try { conn.disconnect(); } catch (Exception ignored) {}
                }

                final String finalId = rdId.replace(" ", "");
                final String finalPwd = rdPwd;
                mainHandler.post(new Runnable() {
                    @Override
                    public void run() {
                        if (finalId.isEmpty()) {
                            Toast.makeText(MainActivity.this, tr("Keine gültige RustDesk-ID für " + cleanHost + " hinterlegt.", "No valid RustDesk ID stored for " + cleanHost + "."), Toast.LENGTH_LONG).show();
                            return;
                        }
                        if (!finalPwd.isEmpty()) {
                            copyToClipboardSecure(tr("RustDesk Passwort", "RustDesk password"), finalPwd, true);
                            Toast.makeText(MainActivity.this, tr("🔑 Passwort geschützt kopiert (wird in 60s gelöscht) – öffne RustDesk (" + finalId + ")", "🔑 Password copied (cleared after 60s) – opening RustDesk (" + finalId + ")"), Toast.LENGTH_LONG).show();
                        }
                        try {
                            Intent i = new Intent(Intent.ACTION_VIEW, Uri.parse("rustdesk://connection/new/" + finalId));
                            startActivity(i);
                        } catch (Exception e1) {
                            try {
                                Intent i2 = new Intent(Intent.ACTION_VIEW, Uri.parse("rustdesk://" + finalId));
                                startActivity(i2);
                            } catch (Exception e2) {
                                Toast.makeText(MainActivity.this, tr("RustDesk-App nicht installiert. Bitte aus dem Store oder von rustdesk.com installieren.", "RustDesk app not installed. Please install it from the store or from rustdesk.com."), Toast.LENGTH_LONG).show();
                            }
                        }
                    }
                });
            }
        }).start();
    }

    // ---------------- AUTHELIA 2FA VERIFICATION & MOBILE UI BOOT ----------------
    private interface WhoAmICallback {
        void onResult(boolean authenticated, String username);
    }

    private void verifyAutheliaAndBoot() {
        checkWhoAmIAsync(new WhoAmICallback() {
            @Override
            public void onResult(boolean authenticated, String username) {
                if (authenticated) {
                    inAutheliaLoginFlow = false;
                    autheliaBanner.setVisibility(View.GONE);
                    loadMobileCockpitUi();
                } else {
                    startAutheliaLoginFlow();
                }
            }
        });
    }

    private void startAutheliaLoginFlow() {
        inAutheliaLoginFlow = true;
        mobileCockpitLoaded = false;
        autheliaBanner.setVisibility(View.VISIBLE);
        backToMobilePill.setVisibility(View.GONE);
        appWebView.loadUrl(AppConfig.BASE_URL + "/result.html");
    }

    private void checkWhoAmIAsync(final WhoAmICallback cb) {
        final String cookie = CookieManager.getInstance().getCookie(AppConfig.BASE_URL);
        if (cookie == null || cookie.trim().isEmpty()) {
            mainHandler.post(new Runnable() {
                @Override
                public void run() {
                    cb.onResult(false, "");
                }
            });
            return;
        }
        new Thread(new Runnable() {
            @Override
            public void run() {
                boolean ok = false;
                String user = "";
                HttpURLConnection conn = null;
                try {
                    URL url = new URL(AppConfig.BASE_URL + "/jobs.aspx?whoami=1");
                    conn = (HttpURLConnection) url.openConnection();
                    conn.setInstanceFollowRedirects(false);
                    conn.setConnectTimeout(8000);
                    conn.setReadTimeout(10000);
                    conn.setRequestProperty("Cookie", cookie);
                    conn.setRequestProperty("Accept", "application/json");
                    if (conn.getResponseCode() == 200) {
                        try {
                            Map<String, List<String>> hdrs = conn.getHeaderFields();
                            if (hdrs != null) {
                                boolean savedSc = false;
                                for (Map.Entry<String, List<String>> entry : hdrs.entrySet()) {
                                    if (entry.getKey() != null && "Set-Cookie".equalsIgnoreCase(entry.getKey()) && entry.getValue() != null) {
                                        for (String sc : entry.getValue()) {
                                            if (sc != null && sc.toLowerCase(Locale.ROOT).startsWith("authelia_session=")) {
                                                CookieManager.getInstance().setCookie(AppConfig.BASE_URL, sc);
                                                savedSc = true;
                                            }
                                        }
                                    }
                                }
                                if (savedSc) CookieManager.getInstance().flush();
                            }
                        } catch (Exception ignored) {}
                        BufferedReader br = new BufferedReader(new InputStreamReader(conn.getInputStream(), StandardCharsets.UTF_8));
                        StringBuilder sb = new StringBuilder();
                        String line;
                        while ((line = br.readLine()) != null) sb.append(line);
                        br.close();
                        String raw = sb.toString().trim();
                        if (raw.startsWith("{")) {
                            JSONObject j = new JSONObject(raw);
                            ok = j.optBoolean("authenticated", false);
                            user = j.optString("username", "");
                        }
                    }
                } catch (Exception ignored) {
                } finally {
                    if (conn != null) try { conn.disconnect(); } catch (Exception ignored) {}
                }
                final boolean fOk = ok;
                final String fUser = user;
                mainHandler.post(new Runnable() {
                    @Override
                    public void run() {
                        cb.onResult(fOk, fUser);
                    }
                });
            }
        }).start();
    }

    private String tr(String de, String en) {
        return Lang.tr(this, de, en);
    }

    private String readAsset(String name) throws java.io.IOException {
        StringBuilder sb = new StringBuilder();
        try (BufferedReader br = new BufferedReader(new InputStreamReader(getAssets().open(name), StandardCharsets.UTF_8))) {
            String line;
            while ((line = br.readLine()) != null) sb.append(line).append('\n');
        }
        return sb.toString();
    }

    private String readMobileHtmlAsset() {
        if (cachedMobileHtml != null) return cachedMobileHtml;
        try {
            boolean german = Lang.german(this);
            cachedMobileHtml = readAsset("mobile_app.html")
                    .replace("__APP_LANG__", german ? "de" : "en")
                    .replace("/*__APP_EN__*/", german ? "" : readAsset("mobile_app_en.js"));
            return cachedMobileHtml;
        } catch (Exception e) {
            return "<html><body style='background:#0b1120;color:#fff;font-family:sans-serif;padding:24px;'>"
                    + tr("Fehler beim Laden der App-Oberfläche.", "The app page could not be loaded.") + "</body></html>";
        }
    }

    private void refreshPikettReadOnlyTokenAsync(final Runnable onCompleteUi) {
        final String cookie = CookieManager.getInstance().getCookie(AppConfig.BASE_URL);
        if (cookie == null || cookie.trim().isEmpty()) {
            if (onCompleteUi != null) mainHandler.post(onCompleteUi);
            return;
        }
        new Thread(new Runnable() {
            @Override
            public void run() {
                HttpURLConnection conn = null;
                try {
                    URL url = new URL(AppConfig.BASE_URL + "/register.aspx?pikett_token=1");
                    conn = (HttpURLConnection) url.openConnection();
                    conn.setInstanceFollowRedirects(false);
                    conn.setConnectTimeout(8000);
                    conn.setReadTimeout(10000);
                    conn.setRequestProperty("Cookie", cookie);
                    conn.setRequestProperty("Accept", "application/json");
                    if (conn.getResponseCode() == 200) {
                        BufferedReader br = new BufferedReader(new InputStreamReader(conn.getInputStream(), StandardCharsets.UTF_8));
                        StringBuilder sb = new StringBuilder();
                        String line;
                        while ((line = br.readLine()) != null) sb.append(line);
                        br.close();
                        JSONObject j = new JSONObject(sb.toString().trim());
                        String tok = j.optString("pikettToken", "").trim();
                        if (!tok.isEmpty()) {
                            prefs.edit().putString(AppConfig.PREF_PIKETT_TOKEN, tok).apply();
                        }
                    }
                } catch (Exception ignored) {
                } finally {
                    if (conn != null) try { conn.disconnect(); } catch (Exception ignored) {}
                }
                if (onCompleteUi != null) {
                    mainHandler.post(onCompleteUi);
                }
            }
        }).start();
    }

    private void loadMobileCockpitUi() {
        inFullWebDashboardMode = false;
        inAutheliaLoginFlow = false;
        mobileCockpitLoaded = true;
        autheliaBanner.setVisibility(View.GONE);
        backToMobilePill.setVisibility(View.GONE);
        refreshPikettReadOnlyTokenAsync(null);
        String html = readMobileHtmlAsset();
        appWebView.loadDataWithBaseURL(AppConfig.BASE_URL + "/", html, "text/html", "UTF-8", AppConfig.BASE_URL + "/");
        mainHandler.postDelayed(new Runnable() {
            @Override
            public void run() {
                dispatchPendingDeepLinkToJs();
            }
        }, 650);
    }

    private void dispatchPendingDeepLinkToJs() {
        if (!mobileCockpitLoaded) return;
        if (pendingDeepLinkTab.isEmpty() && pendingDeepLinkHost.isEmpty()) return;
        final String tab = pendingDeepLinkTab;
        final String host = pendingDeepLinkHost;
        pendingDeepLinkTab = "";
        pendingDeepLinkHost = "";
        String js = "if(window.onNativeDeepLink){window.onNativeDeepLink("
                + JSONObject.quote(tab) + "," + JSONObject.quote(host) + ");}";
        appWebView.evaluateJavascript(js, null);
    }

    private void notifyJsStateChanged() {
        if (!mobileCockpitLoaded) return;
        appWebView.evaluateJavascript("if(window.onNativeStateChanged){window.onNativeStateChanged();}", null);
    }

    private void startAuthenticatedSystemDownload(String url) {
        if (url == null || !url.startsWith(AppConfig.BASE_URL + "/")) {
            return;
        }
        try {
            CookieManager.getInstance().flush();
            String cookie = CookieManager.getInstance().getCookie(url);
            if (cookie != null && cookie.contains("authelia_session=")) {
                DownloadManager dm = (DownloadManager) getSystemService(Context.DOWNLOAD_SERVICE);
                if (dm != null) {
                    Uri uri = Uri.parse(url);
                    boolean isApk = url.contains("android_apk=1");
                    String prefix = "crmm";
                    String fileName;
                    if (isApk) {
                        fileName = prefix + ".apk";
                    } else {
                        String spkParam = uri.getQueryParameter("syno_spk");
                        String skParam = uri.getQueryParameter("siteKey");
                        boolean isDsm6 = spkParam != null && (spkParam.toLowerCase(Locale.ROOT).contains("6") || spkParam.toLowerCase(Locale.ROOT).contains("5"));
                        String suffix = isDsm6 ? "dsm5-6" : "dsm7";
                        String cleanSk = (skParam != null && !skParam.trim().isEmpty())
                                ? ("-" + skParam.trim().replaceAll("[^A-Za-z0-9._\\-]", "_"))
                                : "";
                        fileName = prefix + "-" + suffix + cleanSk + ".spk";
                    }

                    DownloadManager.Request req = new DownloadManager.Request(uri);
                    req.addRequestHeader("Cookie", cookie);
                    if (appWebView != null && appWebView.getSettings() != null) {
                        String ua = appWebView.getSettings().getUserAgentString();
                        if (ua != null && !ua.isEmpty()) {
                            req.addRequestHeader("User-Agent", ua);
                        }
                    }
                    req.setTitle(fileName);
                    req.setDescription(tr(isApk ? "RMM Android-App Update wird heruntergeladen..." : "Synology SPK-Paket wird heruntergeladen...", isApk ? "Downloading RMM Android app update..." : "Downloading Synology SPK package..."));
                    req.setMimeType(isApk ? "application/vnd.android.package-archive" : "application/octet-stream");
                    req.setNotificationVisibility(DownloadManager.Request.VISIBILITY_VISIBLE_NOTIFY_COMPLETED);
                    req.setDestinationInExternalPublicDir(Environment.DIRECTORY_DOWNLOADS, fileName);
                    dm.enqueue(req);
                    Toast.makeText(this, tr("\uD83D\uDCE5 Download gestartet (" + fileName + ") \u2014 oben in den Benachrichtigungen antippen!", "\uD83D\uDCE5 Download started (" + fileName + ") \u2014 tap it in the notifications!"), Toast.LENGTH_LONG).show();
                    return;
                }
            }
        } catch (Exception ignored) {
        }
        openExternalUrl(url);
    }

    private void openExternalUrl(String url) {
        if (url == null || url.isEmpty()) return;
        Uri u = Uri.parse(url);
        String scheme = u.getScheme() != null ? u.getScheme().toLowerCase(Locale.ROOT) : "";
        // Nur sichere https:// und rustdesk:// Schemata nach aussen erlauben (sperrt intent://, file://, javascript:)
        if (!"https".equals(scheme) && !"rustdesk".equals(scheme)) {
            return;
        }
        try {
            Intent i = new Intent(Intent.ACTION_VIEW, u);
            startActivity(i);
        } catch (Exception e) {
            Toast.makeText(this, tr("Kein passendes Programm zum Öffnen gefunden.", "No suitable app found to open this."), Toast.LENGTH_SHORT).show();
        }
    }

    private void reauthenticateWithoutClearingPikett() {
        closeEmbeddedRustDesk();
        unlockScreen();
        CookieManager.getInstance().flush();
        startAutheliaLoginFlow();
    }

    private void clearCookiesAndRestartLogin() {
        prefs.edit().remove(AppConfig.PREF_PIKETT_TOKEN).apply();
        startOrStopPikettService(false);
        closeEmbeddedRustDesk();
        unlockScreen();
        CookieManager cm = CookieManager.getInstance();
        cm.removeAllCookies(new ValueCallback<Boolean>() {
            @Override
            public void onReceiveValue(Boolean value) {
                CookieManager.getInstance().flush();
                startAutheliaLoginFlow();
            }
        });
    }

    // ---------------- BIOMETRIC LOCK ENGINE ----------------
    private boolean isDeviceSecureAvailable() {
        KeyguardManager km = (KeyguardManager) getSystemService(Context.KEYGUARD_SERVICE);
        return km != null && km.isDeviceSecure();
    }

    private boolean isBiometricLockActive() {
        return prefs.getBoolean(AppConfig.PREF_BIOMETRIC_ENABLED, false) && isDeviceSecureAvailable();
    }

    private void engageBiometricLock() {
        if (inAutheliaLoginFlow || !isDeviceSecureAvailable()) return;
        isLocked = true;
        lockOverlay.setVisibility(View.VISIBLE);
        applyWindowSecurityFlags();
        mainHandler.postDelayed(new Runnable() {
            @Override
            public void run() {
                if (isLocked) promptBiometricUnlock();
            }
        }, 180);
    }

    private void unlockScreen() {
        isLocked = false;
        lastPauseTimestamp = 0L;
        if (biometricCancel != null) {
            try { biometricCancel.cancel(); } catch (Exception ignored) {}
            biometricCancel = null;
        }
        lockOverlay.setVisibility(View.GONE);
        applyWindowSecurityFlags();
    }

    private void promptBiometricUnlock() {
        if (!isLocked) return;
        if (!isDeviceSecureAvailable()) {
            unlockScreen();
            return;
        }

        try {
            BiometricPrompt.Builder builder = new BiometricPrompt.Builder(this)
                    .setTitle(tr(AppConfig.APP_NAME + " entsperren", "Unlock " + AppConfig.APP_NAME))
                    .setSubtitle(tr("Authelia-2FA Administrationszugang bestätigen", "Confirm Authelia 2FA administration access"));

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                builder.setAllowedAuthenticators(
                        BiometricManager.Authenticators.BIOMETRIC_STRONG
                                | BiometricManager.Authenticators.BIOMETRIC_WEAK
                                | BiometricManager.Authenticators.DEVICE_CREDENTIAL
                );
            } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                builder.setDeviceCredentialAllowed(true);
            } else {
                builder.setNegativeButton(tr("Geräte-PIN", "Device PIN"), getMainExecutor(), new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface dialog, int which) {
                        launchLegacyDeviceCredentialConfirm();
                    }
                });
            }

            BiometricPrompt prompt = builder.build();
            biometricCancel = new CancellationSignal();
            prompt.authenticate(biometricCancel, getMainExecutor(), new BiometricPrompt.AuthenticationCallback() {
                @Override
                public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult result) {
                    unlockScreen();
                }

                @Override
                public void onAuthenticationError(int errorCode, CharSequence errString) {
                    if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q && errorCode == BiometricPrompt.BIOMETRIC_ERROR_NO_BIOMETRICS) {
                        launchLegacyDeviceCredentialConfirm();
                    }
                }
            });
        } catch (Exception e) {
            launchLegacyDeviceCredentialConfirm();
        }
    }

    @SuppressWarnings("deprecation")
    private void launchLegacyDeviceCredentialConfirm() {
        KeyguardManager km = (KeyguardManager) getSystemService(Context.KEYGUARD_SERVICE);
        if (km == null || !km.isDeviceSecure()) {
            unlockScreen();
            return;
        }
        Intent credIntent = km.createConfirmDeviceCredentialIntent(
                tr(AppConfig.APP_NAME + " entsperren", "Unlock " + AppConfig.APP_NAME),
                tr("Bitte Geräte-PIN oder Muster bestätigen", "Please confirm device PIN or pattern"));
        if (credIntent != null) {
            startActivityForResult(credIntent, REQ_CONFIRM_CRED);
        } else {
            unlockScreen();
        }
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_CONFIRM_CRED && resultCode == RESULT_OK) {
            unlockScreen();
        }
    }

    // ---------------- PIKETT FOREGROUND SERVICE CONTROL ----------------
    private void startOrStopPikettService(boolean enable) {
        SharedPreferences.Editor ed = prefs.edit().putBoolean(AppConfig.PREF_PIKETT_ENABLED, enable);
        if (enable) {
            ed.putLong(AppConfig.PREF_PIKETT_STARTED_MS, System.currentTimeMillis());
        }
        ed.apply();

        if (enable) {
            if (Build.VERSION.SDK_INT >= 33) {
                if (checkSelfPermission("android.permission.POST_NOTIFICATIONS") != PackageManager.PERMISSION_GRANTED) {
                    requestPermissions(new String[]{"android.permission.POST_NOTIFICATIONS"}, REQ_POST_NOTIF);
                }
            }
            CookieManager.getInstance().flush();
            refreshPikettReadOnlyTokenAsync(new Runnable() {
                @Override
                public void run() {
                    if (!prefs.getBoolean(AppConfig.PREF_PIKETT_ENABLED, false)) return;
                    Intent pollNow = new Intent(MainActivity.this, PikettMonitorService.class);
                    pollNow.setAction(PikettMonitorService.ACTION_POLL_NOW);
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                        startForegroundService(pollNow);
                    } else {
                        startService(pollNow);
                    }
                }
            });
            Intent svc = new Intent(this, PikettMonitorService.class);
            svc.setAction(PikettMonitorService.ACTION_START_PIKETT);
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                startForegroundService(svc);
            } else {
                startService(svc);
            }
        } else {
            Intent svc = new Intent(this, PikettMonitorService.class);
            svc.setAction(PikettMonitorService.ACTION_STOP_PIKETT);
            startService(svc);
        }
        notifyJsStateChanged();
    }

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        if (requestCode == REQ_POST_NOTIF && prefs.getBoolean(AppConfig.PREF_PIKETT_ENABLED, false)) {
            Intent svc = new Intent(this, PikettMonitorService.class);
            svc.setAction(PikettMonitorService.ACTION_POLL_NOW);
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                startForegroundService(svc);
            } else {
                startService(svc);
            }
        }
    }

    // ---------------- LIFECYCLE & BACK NAVIGATION ----------------
    @Override
    protected void onPause() {
        super.onPause();
        lastPauseTimestamp = System.currentTimeMillis();
        CookieManager.getInstance().flush();
    }

    @Override
    protected void onResume() {
        super.onResume();
        if (!inAutheliaLoginFlow && isBiometricLockActive() && lastPauseTimestamp > 0L) {
            long elapsed = System.currentTimeMillis() - lastPauseTimestamp;
            // Waehrend des einmaligen 2FA-Logins am Web-Client (Wechsel in Authenticator-App fuer TOTP-Code!)
            // 3 Minuten Toleranz gewaehren statt 45s
            long effectiveTimeout = awaitingRmtAutheliaLogin ? 180000L : LOCK_TIMEOUT_MS;
            if (elapsed >= effectiveTimeout && !isLocked) {
                engageBiometricLock();
            }
        }
        notifyJsStateChanged();
    }

    @Override
    protected void onDestroy() {
        mainHandler.removeCallbacks(clearSensitiveClipboardTask);
        destroyRemoteWebView();
        if (appWebView != null) {
            try {
                appWebView.stopLoading();
                appWebView.destroy();
            } catch (Exception ignored) {}
            appWebView = null;
        }
        super.onDestroy();
    }

    @Override
    @SuppressWarnings("deprecation")
    public void onBackPressed() {
        if (isLocked) {
            moveTaskToBack(true);
            return;
        }
        if (!activeRemoteHost.isEmpty() && !remoteMinimized && (!isTabletWidth() || !remoteSplitMode)) {
            minimizeEmbeddedRustDesk();
            return;
        }
        if (inFullWebDashboardMode) {
            if (appWebView.canGoBack()) {
                appWebView.goBack();
            } else {
                inFullWebDashboardMode = false;
                backToMobilePill.setVisibility(View.GONE);
                loadMobileCockpitUi();
            }
            return;
        }
        if (mobileCockpitLoaded) {
            appWebView.evaluateJavascript(
                    "(function(){return window.handleAndroidBack ? window.handleAndroidBack() : false;})()",
                    new ValueCallback<String>() {
                        @Override
                        public void onReceiveValue(String value) {
                            if (!"true".equals(value)) {
                                moveTaskToBack(true);
                            }
                        }
                    });
            return;
        }
        if (appWebView.canGoBack()) {
            appWebView.goBack();
            return;
        }
        super.onBackPressed();
    }

    // ---------------- ORIGIN-GUARDED JAVASCRIPT BRIDGE ----------------
    public final class RmmBridge {
        @JavascriptInterface
        public String getAppInfoJson() {
            final AtomicReference<String> ref = new AtomicReference<String>("{}");
            final CountDownLatch latch = new CountDownLatch(1);
            mainHandler.post(new Runnable() {
                @Override
                public void run() {
                    try {
                        if (isTrustedBridgeOriginOnUiThread()) {
                            JSONObject o = new JSONObject();
                            o.put("packageId", AppConfig.PACKAGE_ID);
                            o.put("tenantKey", AppConfig.TENANT_KEY);
                            o.put("appName", AppConfig.APP_NAME);
                            o.put("shortName", AppConfig.SHORT_NAME);
                            o.put("baseUrl", AppConfig.BASE_URL);
                            o.put("rmtUrl", AppConfig.RMT_URL);
                            o.put("accentHex", AppConfig.ACCENT_HEX);
                            o.put("accent2Hex", AppConfig.ACCENT2_HEX);
                            o.put("bgHex", AppConfig.BG_HEX);
                            o.put("versionName", AppConfig.VERSION_NAME);
                            o.put("versionCode", AppConfig.VERSION_CODE);
                            o.put("pikettEnabled", prefs.getBoolean(AppConfig.PREF_PIKETT_ENABLED, false));
                            o.put("biometricEnabled", prefs.getBoolean(AppConfig.PREF_BIOMETRIC_ENABLED, false));
                            o.put("biometricAvailable", isDeviceSecureAvailable());
                            o.put("screenSecurityEnabled", prefs.getBoolean(AppConfig.PREF_SCREEN_SECURITY, true));
                            o.put("activeRemoteHost", activeRemoteHost);
                            o.put("activeRemoteId", activeRemoteId);
                            o.put("isTablet", isTabletWidth());
                            o.put("recentRemotes", new JSONArray(prefs.getString(AppConfig.PREF_RECENT_REMOTES, "[]")));
                            ref.set(o.toString());
                        }
                    } catch (Exception ignored) {
                    } finally {
                        latch.countDown();
                    }
                }
            });
            try {
                latch.await(1500, TimeUnit.MILLISECONDS);
            } catch (InterruptedException ignored) {}
            return ref.get();
        }

        @JavascriptInterface
        public void setLanguage(final String lang) {
            mainHandler.post(new Runnable() {
                @Override
                public void run() {
                    if (!isTrustedBridgeOriginOnUiThread()) return;
                    prefs.edit().putString(AppConfig.PREF_LANGUAGE, "de".equals(lang) ? "de" : "en").apply();
                    recreate();   // builds the native buttons and the page again in the new language
                }
            });
        }

        @JavascriptInterface
        public void setPikettEnabled(final boolean enabled) {
            mainHandler.post(new Runnable() {
                @Override
                public void run() {
                    if (!isTrustedBridgeOriginOnUiThread()) return;
                    startOrStopPikettService(enabled);
                    Toast.makeText(MainActivity.this,
                            tr(enabled ? "🔔 24/7 Pikett-Modus aktiviert (dauerhaft aktiv)" : "🔕 Pikett-Modus beendet", enabled ? "🔔 24/7 on-call mode enabled (stays active)" : "🔕 On-call mode ended"),
                            Toast.LENGTH_SHORT).show();
                }
            });
        }

        @JavascriptInterface
        public void setBiometricEnabled(final boolean enabled) {
            mainHandler.post(new Runnable() {
                @Override
                public void run() {
                    if (!isTrustedBridgeOriginOnUiThread()) return;
                    if (enabled && !isDeviceSecureAvailable()) {
                        Toast.makeText(MainActivity.this, tr("Bitte zuerst Fingerabdruck oder Geräte-PIN in Android aktivieren.", "Please set up a fingerprint or device PIN in Android first."), Toast.LENGTH_LONG).show();
                        return;
                    }
                    prefs.edit().putBoolean(AppConfig.PREF_BIOMETRIC_ENABLED, enabled).apply();
                    notifyJsStateChanged();
                    Toast.makeText(MainActivity.this,
                            tr(enabled ? "🔒 Biometrie-Sperre aktiviert" : "🔓 Biometrie-Sperre deaktiviert", enabled ? "🔒 Biometric lock enabled" : "🔓 Biometric lock disabled"),
                            Toast.LENGTH_SHORT).show();
                }
            });
        }

        @JavascriptInterface
        public void setScreenSecurityEnabled(final boolean enabled) {
            mainHandler.post(new Runnable() {
                @Override
                public void run() {
                    if (!isTrustedBridgeOriginOnUiThread()) return;
                    prefs.edit().putBoolean(AppConfig.PREF_SCREEN_SECURITY, enabled).apply();
                    applyWindowSecurityFlags();
                    notifyJsStateChanged();
                    Toast.makeText(MainActivity.this,
                            tr(enabled ? "🛡️ Screenshot- & Vorschau-Schutz aktiviert" : "📸 Screenshots vorübergehend erlaubt", enabled ? "🛡️ Screenshot & preview protection enabled" : "📸 Screenshots temporarily allowed"),
                            Toast.LENGTH_SHORT).show();
                }
            });
        }

        @JavascriptInterface
        public void lockAppNow() {
            mainHandler.post(new Runnable() {
                @Override
                public void run() {
                    if (!isTrustedBridgeOriginOnUiThread()) return;
                    if (!isDeviceSecureAvailable()) {
                        Toast.makeText(MainActivity.this, tr("Keine Geräte-Sperre in Android eingerichtet.", "No device lock set up in Android."), Toast.LENGTH_SHORT).show();
                        return;
                    }
                    engageBiometricLock();
                }
            });
        }

        @JavascriptInterface
        public void openEmbeddedRustDesk(final String host, final String rdId) {
            mainHandler.post(new Runnable() {
                @Override
                public void run() {
                    if (!isTrustedBridgeOriginOnUiThread()) return;
                    openEmbeddedRustDeskInternal(host, rdId);
                }
            });
        }

        @JavascriptInterface
        public void restoreActiveRustDesk() {
            mainHandler.post(new Runnable() {
                @Override
                public void run() {
                    if (!isTrustedBridgeOriginOnUiThread()) return;
                    restoreEmbeddedRustDesk();
                }
            });
        }

        @JavascriptInterface
        public void disconnectActiveRustDesk() {
            mainHandler.post(new Runnable() {
                @Override
                public void run() {
                    if (!isTrustedBridgeOriginOnUiThread()) return;
                    closeEmbeddedRustDesk();
                }
            });
        }

        @JavascriptInterface
        public void openNativeRustDesk(final String host, final String rdId) {
            mainHandler.post(new Runnable() {
                @Override
                public void run() {
                    if (!isTrustedBridgeOriginOnUiThread()) return;
                    launchNativeRustDeskWithCreds(host, rdId);
                }
            });
        }

        @JavascriptInterface
        public void openFullWebDashboard() {
            mainHandler.post(new Runnable() {
                @Override
                public void run() {
                    if (!isTrustedBridgeOriginOnUiThread()) return;
                    inFullWebDashboardMode = true;
                    mobileCockpitLoaded = false;
                    backToMobilePill.setVisibility(View.VISIBLE);
                    appWebView.loadUrl(AppConfig.BASE_URL + "/result.html");
                }
            });
        }

        @JavascriptInterface
        public void openExternalDownload(final String url) {
            mainHandler.post(new Runnable() {
                @Override
                public void run() {
                    if (!isTrustedBridgeOriginOnUiThread()) return;
                    // Nur Downloads vom eigenen RMM-Server ueber die Bridge erlauben!
                    if (url != null && url.startsWith(AppConfig.BASE_URL + "/")) {
                        startAuthenticatedSystemDownload(url);
                    }
                }
            });
        }

        @JavascriptInterface
        public void reauthenticateAuthelia() {
            mainHandler.post(new Runnable() {
                @Override
                public void run() {
                    if (!isTrustedBridgeOriginOnUiThread()) return;
                    reauthenticateWithoutClearingPikett();
                }
            });
        }

        @JavascriptInterface
        public void logoutAuthelia() {
            mainHandler.post(new Runnable() {
                @Override
                public void run() {
                    if (!isTrustedBridgeOriginOnUiThread()) return;
                    clearCookiesAndRestartLogin();
                }
            });
        }

        @JavascriptInterface
        public void copyText(final String label, final String text) {
            mainHandler.post(new Runnable() {
                @Override
                public void run() {
                    if (!isTrustedBridgeOriginOnUiThread()) return;
                    copyToClipboardSecure(label != null ? label : "RMM", text != null ? text : "", true);
                    Toast.makeText(MainActivity.this, tr("📋 Kopiert (wird in 60s gelöscht)", "📋 Copied (cleared after 60s)"), Toast.LENGTH_SHORT).show();
                }
            });
        }

        @JavascriptInterface
        public void hapticTick() {
            mainHandler.post(new Runnable() {
                @Override
                public void run() {
                    if (!isTrustedBridgeOriginOnUiThread()) return;
                    try {
                        Vibrator vib = (Vibrator) getSystemService(Context.VIBRATOR_SERVICE);
                        if (vib != null && vib.hasVibrator()) {
                            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                                vib.vibrate(VibrationEffect.createOneShot(18, VibrationEffect.DEFAULT_AMPLITUDE));
                            } else {
                                vib.vibrate(18);
                            }
                        }
                    } catch (Exception ignored) {}
                }
            });
        }
    }
}
