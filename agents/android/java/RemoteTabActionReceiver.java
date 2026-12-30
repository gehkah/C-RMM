package __APP_PACKAGE__;

import android.content.BroadcastReceiver;
import android.content.ClipData;
import android.content.ClipDescription;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.os.PersistableBundle;
import android.webkit.CookieManager;
import android.widget.Toast;

import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.Locale;

/**
 * Interner (android:exported="false") Action-Handler fuer die Techniker-Menuepunkte
 * innerhalb des eingebetteten Chrome Custom Tabs (RustDesk Web).
 */
public class RemoteTabActionReceiver extends BroadcastReceiver {
    public static final String ACTION_COPY_PWD = "__APP_PACKAGE__. REMOTE_TAB_COPY_PWD".replace(" ", "");
    public static final String ACTION_RECONNECT = "__APP_PACKAGE__.REMOTE_TAB_RECONNECT";
    public static final String ACTION_OPEN_NATIVE = "__APP_PACKAGE__.REMOTE_TAB_OPEN_NATIVE";

    public static final String EXTRA_HOST = "extra_host";
    public static final String EXTRA_RD_ID = "extra_rd_id";

    private static final Handler MAIN_HANDLER = new Handler(Looper.getMainLooper());

    private static String sanitizeHost(String raw) {
        if (raw == null) return "";
        String s = raw.trim().toUpperCase(Locale.ROOT);
        return s.matches("^[A-Z0-9][A-Z0-9\\-_\\.]{0,62}$") ? s : "";
    }

    private static String sanitizeRdId(String raw) {
        if (raw == null) return "";
        String s = raw.trim().replaceAll("\\s+", " ");
        String digits = s.replace(" ", "");
        return (digits.length() >= 6 && digits.length() <= 15 && digits.matches("^[0-9]+$")) ? s : "";
    }

    @Override
    public void onReceive(final Context context, Intent intent) {
        if (context == null || intent == null) return;
        final String action = intent.getAction();
        final String host = sanitizeHost(intent.getStringExtra(EXTRA_HOST));
        final String fallbackId = sanitizeRdId(intent.getStringExtra(EXTRA_RD_ID));
        if (action == null || host.isEmpty()) return;

        final PendingResult pending = goAsync();
        final Context appCtx = context.getApplicationContext();

        if (ACTION_RECONNECT.equals(action)) {
            Toast.makeText(appCtx, Lang.tr(appCtx, "🔄 Stosse RustDesk-Verbindung zu " + host + " neu an...", "🔄 Reconnecting RustDesk to " + host + "..."), Toast.LENGTH_SHORT).show();
            new Thread(new Runnable() {
                @Override
                public void run() {
                    boolean ok = false;
                    HttpURLConnection conn = null;
                    try {
                        String cookie = CookieManager.getInstance().getCookie(AppConfig.BASE_URL);
                        String urlStr = AppConfig.BASE_URL + "/jobs.aspx?rdconnect=1&host=" + Uri.encode(host)
                                + "&id=" + Uri.encode(fallbackId);
                        conn = (HttpURLConnection) new URL(urlStr).openConnection();
                        conn.setInstanceFollowRedirects(false);
                        conn.setConnectTimeout(7000);
                        conn.setReadTimeout(8000);
                        if (cookie != null && !cookie.isEmpty()) {
                            conn.setRequestProperty("Cookie", cookie);
                        }
                        int rc = conn.getResponseCode();
                        ok = (rc >= 200 && rc < 400);
                    } catch (Exception ignored) {
                    } finally {
                        if (conn != null) try { conn.disconnect(); } catch (Exception ignored) {}
                    }
                    final boolean fOk = ok;
                    MAIN_HANDLER.post(new Runnable() {
                        @Override
                        public void run() {
                            Toast.makeText(appCtx,
                                    Lang.tr(appCtx, fOk ? ("✅ RustDesk-Connect an " + host + " gesendet!") : ("⚠️ Neuverbindung zu " + host + " fehlgeschlagen."), fOk ? ("✅ RustDesk connect sent to " + host + "!") : ("⚠️ Reconnecting to " + host + " failed.")),
                                    Toast.LENGTH_SHORT).show();
                            pending.finish();
                        }
                    });
                }
            }).start();
            return;
        }

        if (ACTION_COPY_PWD.equals(action) || ACTION_OPEN_NATIVE.equals(action)) {
            final boolean launchNative = ACTION_OPEN_NATIVE.equals(action);
            new Thread(new Runnable() {
                @Override
                public void run() {
                    String rdId = fallbackId;
                    String rdPwd = "";
                    HttpURLConnection conn = null;
                    try {
                        String cookie = CookieManager.getInstance().getCookie(AppConfig.BASE_URL);
                        URL u = new URL(AppConfig.BASE_URL + "/jobs.aspx?rdcreds=1&host=" + Uri.encode(host));
                        conn = (HttpURLConnection) u.openConnection();
                        conn.setConnectTimeout(8000);
                        conn.setReadTimeout(10000);
                        if (cookie != null && !cookie.isEmpty()) {
                            conn.setRequestProperty("Cookie", cookie);
                        }
                        if (conn.getResponseCode() == 200) {
                            BufferedReader br = new BufferedReader(new InputStreamReader(conn.getInputStream(), StandardCharsets.UTF_8));
                            StringBuilder sb = new StringBuilder();
                            String line;
                            while ((line = br.readLine()) != null) sb.append(line);
                            br.close();
                            JSONObject j = new JSONObject(sb.toString());
                            String fetchedId = sanitizeRdId(j.optString("rustdeskId", ""));
                            if (!fetchedId.isEmpty()) rdId = fetchedId;
                            rdPwd = j.optString("rustdeskPwd", "").trim();
                        }
                    } catch (Exception ignored) {
                    } finally {
                        if (conn != null) try { conn.disconnect(); } catch (Exception ignored) {}
                    }

                    final String finalId = rdId.replace(" ", "");
                    final String finalPwd = rdPwd;
                    MAIN_HANDLER.post(new Runnable() {
                        @Override
                        public void run() {
                            try {
                                if (!finalPwd.isEmpty()) {
                                    copySensitiveWithAutoClear(appCtx, finalPwd);
                                }
                                if (launchNative) {
                                    if (finalId.isEmpty()) {
                                        Toast.makeText(appCtx, Lang.tr(appCtx, "Keine RustDesk-ID für " + host + " hinterlegt.", "No RustDesk ID stored for " + host + "."), Toast.LENGTH_LONG).show();
                                        return;
                                    }
                                    Toast.makeText(appCtx, Lang.tr(appCtx, "🔑 Passwort kopiert (60s Schutz) – starte RustDesk App (" + finalId + ")", "🔑 Password copied (cleared after 60s) – starting the RustDesk app (" + finalId + ")"), Toast.LENGTH_LONG).show();
                                    try {
                                        Intent i1 = new Intent(Intent.ACTION_VIEW, Uri.parse("rustdesk://connection/new/" + finalId));
                                        i1.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                                        appCtx.startActivity(i1);
                                    } catch (Exception e1) {
                                        try {
                                            Intent i2 = new Intent(Intent.ACTION_VIEW, Uri.parse("rustdesk://" + finalId));
                                            i2.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                                            appCtx.startActivity(i2);
                                        } catch (Exception e2) {
                                            Toast.makeText(appCtx, Lang.tr(appCtx, "Native RustDesk-App ist nicht installiert.", "The RustDesk app is not installed."), Toast.LENGTH_LONG).show();
                                        }
                                    }
                                } else {
                                    if (finalPwd.isEmpty()) {
                                        Toast.makeText(appCtx, Lang.tr(appCtx, "Kein RustDesk-Passwort für " + host + " verfügbar.", "No RustDesk password available for " + host + "."), Toast.LENGTH_SHORT).show();
                                    } else {
                                        Toast.makeText(appCtx, Lang.tr(appCtx, "🔑 RustDesk-Passwort für " + host + " kopiert (wird in 60s gelöscht)!", "🔑 RustDesk password for " + host + " copied (cleared after 60s)!"), Toast.LENGTH_LONG).show();
                                    }
                                }
                            } finally {
                                pending.finish();
                            }
                        }
                    });
                }
            }).start();
        } else {
            pending.finish();
        }
    }

    private static void copySensitiveWithAutoClear(final Context ctx, String pwd) {
        ClipboardManager cbm = (ClipboardManager) ctx.getSystemService(Context.CLIPBOARD_SERVICE);
        if (cbm == null) return;
        ClipData clip = ClipData.newPlainText("RustDesk", pwd);
        try {
            ClipDescription desc = clip.getDescription();
            if (desc != null) {
                PersistableBundle extras = new PersistableBundle();
                extras.putBoolean("android.content.extra.IS_SENSITIVE", true);
                desc.setExtras(extras);
            }
        } catch (Exception ignored) {}
        cbm.setPrimaryClip(clip);
        MAIN_HANDLER.postDelayed(new Runnable() {
            @Override
            public void run() {
                try {
                    ClipboardManager cm2 = (ClipboardManager) ctx.getSystemService(Context.CLIPBOARD_SERVICE);
                    if (cm2 != null) {
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                            cm2.clearPrimaryClip();
                        } else {
                            cm2.setPrimaryClip(ClipData.newPlainText("", ""));
                        }
                    }
                } catch (Exception ignored) {}
            }
        }, 60000L);
    }
}
