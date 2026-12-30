package __APP_PACKAGE__;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.ServiceInfo;
import android.graphics.Color;
import android.os.Build;
import android.os.IBinder;
import android.webkit.CookieManager;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

public class PikettMonitorService extends Service {
    public static final String ACTION_START_PIKETT = AppConfig.PACKAGE_ID + ".START_PIKETT";
    public static final String ACTION_STOP_PIKETT = AppConfig.PACKAGE_ID + ".STOP_PIKETT";
    public static final String ACTION_POLL_NOW = AppConfig.PACKAGE_ID + ".POLL_NOW";

    private static final String CH_STATUS = "rmm_pikett_status";
    private static final String CH_ALERTS = "rmm_pikett_alerts_v2";
    private static final int NOTIF_ID_FOREGROUND = 4100;

    private ScheduledExecutorService scheduler;
    private volatile boolean isRunning = false;
    private boolean sessionExpiredNotified = false;

    @Override
    public void onCreate() {
        super.onCreate();
        ensureNotificationChannels();
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent != null ? intent.getAction() : ACTION_START_PIKETT;
        SharedPreferences prefs = getSharedPreferences(AppConfig.PREFS_NAME, Context.MODE_PRIVATE);

        if (ACTION_STOP_PIKETT.equals(action)) {
            prefs.edit().putBoolean(AppConfig.PREF_PIKETT_ENABLED, false).apply();
            stopPikettInternal();
            return START_NOT_STICKY;
        }

        long nowMs = System.currentTimeMillis();
        long startedMs = prefs.getLong(AppConfig.PREF_PIKETT_STARTED_MS, 0L);
        if (ACTION_START_PIKETT.equals(action) || startedMs <= 0L) {
            startedMs = nowMs;
        }
        prefs.edit()
                .putBoolean(AppConfig.PREF_PIKETT_ENABLED, true)
                .putLong(AppConfig.PREF_PIKETT_STARTED_MS, startedMs)
                .apply();

        Notification fg = buildForegroundNotification(Lang.tr(this, "24/7 Pikett-Bereitschaft aktiv • Pruefe Alarme...", "24/7 on-call mode active • checking alerts..."));
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            startForeground(NOTIF_ID_FOREGROUND, fg, ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC);
        } else {
            startForeground(NOTIF_ID_FOREGROUND, fg);
        }

        if (!isRunning || scheduler == null || scheduler.isShutdown()) {
            isRunning = true;
            scheduler = Executors.newSingleThreadScheduledExecutor();
            scheduler.scheduleWithFixedDelay(new Runnable() {
                @Override
                public void run() {
                    runPikettPollCycle();
                }
            }, 2, 60, TimeUnit.SECONDS);
        } else if (ACTION_POLL_NOW.equals(action)) {
            scheduler.execute(new Runnable() {
                @Override
                public void run() {
                    runPikettPollCycle();
                }
            });
        }

        return START_STICKY;
    }

    private void stopPikettInternal() {
        isRunning = false;
        if (scheduler != null) {
            try { scheduler.shutdownNow(); } catch (Exception ignored) {}
            scheduler = null;
        }
        stopForeground(true);
        stopSelf();
    }

    @Override
    public void onDestroy() {
        isRunning = false;
        if (scheduler != null) {
            try { scheduler.shutdownNow(); } catch (Exception ignored) {}
            scheduler = null;
        }
        super.onDestroy();
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }

    private void ensureNotificationChannels() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return;
        NotificationManager nm = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
        if (nm == null) return;

        NotificationChannel statusCh = new NotificationChannel(
                CH_STATUS,
                Lang.tr(this, AppConfig.SHORT_NAME + " Pikett-Bereitschaft", AppConfig.SHORT_NAME + " on-call mode"),
                NotificationManager.IMPORTANCE_LOW
        );
        statusCh.setDescription(Lang.tr(this, "Stille Statusanzeige waehrend des aktiven 24/7-Pikettmodus", "Silent status display while the 24/7 on-call mode is active"));
        statusCh.setShowBadge(false);
        statusCh.setLockscreenVisibility(Notification.VISIBILITY_SECRET);
        nm.createNotificationChannel(statusCh);

        NotificationChannel alertCh = new NotificationChannel(
                CH_ALERTS,
                Lang.tr(this, AppConfig.SHORT_NAME + " Sofort-Alarme (Hilfe, Zabbix, Quarantaene)", AppConfig.SHORT_NAME + " instant alerts (help, Zabbix, quarantine)"),
                NotificationManager.IMPORTANCE_HIGH
        );
        alertCh.setDescription(Lang.tr(this, "Sofortige Push-Alarme bei neuen Desktop-Hilfe-Anfragen, Zabbix-Ausfaellen und Quarantaene-Geraeten", "Instant alerts for new desktop help requests, Zabbix failures and quarantined devices"));
        alertCh.enableVibration(true);
        alertCh.setVibrationPattern(new long[]{0, 280, 140, 320});
        alertCh.enableLights(true);
        alertCh.setLightColor(Color.parseColor(AppConfig.ACCENT_HEX));
        alertCh.setLockscreenVisibility(Notification.VISIBILITY_PRIVATE);
        nm.createNotificationChannel(alertCh);
    }

    private Notification buildForegroundNotification(String statusLine) {
        Intent openIntent = new Intent(this, MainActivity.class);
        openIntent.setFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        openIntent.putExtra("open_tab", "cockpit");
        int piFlags = PendingIntent.FLAG_UPDATE_CURRENT | (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M ? PendingIntent.FLAG_IMMUTABLE : 0);
        PendingIntent contentPi = PendingIntent.getActivity(this, 100, openIntent, piFlags);

        Intent stopIntent = new Intent(this, PikettMonitorService.class);
        stopIntent.setAction(ACTION_STOP_PIKETT);
        PendingIntent stopPi = PendingIntent.getService(this, 101, stopIntent, piFlags);

        Notification.Builder b = (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O)
                ? new Notification.Builder(this, CH_STATUS)
                : new Notification.Builder(this);

        b.setSmallIcon(R.drawable.ic_stat_rmm)
         .setColor(Color.parseColor(AppConfig.ACCENT_HEX))
         .setContentTitle(Lang.tr(this, AppConfig.APP_NAME + " • 24/7 Pikett aktiv", AppConfig.APP_NAME + " • 24/7 on-call active"))
         .setContentText(statusLine)
         .setVisibility(Notification.VISIBILITY_SECRET)
         .setOngoing(true)
         .setOnlyAlertOnce(true)
         .setContentIntent(contentPi)
         .addAction(new Notification.Action.Builder(null, Lang.tr(this, "Pikett beenden", "End on-call mode"), stopPi).build());

        return b.build();
    }

    private void updateForegroundStatus(String statusLine) {
        NotificationManager nm = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
        if (nm != null && isRunning) {
            nm.notify(NOTIF_ID_FOREGROUND, buildForegroundNotification(statusLine));
        }
    }

    private void fireAlertNotification(String uniqueKey, String title, String body, String focusHost) {
        NotificationManager nm = (NotificationManager) getSystemService(Context.NOTIFICATION_SERVICE);
        if (nm == null) return;

        int notifId = 5000 + Math.abs(uniqueKey.hashCode() % 40000);
        Intent openIntent = new Intent(this, MainActivity.class);
        openIntent.setFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        openIntent.putExtra("open_tab", "cockpit");
        if (focusHost != null && !focusHost.isEmpty()) {
            openIntent.putExtra("focus_host", focusHost);
        }
        int piFlags = PendingIntent.FLAG_UPDATE_CURRENT | (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M ? PendingIntent.FLAG_IMMUTABLE : 0);
        PendingIntent contentPi = PendingIntent.getActivity(this, notifId, openIntent, piFlags);

        // Redacted public notification for locked screens (hides hostnames, IPs & trigger text!)
        Notification.Builder pubBuilder = (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O)
                ? new Notification.Builder(this, CH_ALERTS)
                : new Notification.Builder(this);
        pubBuilder.setSmallIcon(R.drawable.ic_stat_rmm)
                  .setColor(Color.parseColor(AppConfig.ACCENT_HEX))
                  .setContentTitle(AppConfig.APP_NAME)
                  .setContentText(Lang.tr(this, "Neuer Infrastruktur-Alarm – zum Anzeigen Geraet entsperren", "New infrastructure alert – unlock the device to view it"))
                  .setVisibility(Notification.VISIBILITY_PUBLIC);

        Notification.Builder b = (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O)
                ? new Notification.Builder(this, CH_ALERTS)
                : new Notification.Builder(this);

        b.setSmallIcon(R.drawable.ic_stat_rmm)
         .setColor(Color.parseColor(AppConfig.ACCENT_HEX))
         .setContentTitle(title)
         .setContentText(body)
         .setStyle(new Notification.BigTextStyle().bigText(body))
         .setVisibility(Notification.VISIBILITY_PRIVATE)
         .setPublicVersion(pubBuilder.build())
         .setAutoCancel(true)
         .setContentIntent(contentPi);

        nm.notify(notifId, b.build());
    }

    private static final class HttpResult {
        final int code;
        final String body;
        HttpResult(int code, String body) {
            this.code = code;
            this.body = body;
        }
    }

    private HttpResult fetchPikettPoll(SharedPreferences prefs) {
        HttpURLConnection conn = null;
        try {
            String pikettTok = prefs.getString(AppConfig.PREF_PIKETT_TOKEN, "").trim();
            String cookie = "";
            try {
                String c = CookieManager.getInstance().getCookie(AppConfig.BASE_URL);
                if (c != null) cookie = c.trim();
            } catch (Exception ignored) {}

            if (pikettTok.isEmpty() && cookie.isEmpty()) {
                return new HttpResult(401, "");
            }

            URL url = new URL(AppConfig.BASE_URL + "/register.aspx?pikett_poll=1");
            conn = (HttpURLConnection) url.openConnection();
            conn.setRequestMethod("GET");
            conn.setInstanceFollowRedirects(false);
            conn.setConnectTimeout(10000);
            conn.setReadTimeout(14000);
            if (!pikettTok.isEmpty()) {
                conn.setRequestProperty("X-Pikett-Token", pikettTok);
            }
            // Wichtig: Solange ein gueltiges Pikett-Token existiert, KEIN Authelia-Session-Cookie mitsenden,
            // damit der Authelia-Inaktivitaetstimer der Web-Oberflaeche nicht kuenstlich wachgehalten wird!
            // Nur wenn noch kein Pikett-Token vorliegt (Erst-Upgrade), einmalig das Cookie zum Token-Bootstrap nutzen.
            if (pikettTok.isEmpty() && !cookie.isEmpty()) {
                conn.setRequestProperty("Cookie", cookie);
            }
            conn.setRequestProperty("Accept", "application/json");
            conn.setRequestProperty("User-Agent", "RmmAndroidPikett/" + AppConfig.VERSION_NAME + " (" + AppConfig.TENANT_KEY + ")");

            int status = conn.getResponseCode();
            try {
                Map<String, List<String>> hdrs = conn.getHeaderFields();
                if (hdrs != null) {
                    boolean cookieSaved = false;
                    for (Map.Entry<String, List<String>> e : hdrs.entrySet()) {
                        if (e.getKey() != null && "Set-Cookie".equalsIgnoreCase(e.getKey()) && e.getValue() != null) {
                            for (String sc : e.getValue()) {
                                if (sc != null && sc.toLowerCase(Locale.ROOT).startsWith("authelia_session=")) {
                                    CookieManager.getInstance().setCookie(AppConfig.BASE_URL, sc);
                                    cookieSaved = true;
                                }
                            }
                        }
                    }
                    if (cookieSaved) CookieManager.getInstance().flush();
                }
            } catch (Exception ignored) {}

            if (status == 301 || status == 302 || status == 303 || status == 307 || status == 308) {
                return new HttpResult(401, "");
            }
            InputStream is = (status >= 200 && status < 300) ? conn.getInputStream() : conn.getErrorStream();
            if (is == null) return new HttpResult(status, "");
            StringBuilder sb = new StringBuilder();
            BufferedReader br = new BufferedReader(new InputStreamReader(is, StandardCharsets.UTF_8));
            String line;
            while ((line = br.readLine()) != null) {
                sb.append(line);
            }
            br.close();
            return new HttpResult(status, sb.toString());
        } catch (Exception e) {
            return new HttpResult(-1, "");
        } finally {
            if (conn != null) {
                try { conn.disconnect(); } catch (Exception ignored) {}
            }
        }
    }

    private void runPikettPollCycle() {
        if (!isRunning) return;
        SharedPreferences prefs = getSharedPreferences(AppConfig.PREFS_NAME, Context.MODE_PRIVATE);
        String nowHm = new SimpleDateFormat("HH:mm", Locale.GERMAN).format(new Date());

        HttpResult res = fetchPikettPoll(prefs);
        // Falls das gespeicherte Pikett-Token abgelaufen/rotiert ist, aber noch ein aktives Cookie existiert -> einmalig per Cookie erneuern
        if ((res.code == 401 || res.code == 403) && !prefs.getString(AppConfig.PREF_PIKETT_TOKEN, "").isEmpty()) {
            prefs.edit().remove(AppConfig.PREF_PIKETT_TOKEN).apply();
            res = fetchPikettPoll(prefs);
        }

        if (res.code == 401 || res.code == 403) {
            updateForegroundStatus(Lang.tr(this, "🔑 Pikett-Freigabe abgelaufen (" + nowHm + ") – bitte App einmal kurz entsperren", "🔑 On-call access expired (" + nowHm + ") – please unlock the app once"));
            if (!sessionExpiredNotified) {
                sessionExpiredNotified = true;
                fireAlertNotification(
                        "auth_expired",
                        Lang.tr(this, "🔑 Pikett-Token erneuern", "🔑 Renew on-call token"),
                        Lang.tr(this, "Bitte " + AppConfig.APP_NAME + " kurz oeffnen und anmelden, damit der 24/7-Pikettmodus ein neues Token erhaelt.", "Please open " + AppConfig.APP_NAME + " and sign in so that the 24/7 on-call mode gets a new token."),
                        ""
                );
            }
            return;
        }
        if (res.code != 200 || res.body.isEmpty()) {
            updateForegroundStatus(Lang.tr(this, "Verbindung wird geprueft... (" + nowHm + ")", "Checking connection... (" + nowHm + ")"));
            return;
        }
        sessionExpiredNotified = false;

        Set<String> prevSeen = loadSeenSet(prefs);
        Set<String> currentActive = new HashSet<String>();

        int helpCount = 0;
        int zabbixCount = 0;
        int quarCount = 0;

        try {
            JSONObject root = new JSONObject(res.body.trim());
            String refreshedTok = root.optString("pikettToken", "").trim();
            if (!refreshedTok.isEmpty()) {
                prefs.edit().putString(AppConfig.PREF_PIKETT_TOKEN, refreshedTok).apply();
            }

            // 1. Desktop-Hilfe-Anfragen
            JSONArray helps = root.optJSONArray("helpRequests");
            if (helps != null) {
                for (int i = 0; i < helps.length(); i++) {
                    JSONObject hObj = helps.optJSONObject(i);
                    if (hObj == null) continue;
                    String host = hObj.optString("host", "").trim();
                    String loc = hObj.optString("location", "").trim();
                    String reqEntry = hObj.optString("entry", "").trim();
                    if (host.isEmpty() || reqEntry.isEmpty()) continue;

                    helpCount++;
                    String key = "help:" + host + ":" + reqEntry;
                    currentActive.add(key);
                    if (!prevSeen.contains(key)) {
                        String body = (loc.isEmpty() ? host : (host + " (" + loc + ")")) + Lang.tr(this, " hat Desktop-Support angefordert:\n", " requested desktop support:\n") + reqEntry;
                        fireAlertNotification(key, Lang.tr(this, "🆘 Hilfe-Anfrage: ", "🆘 Help request: ") + host, body, host);
                    }
                }
            }

            // 2. Zabbix-Alarme ab Severity >= 3
            JSONArray alerts = root.optJSONArray("zabbixAlerts");
            if (alerts != null) {
                for (int i = 0; i < alerts.length(); i++) {
                    JSONObject a = alerts.optJSONObject(i);
                    if (a == null) continue;
                    String aKey = a.optString("alertKey", "").trim();
                    String hName = a.optString("hostName", "Host").trim();
                    String sevLbl = a.optString("severityLabel", "Average").trim();
                    String trig = a.optString("triggerName", "Zabbix Problem").trim();
                    String loc = a.optString("location", "").trim();
                    if (aKey.isEmpty()) aKey = hName + ":" + trig;

                    zabbixCount++;
                    String key = "zbx:" + aKey;
                    currentActive.add(key);
                    if (!prevSeen.contains(key)) {
                        String body = "[" + sevLbl + "] " + trig + (loc.isEmpty() ? "" : (" • " + loc));
                        fireAlertNotification(key, "🚨 Zabbix: " + hName, body, hName);
                    }
                }
            }

            // 3. Neue Quarantaene-Geraete (Approved = 0)
            JSONArray pending = root.optJSONArray("pendingApprovals");
            if (pending != null) {
                for (int i = 0; i < pending.length(); i++) {
                    JSONObject p = pending.optJSONObject(i);
                    if (p == null) continue;
                    String pHost = p.optString("host", "").trim();
                    if (pHost.isEmpty()) continue;
                    String pIp = p.optString("ip", "").trim();
                    String pOs = p.optString("os", "").trim();

                    quarCount++;
                    String key = "quar:" + pHost;
                    currentActive.add(key);
                    if (!prevSeen.contains(key)) {
                        String body = Lang.tr(this, "Neues Geraet wartet auf 1-Klick-Freigabe: ", "New device is waiting for approval: ") + pHost
                                + (pIp.isEmpty() ? "" : (" (" + pIp + ")"))
                                + (pOs.isEmpty() ? "" : (" • " + pOs));
                        fireAlertNotification(key, Lang.tr(this, "🛡️ Quarantaene: ", "🛡️ Quarantine: ") + pHost, body, pHost);
                    }
                }
            }
        } catch (Exception e) {
            updateForegroundStatus(Lang.tr(this, "Antwort wird geprueft... (" + nowHm + ")", "Checking response... (" + nowHm + ")"));
            return;
        }

        saveSeenSet(prefs, currentActive);

        if (helpCount == 0 && zabbixCount == 0 && quarCount == 0) {
            updateForegroundStatus(Lang.tr(this, "Bereit • Keine offenen Alarme (" + nowHm + ")", "Ready • No open alerts (" + nowHm + ")"));
        } else {
            StringBuilder sb = new StringBuilder();
            if (helpCount > 0) sb.append("🆘 ").append(helpCount).append(Lang.tr(this, " Hilfe  ", " help  "));
            if (zabbixCount > 0) sb.append("🚨 ").append(zabbixCount).append(" Zabbix  ");
            if (quarCount > 0) sb.append("🛡️ ").append(quarCount).append(Lang.tr(this, " Quarantaene  ", " quarantine  "));
            sb.append("(").append(nowHm).append(")");
            updateForegroundStatus(sb.toString().trim());
        }
    }

    private Set<String> loadSeenSet(SharedPreferences prefs) {
        Set<String> out = new HashSet<String>();
        String raw = prefs.getString(AppConfig.PREF_PIKETT_SEEN_KEYS, "[]");
        try {
            JSONArray arr = new JSONArray(raw);
            for (int i = 0; i < arr.length(); i++) {
                String v = arr.optString(i, "");
                if (!v.isEmpty()) out.add(v);
            }
        } catch (Exception ignored) {}
        return out;
    }

    private void saveSeenSet(SharedPreferences prefs, Set<String> keys) {
        JSONArray arr = new JSONArray();
        for (String k : keys) {
            arr.put(k);
        }
        prefs.edit().putString(AppConfig.PREF_PIKETT_SEEN_KEYS, arr.toString()).apply();
    }
}
