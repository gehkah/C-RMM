package __APP_PACKAGE__;

import android.content.Context;

import java.util.Locale;

/** Texts exist in German and English. Without a choice in the app the language of the phone decides. */
public final class Lang {
    private Lang() {}

    public static boolean german(Context c) {
        String chosen = c.getSharedPreferences(AppConfig.PREFS_NAME, Context.MODE_PRIVATE).getString(AppConfig.PREF_LANGUAGE, "");
        return "de".equals(chosen.isEmpty() ? Locale.getDefault().getLanguage() : chosen);
    }

    public static String tr(Context c, String de, String en) {
        return german(c) ? de : en;
    }
}
