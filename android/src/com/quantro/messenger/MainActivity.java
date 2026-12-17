package com.quantro.messenger;

import android.Manifest;
import android.accounts.Account;
import android.accounts.AccountManager;
import android.annotation.SuppressLint;
import android.app.Activity;
import android.content.ContentProviderOperation;
import android.content.Intent;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.credentials.Credential;
import android.credentials.CredentialManager;
import android.credentials.CredentialOption;
import android.credentials.GetCredentialException;
import android.credentials.GetCredentialRequest;
import android.credentials.GetCredentialResponse;
import android.database.Cursor;
import android.graphics.Color;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.CancellationSignal;
import android.os.Handler;
import android.os.Looper;
import android.os.OutcomeReceiver;
import android.provider.ContactsContract;
import android.provider.Settings;
import android.util.DisplayMetrics;
import android.view.WindowManager;
import android.webkit.CookieManager;
import android.webkit.JavascriptInterface;
import android.webkit.PermissionRequest;
import android.webkit.ValueCallback;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceError;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;

import java.io.BufferedInputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Quantro Messenger Android Host Activity (v25.4.0)
 * - Hardened obsidian WebView hosting https://quantro-messenger.vercel.app
 * - Zero-Chrome Native In-App Google Sign-In via Android Credential Manager (API 34+) + RS256 ID Token verification
 * - Automatic fallback to Native AccountManager Picker + Partial Custom Tab OAuth 2.0 (RFC 8252) on API 26-33
 * - WebRTC HD camera/microphone + screen keep-awake during active calls
 * - Native Android Notification Channels (WhatsApp-grade MessagingStyle, Direct Reply, Full-Screen Incoming Calls)
 * - Background Sync Foreground Service for lock-screen & other-app delivery
 * - Native In-App APK Auto-Updater Bridge (window.QuantroAndroid) with SHA-256 verification
 */
public final class MainActivity extends Activity {
    private static final String APP_ORIGIN = "https://quantro-messenger.vercel.app";
    private static final int REQ_FILE_CHOOSER = 4101;
    private static final int REQ_RUNTIME_PERMS = 4102;
    private static final int REQ_INSTALL_UNKNOWN = 4103;
    private static final int REQ_NOTIF_PERM = 4104;
    private static final int REQ_GOOGLE_OAUTH = 4105;
    private static final int REQ_GOOGLE_ACCOUNT_PICKER = 4106;
    private static final int REQ_CONTACTS_READ = 4107;
    private static final int REQ_CONTACTS_WRITE = 4108;
    private static final Set<String> ALLOWED_APK_HOSTS = new HashSet<>(Arrays.asList(
            "quantro-messenger.vercel.app",
            "quantro-messenger-site.vercel.app",
            "github.com",
            "objects.githubusercontent.com",
            "release-assets.githubusercontent.com"
    ));

    private static volatile boolean sInForeground = false;
    private static volatile MainActivity sInstance = null;
    private static final ConcurrentHashMap<String, CountDownLatch> sPendingDecryptLatches = new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<String, Boolean> sDecryptSucceeded = new ConcurrentHashMap<>();

    private volatile String pendingGoogleMode = "login";
    private volatile String pendingGoogleChangeGrant = "";
    private volatile String pendingContactName = null;
    private volatile String pendingContactPhone = null;
    private volatile String pendingContactEmail = null;
    private WebView webView;
    private ValueCallback<Uri[]> filePathCallback;
    private PermissionRequest pendingWebPermission;
    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private final ExecutorService downloadExecutor = Executors.newSingleThreadExecutor();
    private final AtomicBoolean cancelRequested = new AtomicBoolean(false);
    private volatile File pendingInstallApk = null;

    public static boolean isForeground() {
        return sInForeground;
    }

    /**
     * Asks the live background WebView to decrypt an incoming QRSA1 E2EE message on-device
     * and post the exact readable text as a native WhatsApp-style heads-up notification.
     */
    public static boolean decryptAndNotifyViaWebView(String roomId, String title, String rawContent, String senderId, String attType) {
        final MainActivity inst = sInstance;
        if (inst == null || inst.webView == null) return false;
        final String reqId = UUID.randomUUID().toString();
        final CountDownLatch latch = new CountDownLatch(1);
        sPendingDecryptLatches.put(reqId, latch);
        sDecryptSucceeded.put(reqId, Boolean.FALSE);
        inst.mainHandler.post(() -> {
            if (inst.webView == null) {
                latch.countDown();
                return;
            }
            String js = "(function(){if(typeof window.__quantroDecryptForNativePush==='function'){"
                    + "window.__quantroDecryptForNativePush(\"" + escapeJson(reqId) + "\",\"" + escapeJson(roomId)
                    + "\",\"" + escapeJson(title) + "\",\"" + escapeJson(rawContent) + "\",\"" + escapeJson(senderId)
                    + "\",\"" + escapeJson(attType) + "\");}else if(window.QuantroAndroid&&window.QuantroAndroid.onDecryptedNotification){"
                    + "window.QuantroAndroid.onDecryptedNotification(\"" + escapeJson(reqId) + "\",\"\",\"\",\"\");}})();";
            inst.webView.evaluateJavascript(js, null);
        });
        try {
            latch.await(1800, TimeUnit.MILLISECONDS);
        } catch (InterruptedException ignored) {
        } finally {
            sPendingDecryptLatches.remove(reqId);
        }
        Boolean ok = sDecryptSucceeded.remove(reqId);
        return Boolean.TRUE.equals(ok);
    }

    public static boolean dispatchNativeActionIfAlive(String action, String roomId, String callId, String callMode, String text) {
        MainActivity inst = sInstance;
        if (inst == null || inst.webView == null) return false;
        inst.emitNativeAction(action, roomId, callId, callMode, text);
        return true;
    }

    @SuppressLint({"SetJavaScriptEnabled", "AddJavascriptInterface"})
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        sInstance = this;
        QuantroNotificationHelper.ensureChannels(this);

        if (Build.VERSION.SDK_INT >= 27) {
            setShowWhenLocked(true);
            setTurnScreenOn(true);
        }

        webView = new WebView(this);
        webView.setBackgroundColor(Color.parseColor("#0A0B0E"));
        setContentView(webView);

        WebSettings ws = webView.getSettings();
        ws.setJavaScriptEnabled(true);
        ws.setDomStorageEnabled(true);
        ws.setDatabaseEnabled(true);
        ws.setMediaPlaybackRequiresUserGesture(false);
        ws.setAllowFileAccess(false);
        ws.setAllowContentAccess(true);
        ws.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
        ws.setUserAgentString(ws.getUserAgentString() + " QuantroMessengerAndroid/" + getInstalledVersionName());

        CookieManager.getInstance().setAcceptCookie(true);
        CookieManager.getInstance().setAcceptThirdPartyCookies(webView, false);

        webView.addJavascriptInterface(new QuantroAndroidBridge(), "QuantroAndroid");

        webView.setWebViewClient(new WebViewClient() {
            @Override
            public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
                Uri uri = request.getUrl();
                String host = uri.getHost() != null ? uri.getHost().toLowerCase(Locale.US) : "";
                if ("https".equalsIgnoreCase(uri.getScheme()) && "quantro-messenger.vercel.app".equals(host)) {
                    if ("/api/auth".equals(uri.getPath()) && "google_start".equalsIgnoreCase(uri.getQueryParameter("action"))) {
                        launchInAppGoogleAuthSheet(APP_ORIGIN + "/api/auth?action=google_start&client=android_tab");
                        return true;
                    }
                    return false;
                }
                if ("https".equalsIgnoreCase(uri.getScheme()) || "http".equalsIgnoreCase(uri.getScheme())) {
                    try {
                        startActivity(new Intent(Intent.ACTION_VIEW, uri));
                    } catch (Exception ignored) { }
                    return true;
                }
                return true;
            }

            @Override
            public void onReceivedError(WebView view, WebResourceRequest request, WebResourceError error) {
                if (request.isForMainFrame()) {
                    String offlineHtml = "<!doctype html><html lang='tr'><head><meta charset='utf-8'>"
                            + "<meta name='viewport' content='width=device-width,initial-scale=1'>"
                            + "<style>body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;"
                            + "background:#0a0b0e;color:#f2f4f8;font-family:system-ui,sans-serif;padding:24px;text-align:center}"
                            + ".card{max-width:340px;background:#111318;border:1px solid rgba(255,255,255,.1);border-radius:18px;padding:28px}"
                            + "h2{margin:0 0 8px;font-size:19px}p{color:#8b94a6;font-size:14px;line-height:1.5;margin:0 0 18px}"
                            + "a{display:inline-block;background:#5b8cff;color:#fff;text-decoration:none;padding:12px 22px;border-radius:12px;font-weight:600}"
                            + "</style></head><body><div class='card'><h2>Bağlantı kurulamadı</h2>"
                            + "<p>Quantro Messenger sunucusuna şu anda ulaşılamıyor. İnternet bağlantınızı kontrol edip tekrar deneyin.</p>"
                            + "<a href='" + APP_ORIGIN + "'>Yeniden Dene</a></div></body></html>";
                    view.loadDataWithBaseURL(APP_ORIGIN, offlineHtml, "text/html", "utf-8", null);
                }
            }
        });

        webView.setWebChromeClient(new WebChromeClient() {
            @Override
            public void onPermissionRequest(final PermissionRequest request) {
                mainHandler.post(() -> {
                    String[] res = request.getResources();
                    boolean needsCamera = false;
                    boolean needsAudio = false;
                    for (String r : res) {
                        if (PermissionRequest.RESOURCE_VIDEO_CAPTURE.equals(r)) needsCamera = true;
                        if (PermissionRequest.RESOURCE_AUDIO_CAPTURE.equals(r)) needsAudio = true;
                    }
                    boolean hasCam = !needsCamera || checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED;
                    boolean hasAud = !needsAudio || checkSelfPermission(Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED;
                    if (hasCam && hasAud) {
                        request.grant(res);
                    } else {
                        pendingWebPermission = request;
                        requestPermissions(new String[]{Manifest.permission.CAMERA, Manifest.permission.RECORD_AUDIO}, REQ_RUNTIME_PERMS);
                    }
                });
            }

            @Override
            public boolean onShowFileChooser(WebView webView, ValueCallback<Uri[]> filePathCallback, FileChooserParams fileChooserParams) {
                if (MainActivity.this.filePathCallback != null) {
                    MainActivity.this.filePathCallback.onReceiveValue(null);
                }
                MainActivity.this.filePathCallback = filePathCallback;
                try {
                    startActivityForResult(fileChooserParams.createIntent(), REQ_FILE_CHOOSER);
                    return true;
                } catch (Exception e) {
                    MainActivity.this.filePathCallback = null;
                    return false;
                }
            }
        });

        requestPostNotificationsIfNeeded();

        String startUrl = resolveStartUrlFromIntent(getIntent());
        webView.loadUrl(startUrl);
    }

    @Override
    protected void onResume() {
        super.onResume();
        sInForeground = true;
        sInstance = this;
        if (webView != null) webView.onResume();
    }

    @Override
    protected void onPause() {
        sInForeground = false;
        try { CookieManager.getInstance().flush(); } catch (Exception ignored) { }
        // Keep WebView timers alive so active WebRTC calls and live E2EE decryption don't freeze
        super.onPause();
    }

    @Override
    protected void onDestroy() {
        sInForeground = false;
        if (sInstance == this) sInstance = null;
        super.onDestroy();
    }

    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        setIntent(intent);
        if (intent != null && intent.getData() != null && webView != null) {
            Uri data = intent.getData();
            if ("quantro".equalsIgnoreCase(data.getScheme()) && "oauth".equalsIgnoreCase(data.getHost())) {
                String handoff = data.getQueryParameter("handoff");
                String googleOnboarding = data.getQueryParameter("google_onboarding");
                String onboardingEmail = data.getQueryParameter("email");
                String onboardingName = data.getQueryParameter("name");
                String resetGrant = data.getQueryParameter("reset_grant");
                String resetEmail = data.getQueryParameter("reset_email");
                String linked = data.getQueryParameter("linked");
                String linkedEmail = data.getQueryParameter("email");
                String err = data.getQueryParameter("error");
                if (googleOnboarding != null && !googleOnboarding.isEmpty()) {
                    String nextUrl = APP_ORIGIN + "/?google_onboarding=" + Uri.encode(googleOnboarding)
                            + (onboardingEmail != null ? "&email=" + Uri.encode(onboardingEmail) : "")
                            + (onboardingName != null ? "&name=" + Uri.encode(onboardingName) : "");
                    webView.loadUrl(nextUrl);
                    return;
                }
                if (linked != null && !linked.isEmpty()) {
                    try { CookieManager.getInstance().flush(); } catch (Exception ignored) { }
                    String nextUrl = APP_ORIGIN + "/?linked=" + Uri.encode(linked)
                            + (linkedEmail != null ? "&email=" + Uri.encode(linkedEmail) : "")
                            + (handoff != null && !handoff.isEmpty() ? "&oauth_handoff=" + Uri.encode(handoff) : "");
                    webView.loadUrl(nextUrl);
                    return;
                }
                if (resetGrant != null && !resetGrant.isEmpty()) {
                    String nextUrl = APP_ORIGIN + "/?reset_grant=" + Uri.encode(resetGrant)
                            + (resetEmail != null ? "&reset_email=" + Uri.encode(resetEmail) : "");
                    webView.loadUrl(nextUrl);
                    return;
                }
                if (handoff != null && !handoff.isEmpty()) {
                    try { CookieManager.getInstance().flush(); } catch (Exception ignored) { }
                    webView.loadUrl(APP_ORIGIN + "/?oauth_handoff=" + Uri.encode(handoff) + "&auth=google_ok");
                    return;
                }
                if (err != null && !err.isEmpty()) {
                    webView.loadUrl(APP_ORIGIN + "/?auth_error=" + Uri.encode(err));
                    return;
                }
            }
            if ("https".equalsIgnoreCase(data.getScheme())
                    && "quantro-messenger.vercel.app".equalsIgnoreCase(data.getHost())
                    && (data.getQueryParameter("oauth_handoff") != null
                        || data.getQueryParameter("google_onboarding") != null
                        || data.getQueryParameter("reset_grant") != null)) {
                webView.loadUrl(data.toString());
                return;
            }
        }
        handleNotificationIntent(intent);
    }

    private String resolveStartUrlFromIntent(Intent intent) {
        if (intent == null) return APP_ORIGIN;
        if (intent.getData() != null) {
            Uri data = intent.getData();
            if ("quantro".equalsIgnoreCase(data.getScheme()) && "oauth".equalsIgnoreCase(data.getHost())) {
                String googleOnboarding = data.getQueryParameter("google_onboarding");
                String onboardingEmail = data.getQueryParameter("email");
                String onboardingName = data.getQueryParameter("name");
                if (googleOnboarding != null && !googleOnboarding.isEmpty()) {
                    return APP_ORIGIN + "/?google_onboarding=" + Uri.encode(googleOnboarding)
                            + (onboardingEmail != null ? "&email=" + Uri.encode(onboardingEmail) : "")
                            + (onboardingName != null ? "&name=" + Uri.encode(onboardingName) : "");
                }
                String linked = data.getQueryParameter("linked");
                String linkedEmail = data.getQueryParameter("email");
                String linkedHandoff = data.getQueryParameter("handoff");
                if (linked != null && !linked.isEmpty()) {
                    return APP_ORIGIN + "/?linked=" + Uri.encode(linked)
                            + (linkedEmail != null ? "&email=" + Uri.encode(linkedEmail) : "")
                            + (linkedHandoff != null && !linkedHandoff.isEmpty() ? "&oauth_handoff=" + Uri.encode(linkedHandoff) : "");
                }
                String resetGrant = data.getQueryParameter("reset_grant");
                String resetEmail = data.getQueryParameter("reset_email");
                if (resetGrant != null && !resetGrant.isEmpty()) {
                    return APP_ORIGIN + "/?reset_grant=" + Uri.encode(resetGrant)
                            + (resetEmail != null ? "&reset_email=" + Uri.encode(resetEmail) : "");
                }
                String handoff = data.getQueryParameter("handoff");
                if (handoff != null && !handoff.isEmpty()) {
                    return APP_ORIGIN + "/?oauth_handoff=" + Uri.encode(handoff) + "&auth=google_ok";
                }
                String err = data.getQueryParameter("error");
                if (err != null && !err.isEmpty()) {
                    return APP_ORIGIN + "/?auth_error=" + Uri.encode(err);
                }
            }
            if ("https".equalsIgnoreCase(data.getScheme())
                    && "quantro-messenger.vercel.app".equalsIgnoreCase(data.getHost())) {
                return data.toString();
            }
        }
        String roomId = intent.getStringExtra(QuantroNotificationHelper.EXTRA_ROOM_ID);
        String action = intent.getStringExtra(QuantroNotificationHelper.EXTRA_ACTION);
        String callId = intent.getStringExtra(QuantroNotificationHelper.EXTRA_CALL_ID);
        String replyText = intent.getStringExtra(QuantroNotificationHelper.EXTRA_REPLY_TEXT);
        int notifId = intent.getIntExtra(QuantroNotificationHelper.EXTRA_NOTIF_ID, 0);
        if (notifId > 0) QuantroNotificationHelper.cancelNotificationById(this, notifId);
        if (roomId != null && !roomId.isEmpty()) {
            StringBuilder sb = new StringBuilder(APP_ORIGIN).append("/?room=").append(Uri.encode(roomId));
            if ("answer-call".equals(action) && callId != null && !callId.isEmpty()) {
                sb.append("&accept_call=").append(Uri.encode(callId));
            }
            if (replyText != null && !replyText.isEmpty()) {
                sb.append("&draft=").append(Uri.encode(replyText));
            }
            return sb.toString();
        }
        return APP_ORIGIN;
    }

    private void handleNotificationIntent(Intent intent) {
        if (intent == null) return;
        int notifId = intent.getIntExtra(QuantroNotificationHelper.EXTRA_NOTIF_ID, 0);
        if (notifId > 0) QuantroNotificationHelper.cancelNotificationById(this, notifId);
        String action = intent.getStringExtra(QuantroNotificationHelper.EXTRA_ACTION);
        String roomId = intent.getStringExtra(QuantroNotificationHelper.EXTRA_ROOM_ID);
        String callId = intent.getStringExtra(QuantroNotificationHelper.EXTRA_CALL_ID);
        String callMode = intent.getStringExtra(QuantroNotificationHelper.EXTRA_CALL_MODE);
        String replyText = intent.getStringExtra(QuantroNotificationHelper.EXTRA_REPLY_TEXT);
        if (action != null && !action.isEmpty()) {
            emitNativeAction(action, roomId, callId, callMode, replyText);
        }
    }

    private void emitNativeAction(final String action, final String roomId, final String callId, final String callMode, final String text) {
        mainHandler.post(() -> {
            if (webView == null) return;
            String detail = "{\"action\":\"" + escapeJson(action)
                    + "\",\"roomId\":\"" + escapeJson(roomId)
                    + "\",\"callId\":\"" + escapeJson(callId)
                    + "\",\"callMode\":\"" + escapeJson(callMode)
                    + "\",\"text\":\"" + escapeJson(text) + "\"}";
            webView.evaluateJavascript(
                    "window.dispatchEvent(new CustomEvent('quantro-native-action',{detail:" + detail + "}));",
                    null
            );
        });
    }

    private void requestPostNotificationsIfNeeded() {
        if (Build.VERSION.SDK_INT >= 33) {
            if (checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
                requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, REQ_NOTIF_PERM);
            }
        }
    }

    @Override
    public void onBackPressed() {
        if (webView != null && webView.canGoBack()) {
            webView.goBack();
        } else {
            super.onBackPressed();
        }
    }

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] grantResults) {
        if (requestCode == REQ_RUNTIME_PERMS && pendingWebPermission != null) {
            boolean allGranted = grantResults.length > 0;
            for (int r : grantResults) {
                if (r != PackageManager.PERMISSION_GRANTED) allGranted = false;
            }
            if (allGranted) pendingWebPermission.grant(pendingWebPermission.getResources());
            else pendingWebPermission.deny();
            pendingWebPermission = null;
        }
        if (requestCode == REQ_CONTACTS_READ) {
            boolean granted = grantResults.length > 0 && grantResults[0] == PackageManager.PERMISSION_GRANTED;
            if (granted) {
                loadDeviceContactsAsync();
            } else {
                emitDeviceContactsEvent("{\"ok\":false,\"denied\":true,\"contacts\":[],\"error\":\"Cihaz rehberine erişim izni verilmedi.\"}");
            }
        }
        if (requestCode == REQ_CONTACTS_WRITE) {
            boolean granted = grantResults.length > 0 && grantResults[0] == PackageManager.PERMISSION_GRANTED;
            String n = pendingContactName;
            String p = pendingContactPhone;
            String em = pendingContactEmail;
            pendingContactName = null;
            pendingContactPhone = null;
            pendingContactEmail = null;
            if (n != null && p != null) {
                if (granted) {
                    insertContactDirectAsync(n, p, em);
                } else {
                    openSystemContactInsert(n, p, em);
                }
            }
        }
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        if (requestCode == REQ_FILE_CHOOSER) {
            if (filePathCallback != null) {
                Uri[] results = WebChromeClient.FileChooserParams.parseResult(resultCode, data);
                filePathCallback.onReceiveValue(results);
                filePathCallback = null;
            }
            return;
        }
        if (requestCode == REQ_INSTALL_UNKNOWN) {
            if (pendingInstallApk != null && pendingInstallApk.exists() && canInstallUnknownPackages()) {
                File apk = pendingInstallApk;
                pendingInstallApk = null;
                launchApkInstaller(apk);
            } else {
                emitProgressJson("{\"status\":\"permission_required\",\"percent\":100,\"message\":\"Bilinmeyen uygulama yükleme izni verilmedi.\"}");
            }
            return;
        }
        if (requestCode == REQ_GOOGLE_ACCOUNT_PICKER) {
            if (resultCode == RESULT_OK && data != null) {
                String accountName = data.getStringExtra(AccountManager.KEY_ACCOUNT_NAME);
                if (accountName != null && !accountName.trim().isEmpty()) {
                    String cleanEmail = accountName.trim();
                    emitGoogleAuthEvent("verifying", cleanEmail);
                    String modeParam = ("reset_password".equals(pendingGoogleMode)
                            || "link_google".equals(pendingGoogleMode)
                            || "change_google".equals(pendingGoogleMode))
                            ? "&mode=" + pendingGoogleMode : "";
                    String grantParam = ("change_google".equals(pendingGoogleMode) && pendingGoogleChangeGrant != null && !pendingGoogleChangeGrant.isEmpty())
                            ? "&grant=" + Uri.encode(pendingGoogleChangeGrant) : "";
                    launchInAppGoogleAuthSheet(APP_ORIGIN + "/api/auth?action=google_start&client=android_tab"
                            + modeParam + grantParam + "&login_hint=" + Uri.encode(cleanEmail));
                    return;
                }
            }
            emitGoogleAuthEvent("cancelled", "");
            return;
        }
        if (requestCode == REQ_GOOGLE_OAUTH) {
            emitGoogleAuthEvent("closed", "");
            return;
        }
        super.onActivityResult(requestCode, resultCode, data);
    }

    private void emitGoogleAuthEvent(final String phase, final String detail) {
        mainHandler.post(() -> {
            if (webView == null) return;
            String js = "if(typeof window.__quantroGoogleAuthEvent==='function'){window.__quantroGoogleAuthEvent(\""
                    + escapeJson(phase) + "\",\"" + escapeJson(detail) + "\");}";
            webView.evaluateJavascript(js, null);
        });
    }

    private void emitGoogleNativeToken(final String idToken, final String email) {
        mainHandler.post(() -> {
            if (webView == null) return;
            String js = "if(typeof window.__quantroGoogleNativeToken==='function'){window.__quantroGoogleNativeToken(\""
                    + escapeJson(idToken) + "\",\"" + escapeJson(email) + "\");}";
            webView.evaluateJavascript(js, null);
        });
    }

    /**
     * Isolated API 34+ helper class so Android 8-13 (API 26-33) ART class verification
     * never touches android.credentials.CredentialManager on older OS builds.
     */
    private static final class Api34GoogleCredentialHelper {
        private static final String TYPE_GOOGLE_ID_TOKEN_CREDENTIAL =
                "com.google.android.libraries.identity.googleid.TYPE_GOOGLE_ID_TOKEN_CREDENTIAL";
        private static final String TYPE_GOOGLE_ID_TOKEN_SIWG_CREDENTIAL =
                "com.google.android.libraries.identity.googleid.TYPE_GOOGLE_ID_TOKEN_SIWG_CREDENTIAL";
        private static final String BUNDLE_KEY_SUBTYPE =
                "com.google.android.libraries.identity.googleid.BUNDLE_KEY_GOOGLE_ID_TOKEN_SUBTYPE";
        private static final String BUNDLE_KEY_SIWG_CLIENT_ID =
                "com.google.android.libraries.identity.googleid.siwg.BUNDLE_KEY_SERVER_CLIENT_ID";
        private static final String BUNDLE_KEY_SIWG_NONCE =
                "com.google.android.libraries.identity.googleid.siwg.BUNDLE_KEY_NONCE";
        private static final String BUNDLE_KEY_SIWG_HOSTED_DOMAIN =
                "com.google.android.libraries.identity.googleid.siwg.BUNDLE_KEY_HOSTED_DOMAIN_FILTER";
        private static final String BUNDLE_KEY_SIWG_AUTO_SELECT =
                "com.google.android.libraries.identity.googleid.siwg.BUNDLE_KEY_AUTO_SELECT_ENABLED";
        private static final String BUNDLE_KEY_ID_TOKEN =
                "com.google.android.libraries.identity.googleid.BUNDLE_KEY_ID_TOKEN";
        private static final String BUNDLE_KEY_ID =
                "com.google.android.libraries.identity.googleid.BUNDLE_KEY_ID";

        private static Bundle buildSiwgBundle(String serverClientId, String nonceHash, boolean allowAutoSelect) {
            Bundle b = new Bundle();
            b.putString(BUNDLE_KEY_SIWG_CLIENT_ID, serverClientId);
            b.putString(BUNDLE_KEY_SIWG_NONCE, nonceHash);
            b.putString(BUNDLE_KEY_SIWG_HOSTED_DOMAIN, null);
            b.putBoolean(BUNDLE_KEY_SIWG_AUTO_SELECT, allowAutoSelect);
            b.putString(BUNDLE_KEY_SUBTYPE, TYPE_GOOGLE_ID_TOKEN_SIWG_CREDENTIAL);
            b.putBoolean("androidx.credentials.BUNDLE_KEY_IS_AUTO_SELECT_ALLOWED", allowAutoSelect);
            return b;
        }

        static void launch(final MainActivity activity, final String serverClientId, final String nonceHash, final boolean allowAutoSelect) {
            try {
                CredentialManager cm = activity.getSystemService(CredentialManager.class);
                if (cm == null) {
                    activity.launchNativeGoogleAccountPicker();
                    return;
                }
                Bundle outer = new Bundle();
                outer.putBoolean("androidx.credentials.BUNDLE_KEY_PREFER_IDENTITY_DOC_UI", false);
                outer.putBoolean("androidx.credentials.BUNDLE_KEY_PREFER_IMMEDIATELY_AVAILABLE_CREDENTIALS", false);

                CredentialOption option = new CredentialOption.Builder(
                        TYPE_GOOGLE_ID_TOKEN_CREDENTIAL,
                        buildSiwgBundle(serverClientId, nonceHash, allowAutoSelect),
                        buildSiwgBundle(serverClientId, nonceHash, allowAutoSelect)
                ).setIsSystemProviderRequired(true).build();

                GetCredentialRequest req = new GetCredentialRequest.Builder(outer)
                        .addCredentialOption(option)
                        .build();

                activity.emitGoogleAuthEvent("picking", "");
                cm.getCredential(
                        activity,
                        req,
                        new CancellationSignal(),
                        activity.getMainExecutor(),
                        new OutcomeReceiver<GetCredentialResponse, GetCredentialException>() {
                            @Override
                            public void onResult(GetCredentialResponse response) {
                                try {
                                    Credential cred = response != null ? response.getCredential() : null;
                                    Bundle data = cred != null ? cred.getData() : null;
                                    String idToken = data != null ? data.getString(BUNDLE_KEY_ID_TOKEN) : null;
                                    String email = data != null ? data.getString(BUNDLE_KEY_ID) : "";
                                    if (idToken != null && !idToken.trim().isEmpty()) {
                                        activity.emitGoogleNativeToken(idToken.trim(), email != null ? email : "");
                                        return;
                                    }
                                } catch (Exception ignored) { }
                                activity.launchNativeGoogleAccountPicker();
                            }

                            @Override
                            public void onError(GetCredentialException e) {
                                String errType = (e != null && e.getType() != null) ? e.getType() : "";
                                if (errType.contains("USER_CANCELED")) {
                                    activity.emitGoogleAuthEvent("cancelled", "");
                                    return;
                                }
                                // Fallback gracefully if Android OAuth Client SHA-1 is not yet added in Cloud Console
                                activity.launchNativeGoogleAccountPicker();
                            }
                        }
                );
            } catch (Throwable t) {
                activity.launchNativeGoogleAccountPicker();
            }
        }
    }

    private void launchZeroChromeGoogleSignIn(final String serverClientId, final String nonceHash, final String mode) {
        pendingGoogleMode = ("reset_password".equals(mode) || "link_google".equals(mode) || "change_google".equals(mode)) ? mode : "login";
        if (Build.VERSION.SDK_INT >= 34
                && serverClientId != null && serverClientId.endsWith(".apps.googleusercontent.com")
                && nonceHash != null && nonceHash.length() >= 16) {
            Api34GoogleCredentialHelper.launch(this, serverClientId, nonceHash, !"change_google".equals(pendingGoogleMode));
            return;
        }
        launchNativeGoogleAccountPicker();
    }

    private void launchNativeGoogleAccountPicker() {
        try {
            emitGoogleAuthEvent("picking", "");
            Intent picker = AccountManager.newChooseAccountIntent(
                    null,
                    null,
                    new String[]{"com.google"},
                    "Quantro Messenger ile devam etmek için Google hesabınızı seçin",
                    null,
                    null,
                    null
            );
            startActivityForResult(picker, REQ_GOOGLE_ACCOUNT_PICKER);
        } catch (Exception e) {
            String modeParam = ("reset_password".equals(pendingGoogleMode)
                    || "link_google".equals(pendingGoogleMode)
                    || "change_google".equals(pendingGoogleMode))
                    ? "&mode=" + pendingGoogleMode : "";
            String grantParam = ("change_google".equals(pendingGoogleMode) && pendingGoogleChangeGrant != null && !pendingGoogleChangeGrant.isEmpty())
                    ? "&grant=" + Uri.encode(pendingGoogleChangeGrant) : "";
            launchInAppGoogleAuthSheet(APP_ORIGIN + "/api/auth?action=google_start&client=android_tab" + modeParam + grantParam);
        }
    }

    private void emitDeviceContactsEvent(final String jsonPayload) {
        mainHandler.post(() -> {
            if (webView != null) {
                webView.evaluateJavascript(
                        "window.dispatchEvent(new CustomEvent('quantro-device-contacts',{detail:" + jsonPayload + "}));",
                        null
                );
            }
        });
    }

    private void emitDeviceContactSavedEvent(final String jsonPayload) {
        mainHandler.post(() -> {
            if (webView != null) {
                webView.evaluateJavascript(
                        "window.dispatchEvent(new CustomEvent('quantro-device-contact-saved',{detail:" + jsonPayload + "}));",
                        null
                );
            }
        });
    }

    private void loadDeviceContactsAsync() {
        downloadExecutor.execute(() -> {
            Cursor cursor = null;
            try {
                String[] projection = new String[]{
                        ContactsContract.CommonDataKinds.Phone.DISPLAY_NAME,
                        ContactsContract.CommonDataKinds.Phone.NUMBER
                };
                cursor = getContentResolver().query(
                        ContactsContract.CommonDataKinds.Phone.CONTENT_URI,
                        projection,
                        null,
                        null,
                        ContactsContract.CommonDataKinds.Phone.DISPLAY_NAME + " ASC"
                );
                LinkedHashMap<String, String> byPhone = new LinkedHashMap<>();
                if (cursor != null) {
                    int nameCol = cursor.getColumnIndex(ContactsContract.CommonDataKinds.Phone.DISPLAY_NAME);
                    int numCol = cursor.getColumnIndex(ContactsContract.CommonDataKinds.Phone.NUMBER);
                    while (cursor.moveToNext() && byPhone.size() < 500) {
                        String rawName = nameCol >= 0 ? cursor.getString(nameCol) : "";
                        String rawNum = numCol >= 0 ? cursor.getString(numCol) : "";
                        if (rawNum == null) continue;
                        String digits = rawNum.replaceAll("[^0-9]", "");
                        String norm = null;
                        if (digits.matches("^905[0-9]{9}$")) norm = "+" + digits;
                        else if (digits.matches("^05[0-9]{9}$")) norm = "+90" + digits.substring(1);
                        else if (digits.matches("^5[0-9]{9}$")) norm = "+90" + digits;
                        if (norm == null) continue;
                        String cleanName = (rawName != null && !rawName.trim().isEmpty()) ? rawName.trim() : norm;
                        if (cleanName.length() > 40) cleanName = cleanName.substring(0, 40);
                        if (!byPhone.containsKey(norm)) {
                            byPhone.put(norm, cleanName);
                        }
                    }
                }
                StringBuilder sb = new StringBuilder("{\"ok\":true,\"contacts\":[");
                boolean first = true;
                for (Map.Entry<String, String> entry : byPhone.entrySet()) {
                    if (!first) sb.append(',');
                    sb.append("{\"name\":\"").append(escapeJson(entry.getValue()))
                            .append("\",\"phone\":\"").append(escapeJson(entry.getKey())).append("\"}");
                    first = false;
                }
                sb.append("]}");
                emitDeviceContactsEvent(sb.toString());
            } catch (Exception e) {
                emitDeviceContactsEvent("{\"ok\":false,\"contacts\":[],\"error\":\"" + escapeJson(e.getMessage()) + "\"}");
            } finally {
                if (cursor != null) cursor.close();
            }
        });
    }

    private void insertContactDirectAsync(final String name, final String phone, final String email) {
        downloadExecutor.execute(() -> {
            try {
                ArrayList<ContentProviderOperation> ops = new ArrayList<>();
                ops.add(ContentProviderOperation.newInsert(ContactsContract.RawContacts.CONTENT_URI)
                        .withValue(ContactsContract.RawContacts.ACCOUNT_TYPE, null)
                        .withValue(ContactsContract.RawContacts.ACCOUNT_NAME, null)
                        .build());
                ops.add(ContentProviderOperation.newInsert(ContactsContract.Data.CONTENT_URI)
                        .withValueBackReference(ContactsContract.Data.RAW_CONTACT_ID, 0)
                        .withValue(ContactsContract.Data.MIMETYPE, ContactsContract.CommonDataKinds.StructuredName.CONTENT_ITEM_TYPE)
                        .withValue(ContactsContract.CommonDataKinds.StructuredName.DISPLAY_NAME, name)
                        .build());
                ops.add(ContentProviderOperation.newInsert(ContactsContract.Data.CONTENT_URI)
                        .withValueBackReference(ContactsContract.Data.RAW_CONTACT_ID, 0)
                        .withValue(ContactsContract.Data.MIMETYPE, ContactsContract.CommonDataKinds.Phone.CONTENT_ITEM_TYPE)
                        .withValue(ContactsContract.CommonDataKinds.Phone.NUMBER, phone)
                        .withValue(ContactsContract.CommonDataKinds.Phone.TYPE, ContactsContract.CommonDataKinds.Phone.TYPE_MOBILE)
                        .build());
                if (email != null && !email.trim().isEmpty()) {
                    ops.add(ContentProviderOperation.newInsert(ContactsContract.Data.CONTENT_URI)
                            .withValueBackReference(ContactsContract.Data.RAW_CONTACT_ID, 0)
                            .withValue(ContactsContract.Data.MIMETYPE, ContactsContract.CommonDataKinds.Email.CONTENT_ITEM_TYPE)
                            .withValue(ContactsContract.CommonDataKinds.Email.ADDRESS, email.trim())
                            .withValue(ContactsContract.CommonDataKinds.Email.TYPE, ContactsContract.CommonDataKinds.Email.TYPE_OTHER)
                            .build());
                }
                getContentResolver().applyBatch(ContactsContract.AUTHORITY, ops);
                emitDeviceContactSavedEvent("{\"ok\":true,\"mode\":\"direct\",\"name\":\"" + escapeJson(name)
                        + "\",\"phone\":\"" + escapeJson(phone) + "\"}");
            } catch (Exception e) {
                mainHandler.post(() -> openSystemContactInsert(name, phone, email));
            }
        });
    }

    private void openSystemContactInsert(final String name, final String phone, final String email) {
        try {
            Intent intent = new Intent(ContactsContract.Intents.Insert.ACTION);
            intent.setType(ContactsContract.RawContacts.CONTENT_TYPE);
            if (name != null && !name.trim().isEmpty()) {
                intent.putExtra(ContactsContract.Intents.Insert.NAME, name.trim());
            }
            if (phone != null && !phone.trim().isEmpty()) {
                intent.putExtra(ContactsContract.Intents.Insert.PHONE, phone.trim());
                intent.putExtra(ContactsContract.Intents.Insert.PHONE_TYPE, ContactsContract.CommonDataKinds.Phone.TYPE_MOBILE);
            }
            if (email != null && !email.trim().isEmpty()) {
                intent.putExtra(ContactsContract.Intents.Insert.EMAIL, email.trim());
            }
            startActivity(intent);
            emitDeviceContactSavedEvent("{\"ok\":true,\"mode\":\"editor\",\"name\":\"" + escapeJson(name)
                    + "\",\"phone\":\"" + escapeJson(phone) + "\"}");
        } catch (Exception e) {
            emitDeviceContactSavedEvent("{\"ok\":false,\"error\":\"Cihaz rehberi açılamadı.\"}");
        }
    }

    private String getInstalledVersionName() {
        try {
            PackageInfo pi = getPackageManager().getPackageInfo(getPackageName(), 0);
            return pi.versionName != null ? pi.versionName : "26.0.0";
        } catch (Exception e) {
            return "26.0.0";
        }
    }

    private long getInstalledVersionCode() {
        try {
            PackageInfo pi = getPackageManager().getPackageInfo(getPackageName(), 0);
            if (Build.VERSION.SDK_INT >= 28) return pi.getLongVersionCode();
            return pi.versionCode;
        } catch (Exception e) {
            return 26000L;
        }
    }

    private boolean canInstallUnknownPackages() {
        return getPackageManager().canRequestPackageInstalls();
    }

    private void emitProgressJson(final String jsonPayload) {
        mainHandler.post(() -> {
            if (webView != null) {
                webView.evaluateJavascript(
                        "window.dispatchEvent(new CustomEvent('quantro-apk-progress',{detail:" + jsonPayload + "}));",
                        null
                );
            }
        });
    }

    private static String escapeJson(String s) {
        if (s == null) return "";
        return s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", " ").replace("\r", " ");
    }

    private static String toHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(String.format(Locale.US, "%02x", b & 0xff));
        }
        return sb.toString();
    }

    private void launchApkInstaller(File apkFile) {
        if (!canInstallUnknownPackages()) {
            pendingInstallApk = apkFile;
            emitProgressJson("{\"status\":\"permission_required\",\"percent\":100,\"message\":\"Kurulum için bilinmeyen kaynaklara izin verin.\"}");
            Intent permIntent = new Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                    Uri.parse("package:" + getPackageName()));
            startActivityForResult(permIntent, REQ_INSTALL_UNKNOWN);
            return;
        }
        Uri contentUri = new Uri.Builder()
                .scheme("content")
                .authority(ApkContentProvider.AUTHORITY)
                .appendPath(apkFile.getName())
                .build();
        Intent install = new Intent(Intent.ACTION_VIEW);
        install.setDataAndType(contentUri, "application/vnd.android.package-archive");
        install.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION | Intent.FLAG_ACTIVITY_NEW_TASK);
        emitProgressJson("{\"status\":\"installing\",\"percent\":100,\"message\":\"Android paket yükleyici açılıyor...\"}");
        startActivity(install);
    }

    /**
     * Opens Google OAuth 2.0 as an in-app Partial Chrome Custom Tab Bottom Sheet
     * right on top of Quantro Messenger (RFC 8252 compliant, shows user's logged-in
     * Gmail accounts immediately inside the app without switching to Chrome).
     */
    private void launchInAppGoogleAuthSheet(final String url) {
        try {
            Intent customTab = new Intent(Intent.ACTION_VIEW, Uri.parse(url));
            Bundle extras = new Bundle();
            // Putting the EXTRA_SESSION binder marks this intent as an in-app Custom Tab!
            extras.putBinder("android.support.customtabs.extra.SESSION", null);
            customTab.putExtras(extras);

            int obsidian = Color.parseColor("#0A0B0E");
            customTab.putExtra("android.support.customtabs.extra.TOOLBAR_COLOR", obsidian);
            customTab.putExtra("androidx.browser.customtabs.extra.NAVIGATION_BAR_COLOR", obsidian);
            customTab.putExtra("androidx.browser.customtabs.extra.COLOR_SCHEME", 2); // COLOR_SCHEME_DARK
            customTab.putExtra("android.support.customtabs.extra.TITLE_VISIBILITY", 1);
            customTab.putExtra("android.support.customtabs.extra.ENABLE_URLBAR_HIDING", true);
            customTab.putExtra("android.support.customtabs.extra.SHARE_MENU_ITEM", false);
            customTab.putExtra("androidx.browser.customtabs.extra.SHARE_STATE", 2); // SHARE_STATE_OFF

            // Partial Custom Tab (In-App Modal Bottom Sheet ~82% height with rounded 16dp corners)
            // Chrome requires startActivityForResult() (without NEW_TASK) to render as a partial bottom sheet.
            DisplayMetrics dm = getResources().getDisplayMetrics();
            int sheetHeightPx = Math.max(600, (int) (dm.heightPixels * 0.82f));
            customTab.putExtra("androidx.browser.customtabs.extra.INITIAL_ACTIVITY_HEIGHT_PX", sheetHeightPx);
            customTab.putExtra("androidx.browser.customtabs.extra.ACTIVITY_HEIGHT_RESIZE_BEHAVIOR", 1);
            customTab.putExtra("androidx.browser.customtabs.extra.TOOLBAR_CORNER_RADIUS_DP", 16);
            customTab.putExtra(Intent.EXTRA_REFERRER, Uri.parse("android-app://" + getPackageName()));

            // Pick a browser package that supports CustomTabsService (prefer Chrome)
            String customTabPkg = findCustomTabsPackage();
            if (customTabPkg != null) {
                customTab.setPackage(customTabPkg);
            }
            startActivityForResult(customTab, REQ_GOOGLE_OAUTH);
        } catch (Exception e) {
            try {
                startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(url)));
            } catch (Exception ignored) { }
        }
    }

    private String findCustomTabsPackage() {
        try {
            PackageManager pm = getPackageManager();
            Intent svc = new Intent("android.support.customtabs.action.CustomTabsService");
            java.util.List<ResolveInfo> list = pm.queryIntentServices(svc, 0);
            if (list == null || list.isEmpty()) return null;
            String fallback = null;
            for (ResolveInfo ri : list) {
                if (ri.serviceInfo == null) continue;
                String pkg = ri.serviceInfo.packageName;
                if ("com.android.chrome".equals(pkg)) return pkg;
                if (fallback == null) fallback = pkg;
            }
            return fallback;
        } catch (Exception e) {
            return null;
        }
    }

    private final class QuantroAndroidBridge {
        @JavascriptInterface
        public boolean isNativeApp() {
            return true;
        }

        @JavascriptInterface
        public String getVersionName() {
            return getInstalledVersionName();
        }

        @JavascriptInterface
        public long getVersionCode() {
            return getInstalledVersionCode();
        }

        @JavascriptInterface
        public String getPackageName() {
            return MainActivity.this.getPackageName();
        }

        @JavascriptInterface
        public boolean canInstallPackages() {
            return canInstallUnknownPackages();
        }

        @JavascriptInterface
        public void openInstallPermissionSettings() {
            mainHandler.post(() -> {
                Intent permIntent = new Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                        Uri.parse("package:" + MainActivity.this.getPackageName()));
                startActivityForResult(permIntent, REQ_INSTALL_UNKNOWN);
            });
        }

        @JavascriptInterface
        public void cancelDownload() {
            cancelRequested.set(true);
        }

        @JavascriptInterface
        public void clearWebCacheAndReload() {
            mainHandler.post(() -> {
                if (webView != null) {
                    webView.clearCache(true);
                    webView.reload();
                }
            });
        }

        @JavascriptInterface
        public boolean isScreenShieldSupported() {
            return true;
        }

        @JavascriptInterface
        public boolean setScreenShield(final boolean enabled) {
            mainHandler.post(() -> {
                if (enabled) {
                    getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
                } else {
                    getWindow().clearFlags(WindowManager.LayoutParams.FLAG_SECURE);
                }
            });
            return true;
        }

        @JavascriptInterface
        public void setKeepScreenOn(final boolean enabled) {
            mainHandler.post(() -> {
                if (enabled) {
                    getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
                } else {
                    getWindow().clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
                }
            });
        }

        @JavascriptInterface
        public boolean hasNotificationPermission() {
            if (Build.VERSION.SDK_INT < 33) return true;
            return checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED;
        }

        @JavascriptInterface
        public void requestNotificationPermission() {
            mainHandler.post(MainActivity.this::requestPostNotificationsIfNeeded);
        }

        @JavascriptInterface
        public void showNativeNotification(final String title, final String body, final String roomId,
                                           final boolean isCall, final String callId, final String callMode) {
            if (isCall) {
                QuantroNotificationHelper.showCallNotification(MainActivity.this, title, callMode, roomId, callId);
            } else {
                QuantroNotificationHelper.showMessageNotification(MainActivity.this, title, body, roomId);
            }
        }

        @JavascriptInterface
        public void cancelNativeNotification(final String tag) {
            QuantroNotificationHelper.cancelNotificationByTag(MainActivity.this, tag);
        }

        @JavascriptInterface
        public void onDecryptedNotification(final String reqId, final String title, final String body, final String roomId) {
            boolean hasReadable = body != null && !body.trim().isEmpty();
            if (hasReadable) {
                QuantroNotificationHelper.showMessageNotification(MainActivity.this, title, body, roomId);
                if (reqId != null) sDecryptSucceeded.put(reqId, Boolean.TRUE);
            }
            if (reqId != null) {
                CountDownLatch l = sPendingDecryptLatches.get(reqId);
                if (l != null) l.countDown();
            }
        }

        @JavascriptInterface
        public void startBackgroundSync() {
            mainHandler.post(() -> {
                try {
                    Intent svc = new Intent(MainActivity.this, QuantroBackgroundService.class);
                    startForegroundService(svc);
                } catch (Exception ignored) { }
            });
        }

        @JavascriptInterface
        public void stopBackgroundSync() {
            mainHandler.post(() -> {
                try {
                    stopService(new Intent(MainActivity.this, QuantroBackgroundService.class));
                } catch (Exception ignored) { }
            });
        }

        @JavascriptInterface
        public boolean hasContactsReadPermission() {
            return checkSelfPermission(Manifest.permission.READ_CONTACTS) == PackageManager.PERMISSION_GRANTED;
        }

        @JavascriptInterface
        public boolean hasContactsWritePermission() {
            return checkSelfPermission(Manifest.permission.WRITE_CONTACTS) == PackageManager.PERMISSION_GRANTED;
        }

        @JavascriptInterface
        public void requestDeviceContacts() {
            mainHandler.post(() -> {
                if (checkSelfPermission(Manifest.permission.READ_CONTACTS) == PackageManager.PERMISSION_GRANTED) {
                    loadDeviceContactsAsync();
                } else {
                    requestPermissions(new String[]{Manifest.permission.READ_CONTACTS}, REQ_CONTACTS_READ);
                }
            });
        }

        @JavascriptInterface
        public void saveContactToDevice(final String rawName, final String rawPhone, final String rawEmail) {
            final String name = rawName != null ? rawName.trim() : "";
            final String phone = rawPhone != null ? rawPhone.trim() : "";
            final String email = rawEmail != null ? rawEmail.trim() : "";
            if (name.isEmpty() || phone.isEmpty()) {
                emitDeviceContactSavedEvent("{\"ok\":false,\"error\":\"Geçerli isim ve telefon numarası gerekli.\"}");
                return;
            }
            mainHandler.post(() -> {
                if (checkSelfPermission(Manifest.permission.WRITE_CONTACTS) == PackageManager.PERMISSION_GRANTED) {
                    insertContactDirectAsync(name, phone, email);
                } else {
                    pendingContactName = name;
                    pendingContactPhone = phone;
                    pendingContactEmail = email;
                    requestPermissions(new String[]{Manifest.permission.WRITE_CONTACTS}, REQ_CONTACTS_WRITE);
                }
            });
        }

        @JavascriptInterface
        public void openNativeContactEditor(final String rawName, final String rawPhone, final String rawEmail) {
            mainHandler.post(() -> openSystemContactInsert(rawName, rawPhone, rawEmail));
        }

        @JavascriptInterface
        public String getVisibleGoogleAccounts() {
            try {
                AccountManager am = AccountManager.get(MainActivity.this);
                Account[] accounts = am != null ? am.getAccountsByType("com.google") : null;
                StringBuilder sb = new StringBuilder("[");
                if (accounts != null) {
                    boolean first = true;
                    for (Account acc : accounts) {
                        if (acc == null || acc.name == null || acc.name.trim().isEmpty()) continue;
                        if (!first) sb.append(',');
                        sb.append('"').append(escapeJson(acc.name.trim())).append('"');
                        first = false;
                    }
                }
                sb.append(']');
                return sb.toString();
            } catch (Exception e) {
                return "[]";
            }
        }

        @JavascriptInterface
        public void signInWithGoogleHint(final String email) {
            if (email == null || email.trim().isEmpty()) return;
            final String clean = email.trim();
            mainHandler.post(() -> {
                emitGoogleAuthEvent("verifying", clean);
                String modeParam = ("reset_password".equals(pendingGoogleMode)
                        || "link_google".equals(pendingGoogleMode)
                        || "change_google".equals(pendingGoogleMode))
                        ? "&mode=" + pendingGoogleMode : "";
                String grantParam = ("change_google".equals(pendingGoogleMode) && pendingGoogleChangeGrant != null && !pendingGoogleChangeGrant.isEmpty())
                        ? "&grant=" + Uri.encode(pendingGoogleChangeGrant) : "";
                launchInAppGoogleAuthSheet(APP_ORIGIN + "/api/auth?action=google_start&client=android_tab"
                        + modeParam + grantParam + "&login_hint=" + Uri.encode(clean));
            });
        }

        @JavascriptInterface
        public boolean supportsNativeGoogleCredentialManager() {
            return Build.VERSION.SDK_INT >= 34;
        }

        @JavascriptInterface
        public void startNativeGoogleSignIn(final String serverClientId, final String nonceHash) {
            mainHandler.post(() -> launchZeroChromeGoogleSignIn(serverClientId, nonceHash, "login"));
        }

        @JavascriptInterface
        public void startNativeGoogleReset(final String serverClientId, final String nonceHash) {
            mainHandler.post(() -> launchZeroChromeGoogleSignIn(serverClientId, nonceHash, "reset_password"));
        }

        @JavascriptInterface
        public void startNativeGoogleLink(final String serverClientId, final String nonceHash) {
            mainHandler.post(() -> launchZeroChromeGoogleSignIn(serverClientId, nonceHash, "link_google"));
        }

        @JavascriptInterface
        public void startNativeGoogleChange(final String serverClientId, final String nonceHash, final String changeGrant) {
            pendingGoogleChangeGrant = changeGrant != null ? changeGrant.trim() : "";
            mainHandler.post(() -> launchZeroChromeGoogleSignIn(serverClientId, nonceHash, "change_google"));
        }

        @JavascriptInterface
        public void openNativeGooglePicker() {
            pendingGoogleMode = "login";
            mainHandler.post(MainActivity.this::launchNativeGoogleAccountPicker);
        }

        @JavascriptInterface
        public void flushCookies() {
            mainHandler.post(() -> {
                try { CookieManager.getInstance().flush(); } catch (Exception ignored) { }
            });
        }

        @JavascriptInterface
        public void openGoogleOAuthSheet(final String rawUrl) {
            if (rawUrl == null || !rawUrl.startsWith(APP_ORIGIN + "/api/auth?action=google_start")) return;
            mainHandler.post(() -> launchInAppGoogleAuthSheet(rawUrl));
        }

        @JavascriptInterface
        public void openExternalUrl(final String rawUrl) {
            if (rawUrl == null || !rawUrl.startsWith(APP_ORIGIN + "/api/auth?action=google_start")) return;
            mainHandler.post(() -> launchInAppGoogleAuthSheet(rawUrl));
        }

        @JavascriptInterface
        public String getNativeSecurityCapabilities() {
            return "{\"flagSecure\":true,\"shareTarget\":true,\"tlsOnly\":true,\"nativeNotifications\":true,\"backgroundSync\":true,\"directReply\":true,\"apiLevel\":"
                    + Build.VERSION.SDK_INT + ",\"version\":\"" + escapeJson(getInstalledVersionName()) + "\"}";
        }

        @JavascriptInterface
        public void downloadAndInstallApk(final String rawUrl, final String expectedSha256, final String targetVersion) {
            cancelRequested.set(false);
            downloadExecutor.execute(() -> {
                HttpURLConnection conn = null;
                File tmpFile = null;
                try {
                    String resolvedUrl = rawUrl;
                    if (resolvedUrl != null && resolvedUrl.startsWith("/")) {
                        resolvedUrl = APP_ORIGIN + resolvedUrl;
                    }
                    URL url = new URL(resolvedUrl);
                    String host = url.getHost() != null ? url.getHost().toLowerCase(Locale.US) : "";
                    if (!"https".equalsIgnoreCase(url.getProtocol()) || !ALLOWED_APK_HOSTS.contains(host)) {
                        emitProgressJson("{\"status\":\"error\",\"percent\":0,\"message\":\"Güvenilmeyen güncelleme kaynağı reddedildi.\"}");
                        return;
                    }

                    emitProgressJson("{\"status\":\"downloading\",\"percent\":1,\"downloaded\":0,\"total\":0,\"message\":\"Güncelleme sunucusuna bağlanılıyor...\"}");

                    conn = (HttpURLConnection) url.openConnection();
                    conn.setConnectTimeout(15000);
                    conn.setReadTimeout(30000);
                    conn.setInstanceFollowRedirects(true);
                    conn.setRequestProperty("User-Agent", "QuantroMessengerAndroid/" + getInstalledVersionName());

                    int code = conn.getResponseCode();
                    if (code < 200 || code >= 300) {
                        emitProgressJson("{\"status\":\"error\",\"percent\":0,\"message\":\"İndirme başarısız (HTTP " + code + ")\"}");
                        return;
                    }

                    String finalHost = conn.getURL().getHost() != null ? conn.getURL().getHost().toLowerCase(Locale.US) : "";
                    if (!"https".equalsIgnoreCase(conn.getURL().getProtocol()) || !ALLOWED_APK_HOSTS.contains(finalHost)) {
                        emitProgressJson("{\"status\":\"error\",\"percent\":0,\"message\":\"Güvenilmeyen yönlendirme engellendi.\"}");
                        return;
                    }

                    long total = conn.getContentLengthLong();
                    File updatesDir = new File(getCacheDir(), "updates");
                    if (!updatesDir.exists()) updatesDir.mkdirs();

                    String safeVer = (targetVersion != null ? targetVersion : "latest").replaceAll("[^a-zA-Z0-9._-]", "");
                    if (safeVer.isEmpty()) safeVer = "latest";
                    File finalApk = new File(updatesDir, "quantro-messenger-" + safeVer + ".apk");
                    tmpFile = new File(updatesDir, "quantro-messenger-" + safeVer + ".tmp");

                    MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
                    long downloaded = 0;
                    long lastEmitMs = 0;

                    try (InputStream in = new BufferedInputStream(conn.getInputStream());
                         FileOutputStream out = new FileOutputStream(tmpFile)) {
                        byte[] buf = new byte[16384];
                        int n;
                        while ((n = in.read(buf)) != -1) {
                            if (cancelRequested.get()) {
                                emitProgressJson("{\"status\":\"cancelled\",\"percent\":0,\"message\":\"İndirme iptal edildi.\"}");
                                tmpFile.delete();
                                return;
                            }
                            out.write(buf, 0, n);
                            sha256.update(buf, 0, n);
                            downloaded += n;
                            long now = System.currentTimeMillis();
                            if (now - lastEmitMs >= 150) {
                                lastEmitMs = now;
                                int pct = total > 0 ? (int) Math.min(99, (downloaded * 100L) / total) : 50;
                                emitProgressJson("{\"status\":\"downloading\",\"percent\":" + pct
                                        + ",\"downloaded\":" + downloaded + ",\"total\":" + Math.max(total, 0) + "}");
                            }
                        }
                    }

                    emitProgressJson("{\"status\":\"verifying\",\"percent\":100,\"downloaded\":" + downloaded
                            + ",\"total\":" + Math.max(total, downloaded) + ",\"message\":\"SHA-256 bütünlüğü doğrulanıyor...\"}");

                    String actualHash = toHex(sha256.digest());
                    if (expectedSha256 != null && expectedSha256.trim().length() == 64) {
                        if (!actualHash.equalsIgnoreCase(expectedSha256.trim())) {
                            tmpFile.delete();
                            emitProgressJson("{\"status\":\"error\",\"percent\":0,\"message\":\"SHA-256 doğrulaması başarısız! Paket bozuk veya değiştirilmiş.\"}");
                            return;
                        }
                    }

                    if (finalApk.exists()) finalApk.delete();
                    if (!tmpFile.renameTo(finalApk)) {
                        emitProgressJson("{\"status\":\"error\",\"percent\":0,\"message\":\"APK dosyası kaydedilemedi.\"}");
                        return;
                    }

                    final File verifiedApk = finalApk;
                    mainHandler.post(() -> launchApkInstaller(verifiedApk));
                } catch (Exception e) {
                    if (tmpFile != null && tmpFile.exists()) tmpFile.delete();
                    emitProgressJson("{\"status\":\"error\",\"percent\":0,\"message\":\"" + escapeJson(e.getMessage()) + "\"}");
                } finally {
                    if (conn != null) conn.disconnect();
                }
            });
        }
    }
}
