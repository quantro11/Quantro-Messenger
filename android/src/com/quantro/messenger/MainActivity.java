package com.quantro.messenger;

import android.Manifest;
import android.annotation.SuppressLint;
import android.app.Activity;
import android.content.Intent;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.provider.Settings;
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
import java.util.Arrays;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Quantro Messenger Android Host Activity (v21.0.0)
 * - Hardened obsidian WebView hosting https://quantro-messenger.vercel.app
 * - WebRTC camera/microphone + file attachment chooser support
 * - Native In-App APK Auto-Updater Bridge (window.QuantroAndroid) with
 *   allowlisted HTTPS download, streaming progress events, SHA-256 verification,
 *   and FileProvider-backed PackageInstaller launch.
 */
public final class MainActivity extends Activity {
    private static final String APP_ORIGIN = "https://quantro-messenger.vercel.app";
    private static final int REQ_FILE_CHOOSER = 4101;
    private static final int REQ_RUNTIME_PERMS = 4102;
    private static final int REQ_INSTALL_UNKNOWN = 4103;
    private static final Set<String> ALLOWED_APK_HOSTS = new HashSet<>(Arrays.asList(
            "quantro-messenger.vercel.app",
            "quantro-messenger-site.vercel.app",
            "github.com",
            "objects.githubusercontent.com",
            "release-assets.githubusercontent.com"
    ));

    private WebView webView;
    private ValueCallback<Uri[]> filePathCallback;
    private PermissionRequest pendingWebPermission;
    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private final ExecutorService downloadExecutor = Executors.newSingleThreadExecutor();
    private final AtomicBoolean cancelRequested = new AtomicBoolean(false);
    private volatile File pendingInstallApk = null;

    @SuppressLint({"SetJavaScriptEnabled", "AddJavascriptInterface"})
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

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

        String startUrl = APP_ORIGIN;
        Intent intent = getIntent();
        if (intent != null && intent.getData() != null
                && "https".equalsIgnoreCase(intent.getData().getScheme())
                && "quantro-messenger.vercel.app".equalsIgnoreCase(intent.getData().getHost())) {
            startUrl = intent.getData().toString();
        }
        webView.loadUrl(startUrl);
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
        super.onActivityResult(requestCode, resultCode, data);
    }

    private String getInstalledVersionName() {
        try {
            PackageInfo pi = getPackageManager().getPackageInfo(getPackageName(), 0);
            return pi.versionName != null ? pi.versionName : "21.0.0";
        } catch (Exception e) {
            return "21.0.0";
        }
    }

    private long getInstalledVersionCode() {
        try {
            PackageInfo pi = getPackageManager().getPackageInfo(getPackageName(), 0);
            if (Build.VERSION.SDK_INT >= 28) return pi.getLongVersionCode();
            return pi.versionCode;
        } catch (Exception e) {
            return 21000L;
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
        public String getNativeSecurityCapabilities() {
            return "{\"flagSecure\":true,\"shareTarget\":true,\"tlsOnly\":true,\"apiLevel\":" + Build.VERSION.SDK_INT + ",\"version\":\"" + escapeJson(getInstalledVersionName()) + "\"}";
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

                    // Re-check final redirected host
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
