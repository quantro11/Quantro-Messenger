package com.quantro.messenger;

import android.app.Notification;
import android.app.Service;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.os.Build;
import android.os.IBinder;
import android.webkit.CookieManager;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/**
 * Quantro Native Background Notification Sync Service (v25.0)
 * - Guarantees WhatsApp-style notifications when user is on home screen, in another app, or phone screen is locked/off.
 * - Uses the WebView's encrypted HttpOnly session cookie (zero credentials duplicated).
 * - Automatically stays idle while MainActivity is in foreground (zero redundant network calls).
 */
public final class QuantroBackgroundService extends Service {
    private static final String APP_ORIGIN = "https://quantro-messenger.vercel.app";

    private ScheduledExecutorService scheduler;
    private final Map<String, String> lastSeenRoomStamp = new HashMap<>();
    private final Set<String> seenSignalIds = new HashSet<>();
    private boolean initializedRooms = false;
    private String signalCursor = "";

    @Override
    public void onCreate() {
        super.onCreate();
        Notification notif = QuantroNotificationHelper.buildSyncNotification(this);
        if (Build.VERSION.SDK_INT >= 29) {
            startForeground(
                    QuantroNotificationHelper.SYNC_NOTIFICATION_ID,
                    notif,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC
            );
        } else {
            startForeground(QuantroNotificationHelper.SYNC_NOTIFICATION_ID, notif);
        }
        scheduler = Executors.newSingleThreadScheduledExecutor();
        scheduler.scheduleWithFixedDelay(this::pollOnceSafe, 3, 5, TimeUnit.SECONDS);
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        return START_STICKY;
    }

    @Override
    public void onDestroy() {
        if (scheduler != null) {
            scheduler.shutdownNow();
            scheduler = null;
        }
        super.onDestroy();
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }

    private void pollOnceSafe() {
        try {
            // Skip polling when user is actively inside the app (WebView handles live SSE directly)
            if (MainActivity.isForeground()) {
                return;
            }
            String cookie = CookieManager.getInstance().getCookie(APP_ORIGIN);
            if (cookie == null || !cookie.contains("q_sess=")) {
                return;
            }
            pollCallSignals(cookie);
            pollRoomMessages(cookie);
        } catch (Exception ignored) {
        }
    }

    private void pollCallSignals(String cookie) {
        try {
            String qs = signalCursor.isEmpty()
                    ? "/api/realtime?mode=poll"
                    : "/api/realtime?mode=poll&since=" + URLEncoder.encode(signalCursor, "UTF-8");
            String raw = httpGetJson(APP_ORIGIN + qs, cookie);
            if (raw == null || raw.isEmpty()) return;
            JSONObject obj = new JSONObject(raw);
            String nextCursor = obj.optString("cursor", "");
            if (!nextCursor.isEmpty()) signalCursor = nextCursor;

            JSONArray signals = obj.optJSONArray("signals");
            if (signals == null) return;
            for (int i = 0; i < signals.length(); i++) {
                JSONObject row = signals.optJSONObject(i);
                if (row == null) continue;
                String id = row.optString("id", "");
                if (!id.isEmpty() && !seenSignalIds.add(id)) continue;
                if (seenSignalIds.size() > 300) seenSignalIds.clear();

                String sigType = row.optString("signal_type", "");
                String roomId = row.optString("room_id", "");
                String senderName = row.optString("sender_name", "Quantro");
                JSONObject payload = row.optJSONObject("payload");
                String callId = payload != null ? payload.optString("callId", "") : "";
                String mode = payload != null ? payload.optString("mode", "audio") : "audio";
                boolean isReneg = payload != null && payload.optBoolean("renegotiate", false);

                if ("offer".equals(sigType) && !isReneg) {
                    QuantroNotificationHelper.showCallNotification(this, senderName, mode, roomId, callId);
                } else if ("hangup".equals(sigType) || "reject".equals(sigType)) {
                    QuantroNotificationHelper.cancelNotificationByTag(this, "quantro-call-" + roomId);
                }
            }
        } catch (Exception ignored) {
        }
    }

    private void pollRoomMessages(String cookie) {
        try {
            String raw = httpGetJson(APP_ORIGIN + "/api/rooms?resource=rooms", cookie);
            if (raw == null || raw.isEmpty()) return;
            JSONObject obj = new JSONObject(raw);
            JSONArray rooms = obj.optJSONArray("rooms");
            if (rooms == null) return;

            for (int i = 0; i < rooms.length(); i++) {
                JSONObject r = rooms.optJSONObject(i);
                if (r == null) continue;
                String roomId = r.optString("room_id", "");
                if (roomId.isEmpty()) continue;
                String lastAt = r.optString("last_at", "");
                int unread = r.optInt("unread_count", 0);
                boolean muted = r.optBoolean("muted", false);
                String stamp = lastAt + "|" + unread;
                String prev = lastSeenRoomStamp.put(roomId, stamp);

                if (!initializedRooms) continue;
                if (muted || unread <= 0) continue;
                if (prev != null && prev.equals(stamp)) continue;

                boolean isDirect = r.optBoolean("is_direct", true);
                String title = isDirect
                        ? r.optString("other_name", r.optString("room_name", "Quantro"))
                        : r.optString("room_name", "Quantro Grup");
                String attType = r.optString("last_attachment_type", "");
                String lastMsg = r.optString("last_message", "");
                String lastSenderId = r.optString("last_sender_id", r.optString("other_id", ""));

                // Priority 1: Ask live WebView to decrypt QRSA1 locally on-device so outside-app notification shows the EXACT readable text!
                if (lastMsg.startsWith("QRSA1:") && MainActivity.decryptAndNotifyViaWebView(roomId, title, lastMsg, lastSenderId, attType)) {
                    continue;
                }

                String preview;
                if ("image".equals(attType)) preview = "Fotoğraf";
                else if ("video".equals(attType)) preview = "Video";
                else if ("audio".equals(attType)) preview = "Sesli mesaj";
                else if ("file".equals(attType)) preview = "Belge";
                else if (lastMsg.startsWith("QRSA1:") || lastMsg.startsWith("QRSA_KEY:")) preview = "Yeni şifreli mesaj";
                else if (!lastMsg.trim().isEmpty()) preview = lastMsg.trim();
                else preview = "Yeni mesaj";

                QuantroNotificationHelper.showMessageNotification(this, title, preview, roomId);
            }
            initializedRooms = true;
        } catch (Exception ignored) {
        }
    }

    private static String httpGetJson(String fullUrl, String cookie) {
        HttpURLConnection conn = null;
        try {
            URL url = new URL(fullUrl);
            conn = (HttpURLConnection) url.openConnection();
            conn.setRequestMethod("GET");
            conn.setConnectTimeout(10000);
            conn.setReadTimeout(10000);
            conn.setRequestProperty("Cookie", cookie);
            conn.setRequestProperty("Origin", APP_ORIGIN);
            conn.setRequestProperty("Accept", "application/json");
            int code = conn.getResponseCode();
            if (code < 200 || code >= 300) return null;
            StringBuilder sb = new StringBuilder();
            try (BufferedReader br = new BufferedReader(new InputStreamReader(conn.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = br.readLine()) != null) sb.append(line);
            }
            return sb.toString();
        } catch (Exception e) {
            return null;
        } finally {
            if (conn != null) conn.disconnect();
        }
    }
}
