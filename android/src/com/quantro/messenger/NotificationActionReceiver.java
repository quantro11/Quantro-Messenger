package com.quantro.messenger;

import android.app.RemoteInput;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.os.Bundle;
import android.webkit.CookieManager;

import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Handles background notification buttons directly from lock screen / notification shade:
 * - Okundu (marks room read via Zero-Trust BFF cookie without launching UI)
 * - Reddet (sends WebRTC reject signal directly to /api/realtime)
 * - Yanıtla (delivers RemoteInput text to live WebView for E2EE encryption & sending)
 */
public final class NotificationActionReceiver extends BroadcastReceiver {
    public static final String ACTION_MARK_READ = "com.quantro.messenger.ACTION_MARK_READ";
    public static final String ACTION_REJECT_CALL = "com.quantro.messenger.ACTION_REJECT_CALL";
    public static final String ACTION_INLINE_REPLY = "com.quantro.messenger.ACTION_INLINE_REPLY";

    private static final String APP_ORIGIN = "https://quantro-messenger.vercel.app";
    private static final ExecutorService IO_EXEC = Executors.newSingleThreadExecutor();

    @Override
    public void onReceive(final Context context, final Intent intent) {
        if (intent == null || intent.getAction() == null) return;
        final String action = intent.getAction();
        final String roomId = intent.getStringExtra(QuantroNotificationHelper.EXTRA_ROOM_ID);
        final String callId = intent.getStringExtra(QuantroNotificationHelper.EXTRA_CALL_ID);
        final String callMode = intent.getStringExtra(QuantroNotificationHelper.EXTRA_CALL_MODE);
        final int notifId = intent.getIntExtra(QuantroNotificationHelper.EXTRA_NOTIF_ID, 0);

        if (notifId > 0) {
            QuantroNotificationHelper.cancelNotificationById(context, notifId);
        }

        if (ACTION_MARK_READ.equals(action)) {
            MainActivity.dispatchNativeActionIfAlive("mark-read", roomId, "", "", "");
            if (roomId != null && !roomId.isEmpty()) {
                IO_EXEC.execute(() -> {
                    HttpURLConnection conn = null;
                    try {
                        String cookie = CookieManager.getInstance().getCookie(APP_ORIGIN);
                        if (cookie == null || cookie.isEmpty()) return;
                        URL u = new URL(APP_ORIGIN + "/api/messages?room_id=" + URLEncoder.encode(roomId, "UTF-8") + "&limit=1");
                        conn = (HttpURLConnection) u.openConnection();
                        conn.setRequestMethod("GET");
                        conn.setConnectTimeout(10000);
                        conn.setReadTimeout(10000);
                        conn.setRequestProperty("Cookie", cookie);
                        conn.setRequestProperty("Origin", APP_ORIGIN);
                        conn.getResponseCode();
                    } catch (Exception ignored) {
                    } finally {
                        if (conn != null) conn.disconnect();
                    }
                });
            }
            return;
        }

        if (ACTION_REJECT_CALL.equals(action)) {
            MainActivity.dispatchNativeActionIfAlive("reject-call", roomId, callId, callMode, "");
            if (roomId != null && !roomId.isEmpty() && callId != null && !callId.isEmpty()) {
                IO_EXEC.execute(() -> {
                    HttpURLConnection conn = null;
                    try {
                        String cookie = CookieManager.getInstance().getCookie(APP_ORIGIN);
                        if (cookie == null || cookie.isEmpty()) return;
                        URL u = new URL(APP_ORIGIN + "/api/realtime");
                        conn = (HttpURLConnection) u.openConnection();
                        conn.setRequestMethod("POST");
                        conn.setDoOutput(true);
                        conn.setConnectTimeout(10000);
                        conn.setReadTimeout(10000);
                        conn.setRequestProperty("Content-Type", "application/json; charset=utf-8");
                        conn.setRequestProperty("Cookie", cookie);
                        conn.setRequestProperty("Origin", APP_ORIGIN);
                        String mode = "video".equalsIgnoreCase(callMode) ? "video" : "audio";
                        String body = "{\"action\":\"call_signal\",\"room_id\":\"" + esc(roomId)
                                + "\",\"signal_type\":\"reject\",\"payload\":{\"type\":\"reject\",\"callId\":\""
                                + esc(callId) + "\",\"roomId\":\"" + esc(roomId) + "\",\"mode\":\"" + mode + "\"}}";
                        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
                        try (OutputStream os = conn.getOutputStream()) {
                            os.write(bytes);
                        }
                        conn.getResponseCode();
                    } catch (Exception ignored) {
                    } finally {
                        if (conn != null) conn.disconnect();
                    }
                });
            }
            return;
        }

        if (ACTION_INLINE_REPLY.equals(action)) {
            Bundle remoteInput = RemoteInput.getResultsFromIntent(intent);
            CharSequence seq = remoteInput != null ? remoteInput.getCharSequence(QuantroNotificationHelper.KEY_TEXT_REPLY) : null;
            String replyText = seq != null ? seq.toString().trim() : "";
            if (replyText.isEmpty()) return;
            // Prefer encrypting & sending through live WebView so 100% E2EE is guaranteed
            boolean handled = MainActivity.dispatchNativeActionIfAlive("quick-reply", roomId, "", "", replyText);
            if (!handled) {
                Intent open = new Intent(context, MainActivity.class);
                open.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_SINGLE_TOP | Intent.FLAG_ACTIVITY_CLEAR_TOP);
                open.putExtra(QuantroNotificationHelper.EXTRA_ACTION, "quick-reply");
                open.putExtra(QuantroNotificationHelper.EXTRA_ROOM_ID, roomId);
                open.putExtra(QuantroNotificationHelper.EXTRA_REPLY_TEXT, replyText);
                context.startActivity(open);
            }
        }
    }

    private static String esc(String s) {
        if (s == null) return "";
        return s.replace("\\", "\\\\").replace("\"", "\\\"");
    }
}
