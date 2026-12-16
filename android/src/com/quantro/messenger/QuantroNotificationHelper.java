package com.quantro.messenger;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Person;
import android.app.RemoteInput;
import android.content.Context;
import android.content.Intent;
import android.graphics.Color;
import android.media.AudioAttributes;
import android.media.RingtoneManager;
import android.net.Uri;
import android.os.Build;

/**
 * Native Android WhatsApp-Grade Notification Channels & Heads-Up / Lock-Screen Builder (v25.0)
 * - Messages channel (IMPORTANCE_HIGH): heads-up banner, MessagingStyle, Direct Reply (RemoteInput), Mark Read
 * - Calls channel (IMPORTANCE_HIGH + Ringtone + FullScreenIntent): wakes lock screen, Answer / Reject buttons
 * - Sync channel (IMPORTANCE_MIN): silent background connection channel for reliable offline delivery
 */
public final class QuantroNotificationHelper {
    public static final String CHANNEL_MESSAGES = "quantro_messages_v3";
    public static final String CHANNEL_CALLS = "quantro_calls_v3";
    public static final String CHANNEL_SYNC = "quantro_sync_v2";

    public static final String KEY_TEXT_REPLY = "quantro_key_text_reply";
    public static final String EXTRA_ACTION = "quantro_action";
    public static final String EXTRA_ROOM_ID = "quantro_room_id";
    public static final String EXTRA_CALL_ID = "quantro_call_id";
    public static final String EXTRA_CALL_MODE = "quantro_call_mode";
    public static final String EXTRA_REPLY_TEXT = "quantro_reply_text";
    public static final String EXTRA_NOTIF_ID = "quantro_notif_id";

    public static final int SYNC_NOTIFICATION_ID = 1001;

    private QuantroNotificationHelper() {}

    public static void ensureChannels(Context ctx) {
        NotificationManager nm = (NotificationManager) ctx.getSystemService(Context.NOTIFICATION_SERVICE);
        if (nm == null) return;

        // 1. High-priority Messages Channel (heads-up over other apps & lock screen)
        NotificationChannel msgCh = new NotificationChannel(
                CHANNEL_MESSAGES,
                "Mesajlar",
                NotificationManager.IMPORTANCE_HIGH
        );
        msgCh.setDescription("Gelen şifreli mesajlar için kilit ekranı ve açılır pencere bildirimleri");
        msgCh.enableLights(true);
        msgCh.setLightColor(Color.parseColor("#5B8CFF"));
        msgCh.enableVibration(true);
        msgCh.setVibrationPattern(new long[]{0, 140, 60, 140});
        msgCh.setLockscreenVisibility(Notification.VISIBILITY_PUBLIC);
        msgCh.setShowBadge(true);
        Uri msgSound = RingtoneManager.getDefaultUri(RingtoneManager.TYPE_NOTIFICATION);
        msgCh.setSound(msgSound, new AudioAttributes.Builder()
                .setUsage(AudioAttributes.USAGE_NOTIFICATION_COMMUNICATION_INSTANT)
                .setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION)
                .build());
        nm.createNotificationChannel(msgCh);

        // 2. High-priority Incoming Calls Channel (ringtone + full-screen lock-screen wake)
        NotificationChannel callCh = new NotificationChannel(
                CHANNEL_CALLS,
                "Gelen Aramalar",
                NotificationManager.IMPORTANCE_HIGH
        );
        callCh.setDescription("Gelen sesli ve görüntülü aramalar");
        callCh.enableLights(true);
        callCh.setLightColor(Color.parseColor("#22C55E"));
        callCh.enableVibration(true);
        callCh.setVibrationPattern(new long[]{0, 500, 250, 500, 250, 500});
        callCh.setLockscreenVisibility(Notification.VISIBILITY_PUBLIC);
        Uri ringSound = RingtoneManager.getDefaultUri(RingtoneManager.TYPE_RINGTONE);
        callCh.setSound(ringSound, new AudioAttributes.Builder()
                .setUsage(AudioAttributes.USAGE_NOTIFICATION_RINGTONE)
                .setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION)
                .build());
        nm.createNotificationChannel(callCh);

        // 3. Silent minimal channel for persistent background sync service
        NotificationChannel syncCh = new NotificationChannel(
                CHANNEL_SYNC,
                "Arka Plan Bağlantısı",
                NotificationManager.IMPORTANCE_MIN
        );
        syncCh.setDescription("Ekran kapalıyken ve başka uygulamalardayken anlık mesaj/arama bildirimi sağlar");
        syncCh.setShowBadge(false);
        syncCh.enableVibration(false);
        syncCh.setSound(null, null);
        syncCh.setLockscreenVisibility(Notification.VISIBILITY_SECRET);
        nm.createNotificationChannel(syncCh);
    }

    public static int notificationIdForTag(String tag) {
        if (tag == null || tag.isEmpty()) return 2001;
        return 2000 + (Math.abs(tag.hashCode()) % 50000);
    }

    public static Notification buildSyncNotification(Context ctx) {
        ensureChannels(ctx);
        Intent openIntent = new Intent(ctx, MainActivity.class);
        openIntent.addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        PendingIntent pi = PendingIntent.getActivity(
                ctx, 1001, openIntent,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE
        );
        return new Notification.Builder(ctx, CHANNEL_SYNC)
                .setSmallIcon(R.mipmap.ic_launcher)
                .setContentTitle("Quantro Messenger")
                .setContentText("Anlık bildirim bağlantısı aktif")
                .setOngoing(true)
                .setContentIntent(pi)
                .setVisibility(Notification.VISIBILITY_SECRET)
                .build();
    }

    public static void showMessageNotification(Context ctx, String senderName, String bodyText, String roomId) {
        ensureChannels(ctx);
        NotificationManager nm = (NotificationManager) ctx.getSystemService(Context.NOTIFICATION_SERVICE);
        if (nm == null) return;

        String safeTitle = (senderName == null || senderName.trim().isEmpty()) ? "Quantro Messenger" : senderName.trim();
        String safeBody = (bodyText == null || bodyText.trim().isEmpty()) ? "Yeni mesaj" : bodyText.trim();
        String safeRoom = roomId == null ? "" : roomId.trim();
        String tag = "quantro-msg-" + (safeRoom.isEmpty() ? safeTitle : safeRoom);
        int notifId = notificationIdForTag(tag);

        // Tap notification -> open exact chat room
        Intent openIntent = new Intent(ctx, MainActivity.class);
        openIntent.addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP | Intent.FLAG_ACTIVITY_CLEAR_TOP | Intent.FLAG_ACTIVITY_NEW_TASK);
        openIntent.putExtra(EXTRA_ACTION, "open-chat");
        openIntent.putExtra(EXTRA_ROOM_ID, safeRoom);
        PendingIntent contentPi = PendingIntent.getActivity(
                ctx, notifId + 1, openIntent,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE
        );

        // Action 1: Direct Inline Reply (WhatsApp style right from lock screen / shade)
        RemoteInput remoteInput = new RemoteInput.Builder(KEY_TEXT_REPLY)
                .setLabel("Hızlı yanıt yaz...")
                .build();
        Intent replyIntent = new Intent(ctx, NotificationActionReceiver.class);
        replyIntent.setAction(NotificationActionReceiver.ACTION_INLINE_REPLY);
        replyIntent.putExtra(EXTRA_ROOM_ID, safeRoom);
        replyIntent.putExtra(EXTRA_NOTIF_ID, notifId);
        int replyFlags = PendingIntent.FLAG_UPDATE_CURRENT
                | (Build.VERSION.SDK_INT >= 31 ? PendingIntent.FLAG_MUTABLE : 0);
        PendingIntent replyPi = PendingIntent.getBroadcast(ctx, notifId + 2, replyIntent, replyFlags);
        Notification.Action replyAction = new Notification.Action.Builder(
                null, "Yanıtla", replyPi
        ).addRemoteInput(remoteInput).build();

        // Action 2: Mark Read directly without opening the app
        Intent readIntent = new Intent(ctx, NotificationActionReceiver.class);
        readIntent.setAction(NotificationActionReceiver.ACTION_MARK_READ);
        readIntent.putExtra(EXTRA_ROOM_ID, safeRoom);
        readIntent.putExtra(EXTRA_NOTIF_ID, notifId);
        PendingIntent readPi = PendingIntent.getBroadcast(
                ctx, notifId + 3, readIntent,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE
        );
        Notification.Action readAction = new Notification.Action.Builder(null, "Okundu", readPi).build();

        Notification.Builder nb = new Notification.Builder(ctx, CHANNEL_MESSAGES)
                .setSmallIcon(R.mipmap.ic_launcher)
                .setColor(Color.parseColor("#5B8CFF"))
                .setContentTitle(safeTitle)
                .setContentText(safeBody)
                .setWhen(System.currentTimeMillis())
                .setShowWhen(true)
                .setAutoCancel(true)
                .setPriority(Notification.PRIORITY_HIGH)
                .setDefaults(Notification.DEFAULT_ALL)
                .setCategory(Notification.CATEGORY_MESSAGE)
                .setVisibility(Notification.VISIBILITY_PUBLIC)
                .setContentIntent(contentPi)
                .addAction(replyAction)
                .addAction(readAction);

        if (Build.VERSION.SDK_INT >= 28) {
            Person me = new Person.Builder().setName("Siz").build();
            Person sender = new Person.Builder().setName(safeTitle).build();
            Notification.MessagingStyle style = new Notification.MessagingStyle(me)
                    .addMessage(safeBody, System.currentTimeMillis(), sender);
            nb.setStyle(style);
        } else {
            nb.setStyle(new Notification.BigTextStyle().bigText(safeBody));
        }

        nm.notify(notifId, nb.build());
    }

    public static void showCallNotification(Context ctx, String callerName, String callMode, String roomId, String callId) {
        ensureChannels(ctx);
        NotificationManager nm = (NotificationManager) ctx.getSystemService(Context.NOTIFICATION_SERVICE);
        if (nm == null) return;

        String safeCaller = (callerName == null || callerName.trim().isEmpty()) ? "Quantro Arama" : callerName.trim();
        boolean isVideo = "video".equalsIgnoreCase(callMode);
        String body = isVideo ? "Gelen görüntülü arama" : "Gelen sesli arama";
        String safeRoom = roomId == null ? "" : roomId.trim();
        String safeCallId = callId == null ? "" : callId.trim();
        String tag = "quantro-call-" + (safeRoom.isEmpty() ? safeCallId : safeRoom);
        int notifId = notificationIdForTag(tag);

        Intent fullScreenIntent = new Intent(ctx, MainActivity.class);
        fullScreenIntent.addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP | Intent.FLAG_ACTIVITY_CLEAR_TOP | Intent.FLAG_ACTIVITY_NEW_TASK);
        fullScreenIntent.putExtra(EXTRA_ACTION, "open-chat");
        fullScreenIntent.putExtra(EXTRA_ROOM_ID, safeRoom);
        fullScreenIntent.putExtra(EXTRA_CALL_ID, safeCallId);
        fullScreenIntent.putExtra(EXTRA_CALL_MODE, isVideo ? "video" : "audio");
        PendingIntent fullScreenPi = PendingIntent.getActivity(
                ctx, notifId + 10, fullScreenIntent,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE
        );

        Intent answerIntent = new Intent(ctx, MainActivity.class);
        answerIntent.addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP | Intent.FLAG_ACTIVITY_CLEAR_TOP | Intent.FLAG_ACTIVITY_NEW_TASK);
        answerIntent.putExtra(EXTRA_ACTION, "answer-call");
        answerIntent.putExtra(EXTRA_ROOM_ID, safeRoom);
        answerIntent.putExtra(EXTRA_CALL_ID, safeCallId);
        answerIntent.putExtra(EXTRA_CALL_MODE, isVideo ? "video" : "audio");
        answerIntent.putExtra(EXTRA_NOTIF_ID, notifId);
        PendingIntent answerPi = PendingIntent.getActivity(
                ctx, notifId + 11, answerIntent,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE
        );

        Intent rejectIntent = new Intent(ctx, NotificationActionReceiver.class);
        rejectIntent.setAction(NotificationActionReceiver.ACTION_REJECT_CALL);
        rejectIntent.putExtra(EXTRA_ROOM_ID, safeRoom);
        rejectIntent.putExtra(EXTRA_CALL_ID, safeCallId);
        rejectIntent.putExtra(EXTRA_CALL_MODE, isVideo ? "video" : "audio");
        rejectIntent.putExtra(EXTRA_NOTIF_ID, notifId);
        PendingIntent rejectPi = PendingIntent.getBroadcast(
                ctx, notifId + 12, rejectIntent,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE
        );

        Notification notif = new Notification.Builder(ctx, CHANNEL_CALLS)
                .setSmallIcon(R.mipmap.ic_launcher)
                .setColor(Color.parseColor("#22C55E"))
                .setContentTitle(safeCaller)
                .setContentText(body)
                .setWhen(System.currentTimeMillis())
                .setShowWhen(true)
                .setOngoing(true)
                .setAutoCancel(false)
                .setPriority(Notification.PRIORITY_MAX)
                .setCategory(Notification.CATEGORY_CALL)
                .setVisibility(Notification.VISIBILITY_PUBLIC)
                .setContentIntent(fullScreenPi)
                .setFullScreenIntent(fullScreenPi, true)
                .addAction(new Notification.Action.Builder(null, "Cevapla", answerPi).build())
                .addAction(new Notification.Action.Builder(null, "Reddet", rejectPi).build())
                .build();

        notif.flags |= Notification.FLAG_INSISTENT;
        nm.notify(notifId, notif);
    }

    public static void cancelNotificationByTag(Context ctx, String tag) {
        NotificationManager nm = (NotificationManager) ctx.getSystemService(Context.NOTIFICATION_SERVICE);
        if (nm == null || tag == null || tag.isEmpty()) return;
        nm.cancel(notificationIdForTag(tag));
    }

    public static void cancelNotificationById(Context ctx, int id) {
        NotificationManager nm = (NotificationManager) ctx.getSystemService(Context.NOTIFICATION_SERVICE);
        if (nm != null && id > 0) nm.cancel(id);
    }
}
