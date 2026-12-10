package com.l3nzo.nexus

import android.content.Intent
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification

/**
 * Parses incoming SMS notifications containing `L3NZO-WAKE:<token>` when the device
 * is offline from the WebSocket relay, and forwards verified tokens to NexusBridgeService.
 */
class NexusSmsListenerService : NotificationListenerService() {
    override fun onNotificationPosted(sbn: StatusBarNotification?) {
        val extras = sbn?.notification?.extras ?: return
        val text = extras.getCharSequence("android.text")?.toString() ?: return
        val idx = text.indexOf("L3NZO-WAKE:")
        if (idx == -1) return

        val prefs = getSharedPreferences("l3nzo_nexus_prefs", MODE_PRIVATE)
        if (prefs.getBoolean("is_shut_down", false)) {
            // Strict Full Shutdown guardrail: ignore offline SMS tokens while shut down
            return
        }

        val token = text.substring(idx).trim()
        val intent = Intent(this, NexusBridgeService::class.java).apply {
            action = "com.l3nzo.nexus.PROCESS_SMS_WAKE"
            putExtra("sms_token", token)
        }
        startForegroundService(intent)
    }
}

