package com.l3nzo.nexus

import android.app.AlarmManager
import android.app.PendingIntent
import android.app.Service
import android.content.ContentValues
import android.content.Context
import android.content.Intent
import android.media.RingtoneManager
import android.os.IBinder
import android.provider.AlarmClock
import android.provider.CalendarContract
import android.speech.tts.TextToSpeech
import java.text.SimpleDateFormat
import java.util.Calendar
import java.util.Locale

/**
 * Official Android companion bridge using AlarmManager.setAlarmClock, CalendarContract,
 * and TextToSpeech. Never bypasses lock-screen PIN/biometrics and never accesses mic/camera.
 */
class NexusBridgeService : Service(), TextToSpeech.OnInitListener {
    private var tts: TextToSpeech? = null
    @Volatile
    private var isShutDown: Boolean = false

    override fun onCreate() {
        super.onCreate()
        tts = TextToSpeech(this, this)
    }

    override fun onInit(status: Int) {
        if (status == TextToSpeech.SUCCESS) {
            tts?.language = Locale.US
        }
    }

    override fun onBind(intent: Intent?): IBinder? = null

    fun setNodeShutDown(shutDown: Boolean) {
        isShutDown = shutDown
        if (shutDown) {
            stopSelf()
        }
    }

    private fun sanitizeField(input: String, maxLen: Int = 500): String {
        return input
            .replace(Regex("<[^>]*>"), "")
            .replace(Regex("[\\u0000-\\u001F\\u007F]"), "")
            .trim()
            .take(maxLen)
    }

    /**
     * Schedules an exact 12-hour AM/PM alarm via AlarmManager.setAlarmClock
     * (works while screen is locked and device is in Do Not Disturb / silent).
     */
    fun setAlarmClock12h(time12h: String, label: String): Boolean {
        if (isShutDown) return false
        val safeLabel = sanitizeField(label, 500)

        val sdf = SimpleDateFormat("h:mm a", Locale.US)
        val parsed = sdf.parse(time12h.trim().uppercase(Locale.US)) ?: return false
        val parsedCal = Calendar.getInstance().apply { time = parsed }

        val target = Calendar.getInstance().apply {
            set(Calendar.HOUR_OF_DAY, parsedCal.get(Calendar.HOUR_OF_DAY))
            set(Calendar.MINUTE, parsedCal.get(Calendar.MINUTE))
            set(Calendar.SECOND, 0)
            set(Calendar.MILLISECOND, 0)
            if (timeInMillis <= System.currentTimeMillis()) {
                add(Calendar.DAY_OF_MONTH, 1)
            }
        }

        val alarmManager = getSystemService(Context.ALARM_SERVICE) as AlarmManager
        val showIntent = PendingIntent.getActivity(
            this,
            0,
            Intent(AlarmClock.ACTION_SHOW_ALARMS),
            PendingIntent.FLAG_IMMUTABLE
        )
        val fireIntent = PendingIntent.getBroadcast(
            this,
            target.timeInMillis.toInt(),
            Intent("com.l3nzo.nexus.ALARM_FIRED").putExtra("label", safeLabel),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        val info = AlarmManager.AlarmClockInfo(target.timeInMillis, showIntent)
        alarmManager.setAlarmClock(info, fireIntent)
        return true
    }

    /**
     * Inserts an event into the user's Android calendar via CalendarContract.
     */
    fun insertCalendarEvent(title: String, startMillis: Long, notes: String): Boolean {
        if (isShutDown) return false
        val safeTitle = sanitizeField(title, 500)
        val safeNotes = sanitizeField(notes, 500)

        val values = ContentValues().apply {
            put(CalendarContract.Events.DTSTART, startMillis)
            put(CalendarContract.Events.DTEND, startMillis + 30 * 60 * 1000L)
            put(CalendarContract.Events.TITLE, safeTitle)
            put(CalendarContract.Events.DESCRIPTION, safeNotes)
            put(CalendarContract.Events.CALENDAR_ID, 1L)
            put(CalendarContract.Events.EVENT_TIMEZONE, Calendar.getInstance().timeZone.id)
        }
        val uri = contentResolver.insert(CalendarContract.Events.CONTENT_URI, values)
        return uri != null
    }

    /**
     * Plays standard alarm ringtone, sets incoming wake caller UI name (`~SenderName (L3NZO-NEXUS)`),
     * and announces `Urgent wake call from ~SenderName` via TTS.
     */
    fun triggerWakeRingAndTts(senderName: String, ttsAnnouncement: String) {
        if (isShutDown) return
        val cleanSender = sanitizeField(senderName, 50).ifBlank { "Friend" }
        val callerDisplay = "~$cleanSender (L3NZO-NEXUS)"
        val spokenText = sanitizeField(ttsAnnouncement, 500).ifBlank { "Urgent wake call from ~$cleanSender" }
        val wakeUiIntent = Intent("com.l3nzo.nexus.INCOMING_WAKE_CALL").apply {
            putExtra("caller_name", callerDisplay)
            putExtra("tts_announcement", spokenText)
        }
        sendBroadcast(wakeUiIntent)

        val uri = RingtoneManager.getDefaultUri(RingtoneManager.TYPE_ALARM)
        RingtoneManager.getRingtone(applicationContext, uri)?.play()
        tts?.speak(spokenText, TextToSpeech.QUEUE_FLUSH, null, "l3nzo_wake_utterance")
    }

    override fun onDestroy() {
        tts?.stop()
        tts?.shutdown()
        super.onDestroy()
    }
}

