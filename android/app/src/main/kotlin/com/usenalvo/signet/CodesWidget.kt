package com.usenalvo.signet

import android.app.AlarmManager
import android.app.PendingIntent
import android.appwidget.AppWidgetManager
import android.appwidget.AppWidgetProvider
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.os.SystemClock
import android.view.View
import android.widget.RemoteViews

/**
 * Home-screen widget. Codes are hidden until tapped; a tap shows the current
 * codes with a countdown, and they are hidden again when that period ends.
 * Widgets can't run code every second, so the countdown is a Chronometer the
 * launcher animates, and the hide is an alarm (which Android may deliver a
 * few seconds late; the countdown makes an expired code obvious).
 */
class CodesWidget : AppWidgetProvider() {
    override fun onUpdate(context: Context, manager: AppWidgetManager, ids: IntArray) {
        render(context, manager, ids, revealed = false)
    }

    override fun onReceive(context: Context, intent: Intent) {
        super.onReceive(context, intent)
        val manager = AppWidgetManager.getInstance(context)
        val ids = manager.getAppWidgetIds(ComponentName(context, CodesWidget::class.java))
        when (intent.action) {
            ACTION_REVEAL -> render(context, manager, ids, revealed = true)
            ACTION_HIDE -> render(context, manager, ids, revealed = false)
        }
    }

    companion object {
        private const val ACTION_REVEAL = "com.usenalvo.signet.widget.REVEAL"
        private const val ACTION_HIDE = "com.usenalvo.signet.widget.HIDE"
        private val ROWS = listOf(
            Triple(R.id.row0, R.id.name0, R.id.code0),
            Triple(R.id.row1, R.id.name1, R.id.code1),
            Triple(R.id.row2, R.id.name2, R.id.code2),
            Triple(R.id.row3, R.id.name3, R.id.code3),
        )

        private fun broadcast(context: Context, action: String, req: Int) = PendingIntent.getBroadcast(
            context, req, Intent(context, CodesWidget::class.java).setAction(action),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        private fun format(code: String) = when (code.length) {
            6 -> "${code.substring(0, 3)} ${code.substring(3)}"
            8 -> "${code.substring(0, 4)} ${code.substring(4)}"
            else -> code
        }

        fun render(context: Context, manager: AppWidgetManager, ids: IntArray, revealed: Boolean) {
            if (ids.isEmpty()) return
            val accounts = WidgetStore.load(context).take(ROWS.size)
            val views = RemoteViews(context.packageName, R.layout.widget_codes)
            val now = System.currentTimeMillis()

            views.setViewVisibility(R.id.empty, if (accounts.isEmpty()) View.VISIBLE else View.GONE)
            ROWS.forEachIndexed { i, (row, name, code) ->
                val a = accounts.getOrNull(i)
                views.setViewVisibility(row, if (a == null) View.GONE else View.VISIBLE)
                if (a != null) {
                    views.setTextViewText(name, a.label)
                    views.setTextViewText(code, if (revealed) format(Totp.code(a, now)) else "••• •••")
                }
            }

            // All widget accounts share the earliest period end as their expiry.
            val expiresAt = accounts.minOfOrNull { (now / (it.period * 1000L) + 1) * it.period * 1000L } ?: now
            val showCountdown = revealed && accounts.isNotEmpty()
            views.setViewVisibility(R.id.countdown, if (showCountdown) View.VISIBLE else View.GONE)
            views.setViewVisibility(R.id.hint, if (showCountdown || accounts.isEmpty()) View.GONE else View.VISIBLE)
            if (showCountdown) {
                views.setChronometer(R.id.countdown, SystemClock.elapsedRealtime() + (expiresAt - now), null, true)
                views.setChronometerCountDown(R.id.countdown, true)
            }

            val tap = if (accounts.isEmpty()) {
                PendingIntent.getActivity(context, 0, Intent(context, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
            } else {
                broadcast(context, ACTION_REVEAL, 1)
            }
            views.setOnClickPendingIntent(R.id.root, tap)
            manager.updateAppWidget(ids, views)

            val alarms = context.getSystemService(AlarmManager::class.java)
            val hide = broadcast(context, ACTION_HIDE, 2)
            alarms.cancel(hide)
            if (showCountdown) {
                if (alarms.canScheduleExactAlarms()) alarms.setExact(AlarmManager.RTC, expiresAt, hide)
                else alarms.set(AlarmManager.RTC, expiresAt, hide)
            }
        }
    }
}
