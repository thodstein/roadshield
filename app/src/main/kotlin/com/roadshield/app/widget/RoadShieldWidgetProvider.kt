package com.roadshield.app.widget

import android.app.PendingIntent
import android.appwidget.AppWidgetManager
import android.appwidget.AppWidgetProvider
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.graphics.Color
import android.widget.RemoteViews
import androidx.core.content.ContextCompat
import com.roadshield.app.MainActivity
import com.roadshield.app.R
import com.roadshield.app.runtime.ConnectionState
import com.roadshield.app.runtime.VpnRuntime
import com.roadshield.app.vpn.RoadShieldVpnService

/**
 * Home screen widget displaying current RoadShield connection state and providing a 1-tap toggle.
 */
class RoadShieldWidgetProvider : AppWidgetProvider() {
    override fun onUpdate(
        context: Context,
        appWidgetManager: AppWidgetManager,
        appWidgetIds: IntArray,
    ) {
        updateAll(context)
    }

    override fun onReceive(
        context: Context,
        intent: Intent,
    ) {
        super.onReceive(context, intent)
        if (intent.action == ACTION_TOGGLE) {
            val state = VpnRuntime.state.value
            if (state == ConnectionState.CONNECTED || state == ConnectionState.CONNECTING) {
                runCatching {
                    ContextCompat.startForegroundService(context, RoadShieldVpnService.disconnectIntent(context))
                }
            } else {
                val launch =
                    Intent(context, MainActivity::class.java)
                        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
                        .putExtra(MainActivity.EXTRA_TILE_CONNECT, true)
                runCatching { context.startActivity(launch) }
            }
            updateAll(context)
        }
    }

    companion object {
        const val ACTION_TOGGLE = "com.roadshield.app.widget.ACTION_TOGGLE"

        fun updateAll(context: Context) {
            val manager = AppWidgetManager.getInstance(context)
            val component = ComponentName(context, RoadShieldWidgetProvider::class.java)
            val ids = manager.getAppWidgetIds(component)
            if (ids.isEmpty()) return

            val state = VpnRuntime.state.value
            val activeChannel = VpnRuntime.activeChannel.value
            val translate: (String) -> String = {
                com.roadshield.app.i18n.UiStrings
                    .translate(it)
            }
            val (rawStatusText, statusColor, rawButtonText) =
                when (state) {
                    ConnectionState.CONNECTED -> Triple("Подключено", Color.parseColor("#22C55E"), "Выкл")
                    ConnectionState.CONNECTING -> Triple("Подключение…", Color.parseColor("#F59E0B"), "Стоп")
                    ConnectionState.SEARCHING -> Triple("Поиск маршрута…", Color.parseColor("#F59E0B"), "Стоп")
                    ConnectionState.DISCONNECTED -> Triple("Отключено", Color.parseColor("#94A3B8"), "Вкл")
                }
            val statusText = translate(rawStatusText)
            val buttonText = translate(rawButtonText)
            val channelText =
                translate(
                    if (state == ConnectionState.CONNECTED && activeChannel.isNotBlank()) {
                        activeChannel
                    } else if (state == ConnectionState.DISCONNECTED) {
                        "Готов к подключению"
                    } else {
                        "Определение канала…"
                    },
                )

            val openAppIntent =
                PendingIntent.getActivity(
                    context,
                    40,
                    Intent(context, MainActivity::class.java)
                        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP),
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
                )
            val toggleIntent =
                PendingIntent.getBroadcast(
                    context,
                    41,
                    Intent(context, RoadShieldWidgetProvider::class.java).setAction(ACTION_TOGGLE),
                    PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
                )

            ids.forEach { appWidgetId ->
                val views = RemoteViews(context.packageName, R.layout.widget_roadshield)
                views.setTextViewText(R.id.widget_status, statusText)
                views.setTextColor(R.id.widget_status, statusColor)
                views.setTextViewText(R.id.widget_channel, channelText)
                views.setTextViewText(R.id.widget_toggle_btn, buttonText)
                views.setOnClickPendingIntent(R.id.widget_root, openAppIntent)
                views.setOnClickPendingIntent(R.id.widget_toggle_btn, toggleIntent)
                manager.updateAppWidget(appWidgetId, views)
            }
        }
    }
}
