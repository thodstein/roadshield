package com.roadshield.app.tile

import android.app.PendingIntent
import android.content.Intent
import android.graphics.drawable.Icon
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import androidx.core.content.ContextCompat
import com.roadshield.app.MainActivity
import com.roadshield.app.R
import com.roadshield.app.runtime.ConnectionState
import com.roadshield.app.runtime.VpnRuntime
import com.roadshield.app.vpn.RoadShieldVpnService

/**
 * Quick Settings tile: toggles RoadShield VPN from the notification shade.
 * When connected — disconnects immediately; when disconnected — opens the app to connect
 * (VPN consent may be required on the first run).
 */
class RoadShieldTileService : TileService() {
    override fun onStartListening() {
        super.onStartListening()
        updateTile()
    }

    override fun onClick() {
        super.onClick()
        val state = VpnRuntime.state.value
        if (state == ConnectionState.CONNECTED || state == ConnectionState.CONNECTING) {
            ContextCompat.startForegroundService(this, RoadShieldVpnService.disconnectIntent(this))
        } else {
            val intent =
                Intent(this, MainActivity::class.java)
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP)
                    .putExtra(MainActivity.EXTRA_TILE_CONNECT, true)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                val pending =
                    PendingIntent.getActivity(
                        this,
                        10,
                        intent,
                        PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
                    )
                startActivityAndCollapse(pending)
            } else {
                @Suppress("DEPRECATION")
                startActivityAndCollapse(intent)
            }
        }
        updateTile()
    }

    private fun updateTile() {
        val tile = qsTile ?: return
        val state = VpnRuntime.state.value
        tile.state = if (state == ConnectionState.CONNECTED) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        tile.label = getString(R.string.tile_label)
        tile.icon = Icon.createWithResource(this, R.drawable.ic_tile_shield)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.subtitle =
                com.roadshield.app.i18n.UiStrings.translate(
                    when (state) {
                        ConnectionState.CONNECTED -> "Подключено"
                        ConnectionState.CONNECTING -> "Подключение…"
                        ConnectionState.SEARCHING -> "Поиск маршрута…"
                        ConnectionState.DISCONNECTED -> "Отключено"
                    },
                )
        }
        tile.updateTile()
    }
}
