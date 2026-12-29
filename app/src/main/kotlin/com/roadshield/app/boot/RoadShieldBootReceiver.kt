package com.roadshield.app.boot

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import com.roadshield.app.data.RoadShieldRepository
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import org.koin.core.context.GlobalContext

/**
 * Starts the VPN automatically after device boot when the user enabled Always-On auto-connect
 * and Android VPN consent was previously granted.
 */
class RoadShieldBootReceiver : BroadcastReceiver() {
    override fun onReceive(
        context: Context,
        intent: Intent?,
    ) {
        val action = intent?.action ?: return
        if (action != Intent.ACTION_BOOT_COMPLETED && action != Intent.ACTION_LOCKED_BOOT_COMPLETED) {
            return
        }
        val repo = runCatching { GlobalContext.getOrNull()?.get<RoadShieldRepository>() }.getOrNull() ?: return
        val pendingResult = goAsync()
        CoroutineScope(Dispatchers.IO).launch {
            try {
                repo.connectIfAutoBootEnabled()
            } finally {
                pendingResult.finish()
            }
        }
    }
}
