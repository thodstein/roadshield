package com.roadshield.app

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import com.roadshield.app.ui.RoadShieldApp
import com.roadshield.app.ui.RoadShieldViewModel
import com.roadshield.app.ui.theme.RoadShieldTheme
import org.koin.androidx.viewmodel.ext.android.viewModel

class MainActivity : FragmentActivity() {
    private val viewModel: RoadShieldViewModel by viewModel()
    private var pendingConnect = false

    private val vpnConsentLauncher =
        registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { result ->
            val wasPending = pendingConnect
            pendingConnect = false
            if (!wasPending) return@registerForActivityResult
            if (result.resultCode == RESULT_OK) {
                viewModel.connect()
            } else {
                viewModel.showMessage(getString(R.string.vpn_permission_denied))
            }
        }

    private val notificationPermissionLauncher =
        registerForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
            if (!granted) viewModel.showMessage(getString(R.string.notice_permission))
        }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            val profile by viewModel.profile.collectAsState()
            androidx.compose.runtime.SideEffect {
                val dark = profile.darkTheme
                val barColor = android.graphics.Color.parseColor(if (dark) "#070B10" else "#F4F7FB")
                window.statusBarColor = barColor
                window.navigationBarColor = barColor
                androidx.core.view.WindowInsetsControllerCompat(window, window.decorView).apply {
                    isAppearanceLightStatusBars = !dark
                    isAppearanceLightNavigationBars = !dark
                }
            }
            RoadShieldTheme(darkTheme = profile.darkTheme, accentColor = profile.accentColor) {
                RoadShieldApp(
                    vm = viewModel,
                    onConnectRequested = ::requestConnect,
                    onOpenWifi = ::openCaptivePortal,
                    onRequestBiometric = ::requestBiometric,
                )
            }
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
                notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }
        handleTileIntent(intent)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleTileIntent(intent)
    }

    private fun handleTileIntent(intent: Intent?) {
        if (intent?.getBooleanExtra(EXTRA_TILE_CONNECT, false) == true) {
            intent.removeExtra(EXTRA_TILE_CONNECT)
            requestConnect()
        }
        intent?.data?.let { uri ->
            val scheme = uri.scheme?.lowercase()
            if (scheme == "roadshield-sync" && uri.host == "pair") {
                viewModel.handleSyncPairingUri(uri.toString())
                intent.data = null
            } else if (scheme in setOf("vless", "hy2", "hysteria2", "tuic", "trojan", "ss", "ssh")) {
                viewModel.importServerUris(uri.toString())
                intent.data = null
            }
        }
    }

    private fun requestConnect() {
        val prepareIntent = VpnService.prepare(this)
        if (prepareIntent != null) {
            pendingConnect = true
            vpnConsentLauncher.launch(prepareIntent)
        } else {
            viewModel.connect()
        }
    }

    private fun openCaptivePortal() {
        val portalIntent = Intent(ConnectivityManager.ACTION_CAPTIVE_PORTAL_SIGN_IN).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        val launched = runCatching { startActivity(portalIntent) }.isSuccess
        if (!launched) {
            runCatching { startActivity(Intent(Settings.ACTION_WIFI_SETTINGS)) }
        }
    }

    private fun requestBiometric() {
        val authenticators =
            BiometricManager.Authenticators.BIOMETRIC_STRONG or
                BiometricManager.Authenticators.BIOMETRIC_WEAK
        val canAuthenticate = BiometricManager.from(this).canAuthenticate(authenticators)
        if (canAuthenticate != BiometricManager.BIOMETRIC_SUCCESS) {
            viewModel.showMessage("Биометрия недоступна на устройстве")
            return
        }
        val prompt =
            BiometricPrompt(
                this,
                ContextCompat.getMainExecutor(this),
                object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        super.onAuthenticationSucceeded(result)
                        viewModel.unlockSettings()
                    }

                    override fun onAuthenticationError(
                        errorCode: Int,
                        errString: CharSequence,
                    ) {
                        super.onAuthenticationError(errorCode, errString)
                        if (errorCode != BiometricPrompt.ERROR_NEGATIVE_BUTTON && errorCode != BiometricPrompt.ERROR_USER_CANCELED) {
                            viewModel.showMessage("Ошибка биометрии: $errString")
                        }
                    }
                },
            )
        val info =
            BiometricPrompt.PromptInfo
                .Builder()
                .setTitle("RoadShield")
                .setSubtitle("Доступ к настройкам и ключам")
                .setNegativeButtonText("Отмена")
                .setAllowedAuthenticators(authenticators)
                .build()
        prompt.authenticate(info)
    }

    companion object {
        const val EXTRA_TILE_CONNECT = "tile_connect"
    }
}
