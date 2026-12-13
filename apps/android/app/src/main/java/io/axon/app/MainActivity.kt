package io.axon.app

import android.Manifest
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.mutableIntStateOf
import androidx.core.content.ContextCompat
import io.axon.app.service.AxonForegroundService
import io.axon.app.ui.AxonAppRoot
import io.axon.app.ui.theme.AxonTheme

class MainActivity : ComponentActivity() {
    private val selectedTabState = mutableIntStateOf(AxonForegroundService.TAB_SETTINGS)

    private val notificationPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        requestNotificationPermissionIfNeeded()

        val repo = (application as AxonApplication).repository
        val initialTab = intent?.getIntExtra(AxonForegroundService.EXTRA_TARGET_TAB, -1) ?: -1
        if (initialTab in 0..3) {
            selectedTabState.intValue = initialTab
        } else if (repo.uiState.value.hasIdentity && repo.uiState.value.profile.isReadyToConnect()) {
            selectedTabState.intValue = AxonForegroundService.TAB_CHAT
            AxonForegroundService.start(this)
        }

        setContent {
            AxonTheme {
                AxonAppRoot(
                    repository = repo,
                    selectedTab = selectedTabState.intValue,
                    onSelectTab = { selectedTabState.intValue = it }
                )
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        val tab = intent.getIntExtra(AxonForegroundService.EXTRA_TARGET_TAB, -1)
        if (tab in 0..3) {
            selectedTabState.intValue = tab
        }
    }

    private fun requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(
                this,
                Manifest.permission.POST_NOTIFICATIONS
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) {
                notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }
    }
}
