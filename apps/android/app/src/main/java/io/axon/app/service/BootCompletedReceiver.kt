package io.axon.app.service

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import io.axon.app.security.KeystoreVault

class BootCompletedReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        if (action != Intent.ACTION_BOOT_COMPLETED && action != Intent.ACTION_MY_PACKAGE_REPLACED) {
            return
        }
        runCatching {
            val vault = KeystoreVault(context.applicationContext)
            val profile = vault.loadProfile()
            if (profile.autoStartOnBoot && vault.hasDeviceIdentity() && profile.isReadyToConnect()) {
                AxonForegroundService.start(context.applicationContext)
            }
        }
    }
}
