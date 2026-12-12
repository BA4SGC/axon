package io.axon.app.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.wifi.WifiManager
import android.os.Build
import android.os.IBinder
import android.os.SystemClock
import androidx.core.app.NotificationCompat
import io.axon.app.AxonApplication
import io.axon.app.MainActivity
import io.axon.app.R
import io.axon.app.model.AxonUiState
import io.axon.app.state.AxonNotificationSink
import io.axon.app.state.AxonRepository
import java.util.concurrent.atomic.AtomicInteger

class AxonForegroundService : Service(), AxonNotificationSink {
    private lateinit var repository: AxonRepository
    private lateinit var notificationManager: NotificationManager
    private var connectivityManager: ConnectivityManager? = null
    private var multicastLock: WifiManager.MulticastLock? = null
    private var networkCallbackRegistered: Boolean = false
    private var screenReceiverRegistered: Boolean = false
    private var lastNetworkSignalMs: Long = 0L
    private var currentNetworkHandle: Long? = null
    private var lastConnectedNetworkHandle: Long? = null
    private var lostSinceLastAvailable: Boolean = false
    private val dynamicNotificationId = AtomicInteger(2000)

    private val networkCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            val netHandle = network.networkHandle
            val shouldSignal = lostSinceLastAvailable ||
                (lastConnectedNetworkHandle != null && lastConnectedNetworkHandle != netHandle)
            currentNetworkHandle = netHandle
            lastConnectedNetworkHandle = netHandle
            lostSinceLastAvailable = false
            val caps = connectivityManager?.getNetworkCapabilities(network)
            updateMulticastLock(caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true)
            if (shouldSignal) {
                signalNetworkChangedImmediate()
            }
        }

        override fun onLost(network: Network) {
            if (currentNetworkHandle == network.networkHandle) {
                currentNetworkHandle = null
                lostSinceLastAvailable = true
                releaseMulticastLock()
                signalNetworkChangedDebounced()
            }
        }

        override fun onCapabilitiesChanged(network: Network, caps: NetworkCapabilities) {
            val isWifi = caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
            updateMulticastLock(isWifi)
        }
    }

    private val screenReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            when (intent?.action) {
                Intent.ACTION_SCREEN_OFF -> repository.setHeartbeatIntervalSecs(50)
                Intent.ACTION_SCREEN_ON -> repository.setHeartbeatIntervalSecs(25)
            }
        }
    }

    override fun onCreate() {
        super.onCreate()
        repository = (application as AxonApplication).repository
        notificationManager = getSystemService(NotificationManager::class.java)
        connectivityManager = getSystemService(ConnectivityManager::class.java)
        createNotificationChannels()
        repository.attachNotificationSink(this)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            repository.stopNativeClient()
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return START_NOT_STICKY
        }

        val notification = buildServiceNotification(repository.uiState.value)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            startForeground(
                SERVICE_NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC
            )
        } else {
            startForeground(SERVICE_NOTIFICATION_ID, notification)
        }

        registerSystemHooks()
        repository.startNativeClient()
        return START_STICKY
    }

    override fun onDestroy() {
        unregisterSystemHooks()
        releaseMulticastLock()
        repository.attachNotificationSink(null)
        repository.stopNativeClient()
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onServiceStateChanged(state: AxonUiState) {
        notificationManager.notify(SERVICE_NOTIFICATION_ID, buildServiceNotification(state))
    }

    override fun onImMessageNotification(
        senderUserId: String,
        conversationId: String,
        text: String
    ) {
        val openIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            putExtra(EXTRA_TARGET_TAB, TAB_CHAT)
        }
        val pi = PendingIntent.getActivity(
            this,
            101,
            openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val n = NotificationCompat.Builder(this, CHANNEL_IM)
            .setSmallIcon(R.drawable.ic_axon_notification)
            .setContentTitle("Axon E2EE (${senderUserId.take(10)})")
            .setContentText(text.take(120))
            .setPriority(NotificationCompat.PRIORITY_DEFAULT)
            .setAutoCancel(true)
            .setContentIntent(pi)
            .build()
        notificationManager.notify(dynamicNotificationId.incrementAndGet(), n)
    }

    override fun onApprovalPromptNotification(
        askId: String,
        title: String,
        detail: String,
        riskLevel: Int
    ) {
        val openIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            putExtra(EXTRA_TARGET_TAB, TAB_APPROVALS)
        }
        val pi = PendingIntent.getActivity(
            this,
            102,
            openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val riskLabel = when (riskLevel) {
            3 -> "HIGH RISK"
            2 -> "MEDIUM RISK"
            else -> "APPROVAL"
        }
        val n = NotificationCompat.Builder(this, CHANNEL_APPROVAL)
            .setSmallIcon(R.drawable.ic_axon_notification)
            .setContentTitle("[$riskLabel] $title")
            .setContentText(detail.take(140))
            .setStyle(NotificationCompat.BigTextStyle().bigText(detail))
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setCategory(NotificationCompat.CATEGORY_ALARM)
            .setAutoCancel(true)
            .setContentIntent(pi)
            .build()
        notificationManager.notify(askId.hashCode(), n)
    }

    private fun signalNetworkChangedImmediate() {
        lastNetworkSignalMs = SystemClock.elapsedRealtime()
        repository.notifyNetworkChanged()
    }

    private fun signalNetworkChangedDebounced() {
        val now = SystemClock.elapsedRealtime()
        if (now - lastNetworkSignalMs < 600L) {
            return
        }
        lastNetworkSignalMs = now
        repository.notifyNetworkChanged()
    }

    private fun registerSystemHooks() {
        if (!networkCallbackRegistered) {
            runCatching {
                val cm = connectivityManager
                val initialHandle = cm?.activeNetwork?.networkHandle
                currentNetworkHandle = initialHandle
                lastConnectedNetworkHandle = initialHandle
                lostSinceLastAvailable = false
                cm?.registerDefaultNetworkCallback(networkCallback)
                networkCallbackRegistered = true
                val caps = cm?.getNetworkCapabilities(cm.activeNetwork)
                updateMulticastLock(caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true)
            }
        }
        if (!screenReceiverRegistered) {
            val filter = IntentFilter().apply {
                addAction(Intent.ACTION_SCREEN_OFF)
                addAction(Intent.ACTION_SCREEN_ON)
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                registerReceiver(screenReceiver, filter, RECEIVER_NOT_EXPORTED)
            } else {
                registerReceiver(screenReceiver, filter)
            }
            screenReceiverRegistered = true
        }
    }

    private fun unregisterSystemHooks() {
        if (networkCallbackRegistered) {
            runCatching { connectivityManager?.unregisterNetworkCallback(networkCallback) }
            networkCallbackRegistered = false
        }
        if (screenReceiverRegistered) {
            runCatching { unregisterReceiver(screenReceiver) }
            screenReceiverRegistered = false
        }
    }

    private fun updateMulticastLock(enable: Boolean) {
        if (enable && repository.uiState.value.profile.enableMdns && !repository.uiState.value.profile.relayOnly) {
            if (multicastLock == null) {
                val wifi = applicationContext.getSystemService(WifiManager::class.java)
                multicastLock = wifi?.createMulticastLock("axon-mdns")?.apply {
                    setReferenceCounted(false)
                }
            }
            if (multicastLock?.isHeld == false) {
                runCatching { multicastLock?.acquire() }
            }
        } else {
            releaseMulticastLock()
        }
    }

    private fun releaseMulticastLock() {
        if (multicastLock?.isHeld == true) {
            runCatching { multicastLock?.release() }
        }
    }

    private fun createNotificationChannels() {
        val serviceChannel = NotificationChannel(
            CHANNEL_SERVICE,
            getString(R.string.channel_service_name),
            NotificationManager.IMPORTANCE_LOW
        )
        val approvalChannel = NotificationChannel(
            CHANNEL_APPROVAL,
            getString(R.string.channel_approval_name),
            NotificationManager.IMPORTANCE_HIGH
        )
        val imChannel = NotificationChannel(
            CHANNEL_IM,
            getString(R.string.channel_im_name),
            NotificationManager.IMPORTANCE_DEFAULT
        )
        notificationManager.createNotificationChannels(
            listOf(serviceChannel, approvalChannel, imChannel)
        )
    }

    private fun buildServiceNotification(state: AxonUiState): Notification {
        val openIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val openPi = PendingIntent.getActivity(
            this,
            100,
            openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val stopIntent = Intent(this, AxonForegroundService::class.java).apply {
            action = ACTION_STOP
        }
        val stopPi = PendingIntent.getService(
            this,
            103,
            stopIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val statusText = buildString {
            append(state.activeHostPathLabel())
            append(" | HB ")
            append(state.heartbeatIntervalSecs)
            append("s")
            if (state.pendingApprovalCount > 0) {
                append(" | ")
                append(state.pendingApprovalCount)
                append(" approval(s) waiting")
            }
        }
        return NotificationCompat.Builder(this, CHANNEL_SERVICE)
            .setSmallIcon(R.drawable.ic_axon_notification)
            .setContentTitle(if (state.relayConnected) "Axon Connected (E2EE)" else "Axon Connecting...")
            .setContentText(statusText)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setContentIntent(openPi)
            .addAction(0, "Stop", stopPi)
            .build()
    }

    companion object {
        const val SERVICE_NOTIFICATION_ID = 1001
        const val CHANNEL_SERVICE = "axon_service_channel"
        const val CHANNEL_APPROVAL = "axon_approval_channel"
        const val CHANNEL_IM = "axon_im_channel"
        const val ACTION_START = "io.axon.app.action.START"
        const val ACTION_STOP = "io.axon.app.action.STOP"
        const val EXTRA_TARGET_TAB = "target_tab"
        const val TAB_CHAT = 0
        const val TAB_TERMINAL = 1
        const val TAB_AGENT = 2
        const val TAB_APPROVALS = 2
        const val TAB_SETTINGS = 3

        fun start(context: Context) {
            val intent = Intent(context, AxonForegroundService::class.java).apply {
                action = ACTION_START
            }
            context.startForegroundService(intent)
        }

        fun stop(context: Context) {
            val intent = Intent(context, AxonForegroundService::class.java).apply {
                action = ACTION_STOP
            }
            context.startService(intent)
        }
    }
}
