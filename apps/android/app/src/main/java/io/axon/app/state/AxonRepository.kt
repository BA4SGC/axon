package io.axon.app.state

import android.content.Context
import io.axon.app.model.AgentInfoItem
import io.axon.app.model.AgentStreamLine
import io.axon.app.model.AxonConnectionProfile
import io.axon.app.model.AxonUiState
import io.axon.app.model.ChatMessageItem
import io.axon.app.model.DiscoveredLanPeerItem
import io.axon.app.model.FriendItem
import io.axon.app.model.GroupItem
import io.axon.app.model.PeerPathState
import io.axon.app.model.SavedHostItem
import io.axon.app.model.TerminalModes
import io.axon.app.model.TerminalSessionItem
import io.axon.app.nativebridge.AxonNative
import io.axon.app.security.KeystoreVault
import io.axon.app.service.AxonForegroundService
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject

interface AxonNotificationSink {
    fun onServiceStateChanged(state: AxonUiState)
    fun onImMessageNotification(senderUserId: String, conversationId: String, text: String)
    fun onApprovalPromptNotification(askId: String, title: String, detail: String, riskLevel: Int)
}

class AxonRepository(private val appContext: Context) {
    private val vault = KeystoreVault(appContext)
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val terminalBuffer = TerminalBuffer()
    private val lifecycleLock = Any()

    @Volatile
    private var clientHandle: Long = 0L

    @Volatile
    private var notificationSink: AxonNotificationSink? = null

    private var pollJob: Job? = null
    private var statusJob: Job? = null

    private val _uiState = MutableStateFlow(AxonUiState())
    val uiState: StateFlow<AxonUiState> = _uiState.asStateFlow()

    init {
        val profile = vault.loadProfile()
        val ids = runCatching { vault.readIdentityIds() }.getOrNull()
        val savedAgentTimelines = vault.loadAgentTimelines()
        _uiState.value = AxonUiState(
            profile = profile,
            hasIdentity = vault.hasDeviceIdentity(),
            userId = ids?.first ?: "",
            deviceId = ids?.second ?: "",
            agentTimelineByHost = savedAgentTimelines
        )
    }

    fun attachNotificationSink(sink: AxonNotificationSink?) {
        notificationSink = sink
        sink?.onServiceStateChanged(_uiState.value)
    }

    fun clearBanner() {
        _uiState.update { it.copy(bannerMessage = null) }
    }

    suspend fun generateNewIdentity(): Result<Unit> = withContext(Dispatchers.IO) {
        runCatching {
            AxonNative.ensureLoaded()
            val userJson = AxonNative.generateUserJson()
            val userObj = JSONObject(userJson)
            val secretHex = userObj.getString("user_secret_hex")
            val deviceJson = AxonNative.provisionDeviceJson(
                userSecretHex = secretHex,
                role = 2,
                validSecs = 31_536_000L,
                certSeq = 1L
            )
            vault.saveUserJson(userJson)
            vault.saveDeviceIdentityJson(deviceJson)
            val devObj = JSONObject(deviceJson)
            _uiState.update {
                it.copy(
                    hasIdentity = true,
                    userId = devObj.optString("user_id", ""),
                    deviceId = devObj.optString("device_id", ""),
                    bannerMessage = "Generated & sealed identity in Android Keystore"
                )
            }
        }
    }

    suspend fun importUserSecretAndProvision(userSecretHex: String): Result<Unit> =
        withContext(Dispatchers.IO) {
            runCatching {
                AxonNative.ensureLoaded()
                val cleaned = userSecretHex.trim().lowercase()
                val certSeq = (System.currentTimeMillis() / 1000L).coerceAtLeast(2L)
                val deviceJson = AxonNative.provisionDeviceJson(
                    userSecretHex = cleaned,
                    role = 2,
                    validSecs = 31_536_000L,
                    certSeq = certSeq
                )
                vault.saveDeviceIdentityJson(deviceJson)
                val devObj = JSONObject(deviceJson)
                val userObj = JSONObject()
                    .put("user_id", devObj.optString("user_id", ""))
                    .put("user_secret_hex", cleaned)
                vault.saveUserJson(userObj.toString())
                _uiState.update {
                    it.copy(
                        hasIdentity = true,
                        userId = devObj.optString("user_id", ""),
                        deviceId = devObj.optString("device_id", ""),
                        bannerMessage = "Provisioned client device & sealed in Android Keystore"
                    )
                }
            }
        }

    suspend fun importDeviceBundleJson(deviceBundleJson: String): Result<Unit> =
        withContext(Dispatchers.IO) {
            runCatching {
                val obj = JSONObject(deviceBundleJson.trim())
                val uid = obj.getString("user_id")
                val did = obj.getString("device_id")
                vault.saveDeviceIdentityJson(obj.toString())
                _uiState.update {
                    it.copy(
                        hasIdentity = true,
                        userId = uid,
                        deviceId = did,
                        bannerMessage = "Imported device identity & sealed in Android Keystore"
                    )
                }
            }
        }

    suspend fun exportMyContactCard(): Result<String> = withContext(Dispatchers.IO) {
        runCatching {
            AxonNative.ensureLoaded()
            val devJson = vault.loadDeviceIdentityJson()
                ?: error("No device identity found")
            val name = _uiState.value.profile.displayName.ifBlank { "Axon Android" }
            AxonNative.exportContactCardJson(devJson, name)
        }
    }

    suspend fun exportSealedUserSecretHex(): Result<String?> = withContext(Dispatchers.IO) {
        runCatching {
            val raw = vault.loadUserJson() ?: return@runCatching null
            JSONObject(raw).optString("user_secret_hex", "").ifBlank { null }
        }
    }

    fun updateProfile(profile: AxonConnectionProfile) {
        val prev = _uiState.value.profile
        val prevHost = prev.defaultHostDeviceId.trim()
        val nextHost = profile.defaultHostDeviceId.trim()
        val hostChanged = prevHost != nextHost
        val transportChanged = prev.relayAddr.trim() != profile.relayAddr.trim() ||
            prev.resolvedServerName() != profile.resolvedServerName() ||
            prev.relayPubKeyHex.trim() != profile.relayPubKeyHex.trim() ||
            prev.spkiPinHex.trim() != profile.spkiPinHex.trim() ||
            prev.useWebPki != profile.useWebPki ||
            prev.inviteCode.trim() != profile.inviteCode.trim() ||
            prev.enableLan != profile.enableLan ||
            prev.enableMdns != profile.enableMdns
        vault.saveProfile(profile)
        if (hostChanged) {
            terminalBuffer.clear()
        }
        _uiState.update { st ->
            if (hostChanged) {
                st.copy(
                    profile = profile,
                    terminalSessions = emptyList(),
                    activeTerminalSessionId = null,
                    terminalOutputText = "",
                    terminalErrorBanner = null,
                    agents = emptyList(),
                    agentsCheckedHostId = null,
                    activeTaskId = st.activeTaskIdByHost[nextHost],
                    bannerMessage = "已保存配置并切换目标主机"
                )
            } else {
                st.copy(profile = profile, bannerMessage = "已保存连接配置")
            }
        }
        if (transportChanged) {
            restartOrStartServiceIfReady(forceRestart = true)
        } else {
            val h = clientHandle
            if (h == 0L) {
                restartOrStartServiceIfReady(forceRestart = false)
            } else if (nextHost.isNotEmpty() && profile.staticLanAddr.isNotBlank()) {
                scope.launch {
                    runCatching {
                        AxonNative.addStaticLanPeer(h, nextHost, profile.staticLanAddr.trim())
                    }
                }
            }
        }
    }

    fun selectHost(deviceId: String) {
        val prevHost = _uiState.value.profile.defaultHostDeviceId.trim()
        val updated = _uiState.value.profile.withSelectedHost(deviceId)
        val nextHost = updated.defaultHostDeviceId.trim()
        if (nextHost.isEmpty()) {
            return
        }
        vault.saveProfile(updated)
        if (prevHost != nextHost) {
            terminalBuffer.clear()
        }
        val selectedName = updated.selectedHost()?.name ?: nextHost.take(8)
        _uiState.update { st ->
            st.copy(
                profile = updated,
                terminalSessions = if (prevHost != nextHost) emptyList() else st.terminalSessions,
                activeTerminalSessionId = if (prevHost != nextHost) null else st.activeTerminalSessionId,
                terminalOutputText = if (prevHost != nextHost) "" else st.terminalOutputText,
                terminalErrorBanner = null,
                agents = if (prevHost != nextHost) emptyList() else st.agents,
                agentsCheckedHostId = if (prevHost != nextHost) null else st.agentsCheckedHostId,
                activeTaskId = if (prevHost != nextHost) st.activeTaskIdByHost[nextHost] else st.activeTaskId,
                bannerMessage = "已切换主机: $selectedName"
            )
        }
        val h = clientHandle
        if (h != 0L && updated.staticLanAddr.isNotBlank()) {
            scope.launch {
                runCatching {
                    AxonNative.addStaticLanPeer(h, nextHost, updated.staticLanAddr.trim())
                }
            }
        }
    }

    fun upsertHost(name: String, deviceId: String, staticLanAddr: String = "", select: Boolean = true) {
        val cleanedId = deviceId.trim()
        if (cleanedId.isEmpty()) {
            return
        }
        val prevHost = _uiState.value.profile.defaultHostDeviceId.trim()
        val updated = _uiState.value.profile.withUpsertedHost(
            SavedHostItem(
                deviceId = cleanedId,
                name = name.trim(),
                staticLanAddr = staticLanAddr.trim()
            ),
            select = select
        )
        val nextHost = updated.defaultHostDeviceId.trim()
        val hostChanged = prevHost != nextHost
        vault.saveProfile(updated)
        if (hostChanged) {
            terminalBuffer.clear()
        }
        _uiState.update { st ->
            st.copy(
                profile = updated,
                terminalSessions = if (hostChanged) emptyList() else st.terminalSessions,
                activeTerminalSessionId = if (hostChanged) null else st.activeTerminalSessionId,
                terminalOutputText = if (hostChanged) "" else st.terminalOutputText,
                terminalErrorBanner = null,
                agents = if (hostChanged) emptyList() else st.agents,
                agentsCheckedHostId = if (hostChanged) null else st.agentsCheckedHostId,
                activeTaskId = if (hostChanged) st.activeTaskIdByHost[nextHost] else st.activeTaskId,
                bannerMessage = "已保存主机 ${name.trim().ifEmpty { cleanedId.take(8) }}"
            )
        }
        val h = clientHandle
        if (h != 0L && staticLanAddr.isNotBlank()) {
            scope.launch {
                runCatching {
                    AxonNative.addStaticLanPeer(h, cleanedId, staticLanAddr.trim())
                }
            }
        }
    }

    fun removeHost(deviceId: String) {
        val prevHost = _uiState.value.profile.defaultHostDeviceId.trim()
        val updated = _uiState.value.profile.withRemovedHost(deviceId)
        val hostChanged = prevHost != updated.defaultHostDeviceId.trim()
        vault.saveProfile(updated)
        if (hostChanged) {
            terminalBuffer.clear()
        }
        _uiState.update { st ->
            st.copy(
                profile = updated,
                terminalSessions = if (hostChanged) emptyList() else st.terminalSessions,
                activeTerminalSessionId = if (hostChanged) null else st.activeTerminalSessionId,
                terminalOutputText = if (hostChanged) "" else st.terminalOutputText,
                agents = if (hostChanged) emptyList() else st.agents,
                agentsCheckedHostId = if (hostChanged) null else st.agentsCheckedHostId,
                bannerMessage = "已移除主机"
            )
        }
    }

    fun addDiscoveredLanHost(peer: DiscoveredLanPeerItem) {
        val firstAddr = peer.addrs.firstOrNull().orEmpty()
        val name = if (firstAddr.isNotEmpty()) {
            "内网主机 ${firstAddr.substringBefore(':')}"
        } else {
            "内网主机 ${peer.deviceId.take(6)}"
        }
        upsertHost(name = name, deviceId = peer.deviceId, staticLanAddr = "", select = true)
    }

    fun restartOrStartServiceIfReady(forceRestart: Boolean = false) {
        val st = _uiState.value
        if (!st.hasIdentity || !st.profile.isReadyToConnect()) {
            return
        }
        if (clientHandle != 0L) {
            if (forceRestart) {
                scope.launch {
                    stopNativeClient()
                    startNativeClient()
                }
            }
        } else {
            runCatching { AxonForegroundService.start(appContext) }
        }
    }

    suspend fun importConfigBundleJson(rawJson: String): Result<Unit> = withContext(Dispatchers.IO) {
        runCatching {
            val obj = JSONObject(rawJson.trim())
            val prev = _uiState.value.profile
            val prevHost = prev.defaultHostDeviceId.trim()
            val prevDeviceId = _uiState.value.deviceId
            val merged = prev.mergeFromImportJson(obj.toString())
            val nextHost = merged.defaultHostDeviceId.trim()
            val hostChanged = prevHost != nextHost
            vault.saveProfile(merged)
            val identityObj = obj.optJSONObject("identity_json")
                ?: obj.optJSONObject("device_identity")
            val userSecret = obj.optString("user_secret_hex", "").trim()
            var identityChanged = false
            if (identityObj != null) {
                importDeviceBundleJson(identityObj.toString()).getOrThrow()
                identityChanged = _uiState.value.deviceId != prevDeviceId
            } else if (userSecret.isNotEmpty()) {
                importUserSecretAndProvision(userSecret).getOrThrow()
                identityChanged = true
            }
            val transportChanged = identityChanged ||
                prev.relayAddr.trim() != merged.relayAddr.trim() ||
                prev.resolvedServerName() != merged.resolvedServerName() ||
                prev.relayPubKeyHex.trim() != merged.relayPubKeyHex.trim() ||
                prev.spkiPinHex.trim() != merged.spkiPinHex.trim() ||
                prev.useWebPki != merged.useWebPki ||
                prev.inviteCode.trim() != merged.inviteCode.trim()
            if (hostChanged) {
                terminalBuffer.clear()
            }
            _uiState.update { st ->
                if (hostChanged) {
                    st.copy(
                        profile = merged,
                        terminalSessions = emptyList(),
                        activeTerminalSessionId = null,
                        terminalOutputText = "",
                        terminalErrorBanner = null,
                        agents = emptyList(),
                        agentsCheckedHostId = null,
                        activeTaskId = st.activeTaskIdByHost[nextHost],
                        bannerMessage = "已导入配置并自动连接"
                    )
                } else {
                    st.copy(
                        profile = merged,
                        bannerMessage = "已导入配置并自动连接"
                    )
                }
            }
            if (transportChanged || clientHandle == 0L) {
                restartOrStartServiceIfReady(forceRestart = transportChanged)
            } else {
                val h = clientHandle
                if (h != 0L && nextHost.isNotEmpty() && merged.staticLanAddr.isNotBlank()) {
                    runCatching {
                        AxonNative.addStaticLanPeer(h, nextHost, merged.staticLanAddr.trim())
                    }
                }
            }
            Unit
        }
    }

    fun startNativeClient(): Result<Unit> {
        synchronized(lifecycleLock) {
            if (clientHandle != 0L) {
                return Result.success(Unit)
            }
            return runCatching {
                AxonNative.ensureLoaded()
                val deviceJson = vault.loadDeviceIdentityJson()
                    ?: error("Generate or import an Axon identity in Settings first")
                val profile = vault.loadProfile()
                require(profile.isReadyToConnect()) {
                    "Configure Relay address, Relay PubKey, and SPKI pin (or WebPKI) in Settings"
                }
                val configJson = profile.toConfigJson(deviceJson)
                val dataDir = vault.dataDirPath(appContext)
                val handle = AxonNative.createClient(dataDir, configJson)
                try {
                    AxonNative.startClient(handle)
                } catch (t: Throwable) {
                    AxonNative.destroyClient(handle)
                    throw t
                }
                clientHandle = handle
                _uiState.update {
                    it.copy(
                        serviceRunning = true,
                        profile = profile,
                        bannerMessage = "Axon background engine started"
                    )
                }
                startEventLoopLocked(handle)
                notificationSink?.onServiceStateChanged(_uiState.value)
                Unit
            }.onFailure { err ->
                _uiState.update {
                    it.copy(
                        serviceRunning = false,
                        bannerMessage = "Start failed: ${err.message}"
                    )
                }
            }
        }
    }

    fun stopNativeClient() {
        val handleToDestroy: Long
        synchronized(lifecycleLock) {
            pollJob?.cancel()
            pollJob = null
            statusJob?.cancel()
            statusJob = null
            handleToDestroy = clientHandle
            clientHandle = 0L
        }
        if (handleToDestroy != 0L) {
            runCatching { AxonNative.stopClient(handleToDestroy) }
            runCatching { AxonNative.destroyClient(handleToDestroy) }
        }
        _uiState.update {
            it.copy(
                serviceRunning = false,
                relayConnected = false,
                activeTerminalSessionId = null,
                bannerMessage = "Axon background engine stopped"
            )
        }
        notificationSink?.onServiceStateChanged(_uiState.value)
    }

    private fun startEventLoopLocked(handle: Long) {
        pollJob?.cancel()
        pollJob = scope.launch {
            while (isActive && clientHandle == handle) {
                val envJson = runCatching { AxonNative.pollEventJson(handle, 400) }.getOrNull()
                if (envJson != null) {
                    val result = AxonEventReducer.reduceEnvelope(
                        current = _uiState.value,
                        envelopeJson = envJson,
                        terminalBuffer = terminalBuffer
                    )
                    _uiState.value = result.state
                    notificationSink?.onServiceStateChanged(result.state)
                    for (effect in result.sideEffects) {
                        handleSideEffect(effect)
                    }
                }
            }
        }

        statusJob?.cancel()
        statusJob = scope.launch {
            refreshFriendsInternal(handle)
            while (isActive && clientHandle == handle) {
                refreshStatusInternal(handle)
                delay(4_000L)
            }
        }
    }

    private fun handleSideEffect(effect: EventSideEffect) {
        when (effect) {
            is EventSideEffect.NotifyImMessage -> {
                notificationSink?.onImMessageNotification(
                    effect.senderUserId,
                    effect.conversationId,
                    effect.text
                )
            }
            is EventSideEffect.NotifyApprovalPrompt -> {
                notificationSink?.onApprovalPromptNotification(
                    effect.askId,
                    effect.title,
                    effect.detail,
                    effect.riskLevel
                )
            }
            EventSideEffect.RefreshFriendsAndStatus -> {
                scope.launch {
                    val h = clientHandle
                    if (h != 0L) {
                        refreshStatusInternal(h)
                        refreshFriendsInternal(h)
                    }
                }
            }
            EventSideEffect.DrainMailbox -> {
                scope.launch {
                    val h = clientHandle
                    if (h != 0L) {
                        val pulled = runCatching { AxonNative.drainMailbox(h, 5_000) }.getOrDefault(0)
                        if (pulled > 0) {
                            loadAllMessageHistoryInternal(h)
                            _uiState.update {
                                it.copy(
                                    lastPulledMailboxCount = pulled,
                                    mailboxPendingCount = 0,
                                    bannerMessage = "已同步 $pulled 条离线消息"
                                )
                            }
                        }
                    }
                }
            }
            EventSideEffect.PersistAgentHistory -> {
                scope.launch {
                    vault.saveAgentTimelines(_uiState.value.agentTimelineByHost)
                }
            }
        }
    }

    private fun refreshStatusInternal(handle: Long) {
        val raw = runCatching { AxonNative.getStatusJson(handle) }.getOrNull() ?: return
        val obj = runCatching { JSONObject(raw) }.getOrNull() ?: return
        val pathsObj = obj.optJSONObject("paths")
        val parsedPaths = mutableMapOf<String, PeerPathState>()
        if (pathsObj != null) {
            val keys = pathsObj.keys()
            while (keys.hasNext()) {
                val peer = keys.next()
                val info = pathsObj.optJSONObject(peer) ?: continue
                parsedPaths[peer] = PeerPathState(
                    peerDeviceId = peer,
                    pathKind = info.optString("kind", "CloudRelay"),
                    lanAddr = if (info.isNull("lan_addr")) null else info.optString("lan_addr"),
                    rttMs = if (info.isNull("rtt_ms")) null else info.optInt("rtt_ms")
                )
            }
        }
        val discoveredArr = obj.optJSONArray("discovered_lan_peers")
        val localDeviceId = obj.optString("device_id", _uiState.value.deviceId)
        val discoveredPeers = mutableListOf<DiscoveredLanPeerItem>()
        if (discoveredArr != null) {
            for (i in 0 until discoveredArr.length()) {
                val p = discoveredArr.optJSONObject(i) ?: continue
                val did = p.optString("device_id", "").trim()
                if (did.isEmpty() || did == localDeviceId) {
                    continue
                }
                val addrsArr = p.optJSONArray("addrs")
                val addrs = mutableListOf<String>()
                if (addrsArr != null) {
                    for (j in 0 until addrsArr.length()) {
                        val a = addrsArr.optString(j).trim()
                        if (a.isNotEmpty()) {
                            addrs.add(a)
                        }
                    }
                }
                discoveredPeers.add(
                    DiscoveredLanPeerItem(
                        deviceId = did,
                        uidh = p.optString("uidh", ""),
                        addrs = addrs
                    )
                )
            }
        }
        val logsRaw = runCatching { AxonNative.recentLogsJson() }.getOrNull()
        val logs = parseStringArray(logsRaw)
        _uiState.update {
            it.copy(
                relayConnected = obj.optBoolean("relay_connected", it.relayConnected),
                userId = obj.optString("user_id", it.userId),
                deviceId = localDeviceId,
                heartbeatIntervalSecs = obj.optInt("heartbeat_interval_secs", it.heartbeatIntervalSecs),
                peerPaths = parsedPaths,
                discoveredLanCount = discoveredPeers.size,
                discoveredLanPeers = discoveredPeers,
                recentLogs = logs
            )
        }
        notificationSink?.onServiceStateChanged(_uiState.value)
    }

    private fun refreshFriendsInternal(handle: Long) {
        val raw = runCatching { AxonNative.imListFriendsJson(handle) }.getOrNull() ?: return
        val arr = runCatching { JSONArray(raw) }.getOrNull() ?: return
        val parsed = mutableListOf<FriendItem>()
        for (i in 0 until arr.length()) {
            val o = arr.optJSONObject(i) ?: continue
            val devArr = o.optJSONArray("device_ids")
            val devIds = mutableListOf<String>()
            if (devArr != null) {
                for (j in 0 until devArr.length()) {
                    devIds.add(devArr.optString(j))
                }
            }
            parsed.add(
                FriendItem(
                    userId = o.optString("user_id", ""),
                    displayName = o.optString("display_name", "Friend"),
                    deviceIds = devIds,
                    verified = o.optBoolean("verified", false),
                    safetyCode = o.optString("safety_code", "")
                )
            )
        }
        _uiState.update { it.copy(friends = parsed) }
        loadAllMessageHistoryInternal(handle)
    }

    private fun loadAllMessageHistoryInternal(handle: Long) {
        val raw = runCatching { AxonNative.imListMessagesJson(handle, "", 500) }.getOrNull()
            ?: return
        val arr = runCatching { JSONArray(raw) }.getOrNull() ?: return
        val localUid = _uiState.value.userId
        val grouped = mutableMapOf<String, MutableList<ChatMessageItem>>()
        for (i in 0 until arr.length()) {
            val o = arr.optJSONObject(i) ?: continue
            val convKind = o.optInt("conversation_kind", 1)
            val isGroup = convKind == 2
            val groupId = if (o.isNull("group_id")) "" else o.optString("group_id", "")
            val sender = o.optString("sender_user_id", "")
            val convId = o.optString("conversation_id", "")
                .ifBlank { if (isGroup) groupId else sender }
            if (convId.isBlank()) {
                continue
            }
            val item = ChatMessageItem(
                msgId = o.optString("msg_id", ""),
                conversationId = convId,
                isGroup = isGroup,
                senderUserId = sender,
                text = o.optString("text", ""),
                sentAtMs = o.optLong("sent_at_ms", 0L),
                outgoing = sender == localUid
            )
            grouped.getOrPut(convId) { mutableListOf() }.add(item)
        }
        if (grouped.isEmpty()) {
            return
        }
        _uiState.update { st ->
            var nextMap = st.messagesByConversation
            grouped.forEach { (convId, list) ->
                list.sortedBy { it.sentAtMs }.forEach { msg ->
                    nextMap = AxonEventReducer.appendUniqueMessage(nextMap, convId, msg)
                }
            }
            st.copy(messagesByConversation = nextMap)
        }
    }

    fun notifyNetworkChanged() {
        val h = clientHandle
        if (h == 0L) {
            return
        }
        scope.launch {
            runCatching { AxonNative.notifyNetworkChanged(h) }
            _uiState.update { it.copy(bannerMessage = "Network changed: fast reconnecting...") }
        }
    }

    fun setHeartbeatIntervalSecs(secs: Int) {
        val clamped = secs.coerceIn(5, 120)
        val h = clientHandle
        if (h == 0L) {
            return
        }
        scope.launch {
            runCatching { AxonNative.setHeartbeatInterval(h, clamped) }
            _uiState.update { it.copy(heartbeatIntervalSecs = clamped) }
        }
    }

    suspend fun setRelayOnly(relayOnly: Boolean): Result<Unit> = withContext(Dispatchers.IO) {
        runCatching {
            val updatedProfile = _uiState.value.profile.copy(relayOnly = relayOnly)
            vault.saveProfile(updatedProfile)
            val h = clientHandle
            if (h != 0L) {
                AxonNative.setRelayOnly(h, relayOnly)
            }
            _uiState.update {
                it.copy(
                    profile = updatedProfile,
                    bannerMessage = if (relayOnly) "Switched to Relay-Only mode" else "Hybrid LAN + Relay enabled"
                )
            }
        }
    }

    suspend fun addFriendContact(contactCardJson: String): Result<String> = withContext(Dispatchers.IO) {
        runCatching {
            val h = requireHandle()
            val safetyCode = AxonNative.imAddContactJson(h, contactCardJson.trim())
            refreshFriendsInternal(h)
            _uiState.update { it.copy(bannerMessage = "Friend added. Safety code: $safetyCode") }
            safetyCode
        }
    }

    suspend fun verifyFriend(friendUserId: String): Result<Unit> = withContext(Dispatchers.IO) {
        runCatching {
            val h = requireHandle()
            AxonNative.imVerifyFriend(h, friendUserId)
            refreshFriendsInternal(h)
            _uiState.update { it.copy(bannerMessage = "Friend marked verified") }
        }
    }

    suspend fun createGroup(name: String, memberUserIds: List<String>): Result<String> =
        withContext(Dispatchers.IO) {
            runCatching {
                val h = requireHandle()
                val arr = JSONArray()
                memberUserIds.forEach { arr.put(it) }
                val gid = AxonNative.imCreateGroup(h, name.trim(), arr.toString())
                _uiState.update { st ->
                    val others = st.groups.filterNot { it.groupId == gid }
                    st.copy(
                        groups = others + GroupItem(groupId = gid, name = name.trim()),
                        selectedConversationId = gid,
                        selectedConversationIsGroup = true,
                        bannerMessage = "Group '${name.trim()}' created"
                    )
                }
                gid
            }
        }

    fun selectConversation(conversationId: String?, isGroup: Boolean) {
        _uiState.update {
            it.copy(
                selectedConversationId = conversationId,
                selectedConversationIsGroup = isGroup
            )
        }
        if (conversationId != null) {
            scope.launch {
                loadConversationHistory(conversationId, isGroup)
            }
        }
    }

    private fun loadConversationHistory(conversationId: String, isGroup: Boolean) {
        val h = clientHandle
        if (h == 0L) {
            return
        }
        val queryId = if (isGroup) "group:$conversationId" else "dm:$conversationId"
        val raw = runCatching { AxonNative.imListMessagesJson(h, queryId, 200) }.getOrNull()
            ?: return
        val arr = runCatching { JSONArray(raw) }.getOrNull() ?: return
        val localUid = _uiState.value.userId
        val items = mutableListOf<ChatMessageItem>()
        for (i in 0 until arr.length()) {
            val o = arr.optJSONObject(i) ?: continue
            val sender = o.optString("sender_user_id", "")
            items.add(
                ChatMessageItem(
                    msgId = o.optString("msg_id", ""),
                    conversationId = conversationId,
                    isGroup = isGroup,
                    senderUserId = sender,
                    text = o.optString("text", ""),
                    sentAtMs = o.optLong("sent_at_ms", 0L),
                    outgoing = sender == localUid
                )
            )
        }
        if (items.isEmpty()) {
            return
        }
        _uiState.update { st ->
            var nextMap = st.messagesByConversation
            items.sortedBy { it.sentAtMs }.forEach { msg ->
                nextMap = AxonEventReducer.appendUniqueMessage(nextMap, conversationId, msg)
            }
            st.copy(messagesByConversation = nextMap)
        }
    }

    suspend fun sendChatMessage(targetId: String, isGroup: Boolean, text: String): Result<Unit> =
        withContext(Dispatchers.IO) {
            runCatching {
                val h = requireHandle()
                val msgId = if (isGroup) {
                    AxonNative.imSendGroupText(h, targetId, text)
                } else {
                    AxonNative.imSendText(h, targetId, text)
                }
                val msg = ChatMessageItem(
                    msgId = msgId,
                    conversationId = targetId,
                    isGroup = isGroup,
                    senderUserId = _uiState.value.userId,
                    text = text,
                    sentAtMs = System.currentTimeMillis(),
                    outgoing = true,
                    deliveryState = "已发送"
                )
                _uiState.update { st ->
                    st.copy(
                        messagesByConversation = AxonEventReducer.appendUniqueMessage(
                            st.messagesByConversation,
                            targetId,
                            msg
                        )
                    )
                }
            }.onFailure { err ->
                _uiState.update {
                    it.copy(bannerMessage = "消息发送失败: ${err.message ?: "请检查连接状态"}")
                }
            }
        }

    suspend fun refreshTerminalSessions(): Result<Unit> = withContext(Dispatchers.IO) {
        runCatching {
            val h = requireHandle()
            val host = requireHostDeviceId()
            val raw = AxonNative.termListJson(h, host)
            val arr = JSONArray(raw)
            val list = mutableListOf<TerminalSessionItem>()
            for (i in 0 until arr.length()) {
                val o = arr.optJSONObject(i) ?: continue
                list.add(
                    TerminalSessionItem(
                        sessionId = o.optString("session_id", ""),
                        name = o.optString("name", "shell"),
                        backend = o.optString("backend", "tmux"),
                        cols = o.optInt("cols", 80),
                        rows = o.optInt("rows", 24),
                        mode = o.optInt("mode", 0),
                        writerDeviceId = if (o.isNull("writer_device_id")) null else o.optString("writer_device_id"),
                        attachedCount = o.optInt("attached_count", 0)
                    )
                )
            }
            _uiState.update { it.copy(terminalSessions = list, terminalErrorBanner = null) }
        }.onFailure { err ->
            _uiState.update { it.copy(terminalErrorBanner = err.message ?: "刷新会话列表失败") }
        }
    }

    suspend fun createTerminalSession(name: String, cols: Int = 80, rows: Int = 28): Result<Unit> =
        withContext(Dispatchers.IO) {
            runCatching {
                val h = requireHandle()
                val host = requireHostDeviceId()
                val req = JSONObject()
                    .put("cols", cols)
                    .put("rows", rows)
                    .put("attach_mode", TerminalModes.ATTACH_CONTROL)
                if (name.isNotBlank()) {
                    req.put("name", name.trim())
                }
                terminalBuffer.clear()
                _uiState.update {
                    it.copy(
                        activeTerminalSessionId = null,
                        terminalOutputText = "",
                        terminalErrorBanner = null
                    )
                }
                val raw = AxonNative.termCreate(h, host, req.toString())
                val obj = JSONObject(raw)
                val sid = obj.getString("session_id")
                _uiState.update {
                    it.copy(
                        activeTerminalSessionId = sid,
                        terminalAccessMode = TerminalModes.ATTACH_CONTROL,
                        terminalSessionMode = obj.optInt("mode", 1),
                        terminalErrorBanner = null
                    )
                }
                refreshTerminalSessions()
                Unit
            }.onFailure { err ->
                _uiState.update { it.copy(terminalErrorBanner = err.message ?: "新建终端失败") }
            }
        }

    suspend fun attachTerminalSession(sessionId: String, mode: Int): Result<Unit> =
        withContext(Dispatchers.IO) {
            runCatching {
                val h = requireHandle()
                val host = requireHostDeviceId()
                terminalBuffer.clear()
                _uiState.update {
                    it.copy(
                        activeTerminalSessionId = sessionId,
                        terminalAccessMode = mode,
                        terminalOutputText = "",
                        terminalErrorBanner = null
                    )
                }
                AxonNative.termAttach(h, host, sessionId, mode)
            }.onFailure { err ->
                _uiState.update {
                    it.copy(
                        activeTerminalSessionId = null,
                        terminalErrorBanner = err.message ?: "接入终端失败"
                    )
                }
            }
        }

    suspend fun sendTerminalBytes(bytes: ByteArray): Result<Unit> = withContext(Dispatchers.IO) {
        runCatching {
            val h = requireHandle()
            val sid = _uiState.value.activeTerminalSessionId
                ?: error("请先新建或选择一个终端会话")
            AxonNative.termWrite(h, sid, bytes)
            _uiState.update { it.copy(terminalErrorBanner = null) }
        }.onFailure { err ->
            _uiState.update { it.copy(terminalErrorBanner = err.message ?: "终端写入失败") }
        }
    }

    suspend fun resizeTerminal(cols: Int, rows: Int): Result<Unit> = withContext(Dispatchers.IO) {
        runCatching {
            val h = requireHandle()
            val sid = _uiState.value.activeTerminalSessionId ?: return@runCatching
            AxonNative.termResize(h, sid, cols, rows)
        }
    }

    suspend fun changeTerminalMode(takeControl: Boolean): Result<Unit> = withContext(Dispatchers.IO) {
        runCatching {
            val h = requireHandle()
            val sid = _uiState.value.activeTerminalSessionId
                ?: error("当前没有已连接的终端会话")
            val action = if (takeControl) {
                TerminalModes.ACTION_TAKE_CONTROL
            } else {
                TerminalModes.ACTION_RELEASE_CONTROL
            }
            AxonNative.termChangeMode(h, sid, action)
            _uiState.update { it.copy(terminalErrorBanner = null) }
        }.onFailure { err ->
            _uiState.update { it.copy(terminalErrorBanner = err.message ?: "切换读写控制权失败") }
        }
    }

    suspend fun detachTerminal(): Result<Unit> = withContext(Dispatchers.IO) {
        runCatching {
            val h = requireHandle()
            val sid = _uiState.value.activeTerminalSessionId ?: return@runCatching
            AxonNative.termDetach(h, sid)
            _uiState.update { it.copy(activeTerminalSessionId = null, terminalErrorBanner = null) }
        }.onFailure { err ->
            _uiState.update { it.copy(terminalErrorBanner = err.message ?: "分离会话失败") }
        }
    }

    suspend fun closeTerminalSession(sessionId: String): Result<Unit> = withContext(Dispatchers.IO) {
        runCatching {
            val h = requireHandle()
            val host = requireHostDeviceId()
            AxonNative.termClose(h, host, sessionId)
            _uiState.update { st ->
                if (st.activeTerminalSessionId == sessionId) {
                    st.copy(activeTerminalSessionId = null)
                } else {
                    st
                }
            }
            refreshTerminalSessions()
            Unit
        }.onFailure { err ->
            _uiState.update { it.copy(terminalErrorBanner = err.message ?: "关闭会话失败") }
        }
    }

    fun clearTerminalViewport() {
        val cleared = terminalBuffer.clear()
        _uiState.update { it.copy(terminalOutputText = cleared) }
    }

    fun launchSendTerminalBytes(bytes: ByteArray) {
        scope.launch {
            sendTerminalBytes(bytes)
        }
    }

    fun selectAgentForCurrentHost(agentId: String) {
        val host = _uiState.value.currentHostId()
        if (host.isEmpty() || agentId.isBlank()) {
            return
        }
        _uiState.update { st ->
            val map = st.selectedAgentIdByHost.toMutableMap()
            map[host] = agentId.trim()
            st.copy(selectedAgentIdByHost = map)
        }
    }

    fun selectModelForCurrentHost(model: String) {
        val host = _uiState.value.currentHostId()
        if (host.isEmpty()) {
            return
        }
        _uiState.update { st ->
            val map = st.selectedModelByHost.toMutableMap()
            map[host] = model.trim()
            st.copy(selectedModelByHost = map)
        }
    }

    fun selectWorkspaceForCurrentHost(workspace: String) {
        val host = _uiState.value.currentHostId()
        if (host.isEmpty()) {
            return
        }
        _uiState.update { st ->
            val map = st.selectedWorkspaceByHost.toMutableMap()
            map[host] = workspace.trim()
            st.copy(selectedWorkspaceByHost = map)
        }
    }

    fun clearCurrentHostAgentChat() {
        val host = _uiState.value.currentHostId()
        if (host.isEmpty()) {
            return
        }
        _uiState.update { st ->
            val timelines = st.agentTimelineByHost.toMutableMap()
            timelines.remove(host)
            val actives = st.activeTaskIdByHost.toMutableMap()
            actives.remove(host)
            st.copy(
                agentTimelineByHost = timelines,
                activeTaskIdByHost = actives,
                activeTaskId = null,
                bannerMessage = "已开启新对话"
            )
        }
        scope.launch {
            vault.saveAgentTimelines(_uiState.value.agentTimelineByHost)
        }
    }

    fun launchRefreshAgents() {
        scope.launch {
            refreshAgents()
        }
    }

    fun launchSubmitAgentTask(
        agentId: String,
        prompt: String,
        workspace: String,
        model: String
    ) {
        scope.launch {
            submitAgentTask(agentId, prompt, workspace, model)
        }
    }

    fun launchCancelAgentTask(taskId: String) {
        scope.launch {
            cancelAgentTask(taskId)
        }
    }

    suspend fun refreshAgents(): Result<Unit> = withContext(Dispatchers.IO) {
        runCatching {
            val h = requireHandle()
            val host = requireHostDeviceId()
            val raw = AxonNative.agentListJson(h, host)
            val arr = JSONArray(raw)
            val list = mutableListOf<AgentInfoItem>()
            for (i in 0 until arr.length()) {
                val o = arr.optJSONObject(i) ?: continue
                val modelsArr = o.optJSONArray("models")
                val models = mutableListOf<String>()
                if (modelsArr != null) {
                    for (j in 0 until modelsArr.length()) {
                        val m = modelsArr.optString(j).trim()
                        if (m.isNotEmpty()) {
                            models.add(m)
                        }
                    }
                }
                val wsArr = o.optJSONArray("workspaces")
                val workspaces = mutableListOf<String>()
                if (wsArr != null) {
                    for (j in 0 until wsArr.length()) {
                        val w = wsArr.optString(j).trim()
                        if (w.isNotEmpty()) {
                            workspaces.add(w)
                        }
                    }
                }
                val defaultModel = if (o.isNull("default_model")) {
                    null
                } else {
                    o.optString("default_model", "").trim().ifEmpty { null }
                }
                list.add(
                    AgentInfoItem(
                        agentId = o.optString("agent_id", ""),
                        name = o.optString("name", "Agent"),
                        backendKind = o.optString("backend_kind", ""),
                        version = o.optString("version", ""),
                        available = o.optBoolean("available", false),
                        activeTasks = o.optInt("active_tasks", 0),
                        models = models,
                        defaultModel = defaultModel,
                        workspaces = workspaces
                    )
                )
            }
            val firstAvail = list.firstOrNull { it.available } ?: list.firstOrNull()
            val discoveredModels = firstAvail?.models.orEmpty()
                .ifEmpty { list.firstOrNull { it.models.isNotEmpty() }?.models.orEmpty() }
            val discoveredWorkspaces = firstAvail?.workspaces.orEmpty()
                .ifEmpty { list.firstOrNull { it.workspaces.isNotEmpty() }?.workspaces.orEmpty() }
            val hostDefaultModel = firstAvail?.defaultModel
                ?: list.firstOrNull { !it.defaultModel.isNullOrBlank() }?.defaultModel
                ?: discoveredModels.firstOrNull { it == "zhipuai-coding-plan/glm-5.3-flash" }
                ?: discoveredModels.firstOrNull { it.endsWith("/glm-5.3-flash") }
                ?: discoveredModels.firstOrNull()

            _uiState.update { st ->
                val modelsByHost = st.agentModelsByHost.toMutableMap()
                if (discoveredModels.isNotEmpty()) {
                    modelsByHost[host] = discoveredModels
                }
                val workspacesByHost = st.agentWorkspacesByHost.toMutableMap()
                if (discoveredWorkspaces.isNotEmpty()) {
                    workspacesByHost[host] = discoveredWorkspaces
                }
                val selAgent = st.selectedAgentIdByHost.toMutableMap()
                val curAgent = selAgent[host]
                if (curAgent.isNullOrBlank() || list.none { it.agentId == curAgent && it.available }) {
                    firstAvail?.agentId?.let { selAgent[host] = it }
                }
                val selModel = st.selectedModelByHost.toMutableMap()
                if (selModel[host].isNullOrBlank() && !hostDefaultModel.isNullOrBlank()) {
                    selModel[host] = hostDefaultModel
                }
                val selWs = st.selectedWorkspaceByHost.toMutableMap()
                if (selWs[host].isNullOrBlank() && discoveredWorkspaces.isNotEmpty()) {
                    selWs[host] = discoveredWorkspaces.first()
                }
                st.copy(
                    agents = list,
                    agentsCheckedHostId = host,
                    agentModelsByHost = modelsByHost,
                    agentWorkspacesByHost = workspacesByHost,
                    selectedAgentIdByHost = selAgent,
                    selectedModelByHost = selModel,
                    selectedWorkspaceByHost = selWs
                )
            }
        }.onFailure { err ->
            _uiState.update {
                it.copy(
                    agents = emptyList(),
                    agentsCheckedHostId = _uiState.value.profile.defaultHostDeviceId.trim(),
                    bannerMessage = "发现 Agent 失败: ${err.message}"
                )
            }
        }
    }

    suspend fun submitAgentTask(
        agentId: String,
        prompt: String,
        workspace: String,
        model: String = ""
    ): Result<String> = withContext(Dispatchers.IO) {
        val cleanedPrompt = prompt.trim()
        val chosenAgent = agentId.trim().ifEmpty { "opencode-acp" }
        val chosenModel = model.trim()
        val chosenWorkspace = workspace.trim()
        val hostSnapshot = _uiState.value.currentHostId()
        val pendingKey = "pending-${System.currentTimeMillis()}"
        val now = System.currentTimeMillis()
        val modelHint = if (chosenModel.isNotEmpty()) {
            AxonUiState.shortModelLabel(chosenModel)
        } else {
            "默认模型"
        }
        val userBubble = AgentStreamLine(
            taskId = pendingKey,
            eventSeq = -2L,
            kind = -1,
            text = cleanedPrompt,
            timestampMs = now
        )
        val thinkingBubble = AgentStreamLine(
            taskId = pendingKey,
            eventSeq = -1L,
            kind = -2,
            text = "正在通过 $chosenAgent ($modelHint) 思考并执行（切页不会中断）...",
            timestampMs = now + 1L
        )
        _uiState.update { st ->
            val taskMap = st.agentStreamByTask.toMutableMap()
            taskMap[pendingKey] = listOf(userBubble, thinkingBubble)
            val timelineMap = st.agentTimelineByHost.toMutableMap()
            val activeMap = st.activeTaskIdByHost.toMutableMap()
            val hostMap = st.taskHostMap.toMutableMap()
            if (hostSnapshot.isNotEmpty()) {
                val cur = timelineMap[hostSnapshot].orEmpty()
                timelineMap[hostSnapshot] = (cur + userBubble + thinkingBubble).takeLast(300)
                activeMap[hostSnapshot] = pendingKey
                hostMap[pendingKey] = hostSnapshot
            }
            st.copy(
                activeTaskId = pendingKey,
                agentStreamByTask = taskMap,
                agentTimelineByHost = timelineMap,
                activeTaskIdByHost = activeMap,
                taskHostMap = hostMap
            )
        }
        runCatching {
            val h = requireHandle()
            val host = requireHostDeviceId()
            val req = JSONObject()
                .put("agent_id", chosenAgent)
                .put("prompt", cleanedPrompt)
            if (chosenWorkspace.isNotEmpty()) {
                req.put("workspace", chosenWorkspace)
            }
            if (chosenModel.isNotEmpty()) {
                req.put("model", chosenModel)
            }
            val raw = AxonNative.agentSubmitTask(h, host, req.toString())
            val obj = JSONObject(raw)
            val taskId = obj.getString("task_id")
            _uiState.update { st ->
                val taskMap = st.agentStreamByTask.toMutableMap()
                taskMap.remove(pendingKey)
                val alreadyArrived = taskMap[taskId].orEmpty()
                val alreadyDone = alreadyArrived.any { it.kind in 5..8 }
                val prefix = if (alreadyArrived.isEmpty()) {
                    listOf(
                        userBubble.copy(taskId = taskId),
                        thinkingBubble.copy(taskId = taskId)
                    )
                } else {
                    listOf(userBubble.copy(taskId = taskId)) + alreadyArrived
                }
                taskMap[taskId] = prefix

                val timelineMap = st.agentTimelineByHost.toMutableMap()
                val curTimeline = timelineMap[host].orEmpty()
                val nextTimeline = mutableListOf<AgentStreamLine>()
                var insertedUser = false
                for (item in curTimeline) {
                    if (item.taskId == pendingKey && item.kind == -1) {
                        nextTimeline.add(item.copy(taskId = taskId))
                        insertedUser = true
                    } else if (item.taskId == pendingKey && item.kind == -2) {
                        if (alreadyArrived.isEmpty()) {
                            nextTimeline.add(item.copy(taskId = taskId))
                        }
                    } else {
                        nextTimeline.add(item)
                    }
                }
                if (!insertedUser) {
                    nextTimeline.add(userBubble.copy(taskId = taskId))
                    if (alreadyArrived.isEmpty()) {
                        nextTimeline.add(thinkingBubble.copy(taskId = taskId))
                    }
                }
                timelineMap[host] = nextTimeline.takeLast(300)

                val hostMap = st.taskHostMap.toMutableMap()
                hostMap.remove(pendingKey)
                hostMap[taskId] = host

                val activeMap = st.activeTaskIdByHost.toMutableMap()
                if (alreadyDone) {
                    if (activeMap[host] == pendingKey || activeMap[host] == taskId) {
                        activeMap.remove(host)
                    }
                } else {
                    activeMap[host] = taskId
                }

                st.copy(
                    activeTaskId = if (alreadyDone) null else taskId,
                    agentStreamByTask = taskMap,
                    agentTimelineByHost = timelineMap,
                    activeTaskIdByHost = activeMap,
                    taskHostMap = hostMap
                )
            }
            vault.saveAgentTimelines(_uiState.value.agentTimelineByHost)
            taskId
        }.onFailure { err ->
            val failLine = AgentStreamLine(
                taskId = pendingKey,
                eventSeq = 1L,
                kind = 6,
                text = "派发失败: ${err.message}",
                timestampMs = System.currentTimeMillis()
            )
            _uiState.update { st ->
                val taskMap = st.agentStreamByTask.toMutableMap()
                taskMap[pendingKey] = listOf(userBubble, failLine)
                val timelineMap = st.agentTimelineByHost.toMutableMap()
                val activeMap = st.activeTaskIdByHost.toMutableMap()
                if (hostSnapshot.isNotEmpty()) {
                    val cur = timelineMap[hostSnapshot].orEmpty()
                        .filterNot { it.taskId == pendingKey && it.kind == -2 }
                    timelineMap[hostSnapshot] = (cur + failLine).takeLast(300)
                    if (activeMap[hostSnapshot] == pendingKey) {
                        activeMap.remove(hostSnapshot)
                    }
                }
                st.copy(
                    activeTaskId = if (st.activeTaskId == pendingKey) null else st.activeTaskId,
                    agentStreamByTask = taskMap,
                    agentTimelineByHost = timelineMap,
                    activeTaskIdByHost = activeMap,
                    bannerMessage = "AI 任务派发失败: ${err.message}"
                )
            }
            vault.saveAgentTimelines(_uiState.value.agentTimelineByHost)
        }
    }

    suspend fun replyApprovalPrompt(
        askId: String,
        taskId: String,
        hostDeviceId: String,
        optionId: String,
        customText: String? = null
    ): Result<Unit> = withContext(Dispatchers.IO) {
        runCatching {
            val h = requireHandle()
            val host = hostDeviceId.ifBlank { requireHostDeviceId() }
            val reply = JSONObject()
                .put("task_id", taskId)
                .put("selected_option_id", optionId)
            if (!customText.isNullOrBlank()) {
                reply.put("custom_text", customText.trim())
            }
            AxonNative.agentReplyPrompt(h, host, askId, reply.toString())
            _uiState.update { st ->
                st.copy(
                    approvals = st.approvals.map { p ->
                        if (p.askId == askId) {
                            p.copy(closed = true, applied = true, closedMessage = "Replied: $optionId")
                        } else {
                            p
                        }
                    }
                )
            }
            notificationSink?.onServiceStateChanged(_uiState.value)
            Unit
        }
    }

    suspend fun cancelAgentTask(taskId: String): Result<Unit> = withContext(Dispatchers.IO) {
        runCatching {
            val h = requireHandle()
            val host = requireHostDeviceId()
            AxonNative.agentCancelTask(h, host, taskId)
            _uiState.update { it.copy(bannerMessage = "Canceled task ${taskId.take(8)}") }
        }
    }

    suspend fun drainMailboxNow(): Result<Int> = withContext(Dispatchers.IO) {
        runCatching {
            val h = requireHandle()
            val count = AxonNative.drainMailbox(h, 5_000)
            _uiState.update {
                it.copy(
                    lastPulledMailboxCount = count,
                    mailboxPendingCount = 0,
                    bannerMessage = "Mailbox sync complete: $count message(s)"
                )
            }
            count
        }
    }

    fun refreshLogsNow() {
        scope.launch {
            val raw = runCatching {
                AxonNative.ensureLoaded()
                AxonNative.recentLogsJson()
            }.getOrNull()
            _uiState.update { it.copy(recentLogs = parseStringArray(raw)) }
        }
    }

    private fun requireHandle(): Long {
        val h = clientHandle
        if (h == 0L) {
            error("后台连接尚未启动，请在「我的」页完成云中继配置")
        }
        return h
    }

    private fun requireHostDeviceId(): String {
        val host = _uiState.value.profile.defaultHostDeviceId.trim()
        if (host.isEmpty()) {
            error("请先在「主机」页添加或选择一台主机")
        }
        return host
    }

    private fun parseStringArray(raw: String?): List<String> {
        if (raw.isNullOrBlank()) {
            return emptyList()
        }
        val arr = runCatching { JSONArray(raw) }.getOrNull() ?: return emptyList()
        return List(arr.length()) { idx -> arr.optString(idx) }
    }
}
