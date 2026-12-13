package io.axon.app.model

import org.json.JSONArray
import org.json.JSONObject

object AxonEventTypes {
    const val NONE = 0
    const val RELAY_CONNECTED = 1
    const val RELAY_DISCONNECTED = 2
    const val PEER_AUTHENTICATED = 3
    const val DEVICE_REVOKED = 4
    const val MAILBOX_PENDING = 5
    const val PATH_SWITCHED = 6
    const val LAN_PEER_DISCOVERED = 7
    const val LAN_AUTH_REJECTED = 8

    const val IM_MESSAGE = 100
    const val IM_RECEIPT = 101
    const val IM_FRIEND_REQUEST = 102
    const val IM_FRIEND_ACCEPTED = 103
    const val IM_FRIEND_KEY_ALERT = 104
    const val IM_GROUP_UPDATED = 105
    const val IM_DELIVERY_QUEUED = 106

    const val TERM_OUTPUT = 200
    const val TERM_MODE_CHANGED = 201
    const val TERM_HOST_ERROR = 202

    const val AGENT_STREAM = 300
    const val AGENT_PROMPT_ASK = 301
    const val AGENT_PROMPT_CLOSED = 302
}

object TerminalModes {
    const val ATTACH_READ_ONLY = 0
    const val ATTACH_CONTROL = 1

    const val ACTION_RELEASE_CONTROL = 0
    const val ACTION_TAKE_CONTROL = 1
    const val ACTION_FORCE_TAKEOVER = 2

    fun accessLabel(access: Int): String = when (access) {
        1 -> "CONTROL"
        else -> "READ-ONLY"
    }

    fun sessionModeLabel(mode: Int): String = when (mode) {
        1 -> "人工控制"
        2 -> "AI 运行中"
        else -> "空闲"
    }
}

data class SavedHostItem(
    val deviceId: String,
    val name: String,
    val staticLanAddr: String = ""
) {
    fun toJson(): JSONObject = JSONObject()
        .put("device_id", deviceId)
        .put("name", name)
        .put("static_lan_addr", staticLanAddr)

    companion object {
        fun fromJson(o: JSONObject): SavedHostItem? {
            val did = o.optString("device_id", o.optString("deviceId", "")).trim()
            if (did.isEmpty()) {
                return null
            }
            val rawName = o.optString("name", "").trim()
            val lan = o.optString("static_lan_addr", o.optString("staticLanAddr", "")).trim()
            return SavedHostItem(
                deviceId = did,
                name = rawName.ifEmpty { "主机 ${did.take(6)}" },
                staticLanAddr = lan
            )
        }
    }
}

data class DiscoveredLanPeerItem(
    val deviceId: String,
    val uidh: String,
    val addrs: List<String>
)

data class AxonConnectionProfile(
    val relayAddr: String = "",
    val serverName: String = "localhost",
    val spkiPinHex: String = "",
    val relayPubKeyHex: String = "",
    val useWebPki: Boolean = false,
    val inviteCode: String = "",
    val defaultHostDeviceId: String = "",
    val staticLanAddr: String = "",
    val enableLan: Boolean = true,
    val enableMdns: Boolean = true,
    val relayOnly: Boolean = false,
    val displayName: String = "Axon Android",
    val hosts: List<SavedHostItem> = emptyList(),
    val autoStartOnBoot: Boolean = true
) {
    fun resolvedServerName(): String {
        val explicit = serverName.trim()
        if (explicit.isNotEmpty() && explicit != "localhost") {
            return explicit
        }
        val addr = relayAddr.trim()
        if (addr.isEmpty()) {
            return explicit.ifEmpty { "localhost" }
        }
        if (addr.startsWith("[")) {
            val end = addr.indexOf(']')
            if (end > 1) {
                return addr.substring(1, end)
            }
        }
        val colon = addr.lastIndexOf(':')
        return if (colon > 0) addr.substring(0, colon) else addr
    }

    fun effectiveHosts(): List<SavedHostItem> {
        val out = hosts.toMutableList()
        val defId = defaultHostDeviceId.trim()
        if (defId.isNotEmpty() && out.none { it.deviceId == defId }) {
            out.add(
                0,
                SavedHostItem(
                    deviceId = defId,
                    name = inferHostName(defId, staticLanAddr),
                    staticLanAddr = staticLanAddr.trim()
                )
            )
        }
        return out
    }

    fun selectedHost(): SavedHostItem? {
        val list = effectiveHosts()
        val defId = defaultHostDeviceId.trim()
        return list.firstOrNull { it.deviceId == defId } ?: list.firstOrNull()
    }

    fun withUpsertedHost(host: SavedHostItem, select: Boolean = true): AxonConnectionProfile {
        val cleaned = host.copy(
            deviceId = host.deviceId.trim(),
            name = host.name.trim().ifEmpty { inferHostName(host.deviceId.trim(), host.staticLanAddr.trim()) },
            staticLanAddr = host.staticLanAddr.trim()
        )
        if (cleaned.deviceId.isEmpty()) {
            return this
        }
        val current = effectiveHosts().toMutableList()
        val idx = current.indexOfFirst { it.deviceId == cleaned.deviceId }
        if (idx >= 0) {
            current[idx] = cleaned
        } else {
            current.add(cleaned)
        }
        return if (select) {
            copy(
                hosts = current,
                defaultHostDeviceId = cleaned.deviceId,
                staticLanAddr = cleaned.staticLanAddr
            )
        } else {
            copy(hosts = current)
        }
    }

    fun withSelectedHost(deviceId: String): AxonConnectionProfile {
        val target = effectiveHosts().firstOrNull { it.deviceId == deviceId.trim() } ?: return this
        return copy(
            hosts = effectiveHosts(),
            defaultHostDeviceId = target.deviceId,
            staticLanAddr = target.staticLanAddr
        )
    }

    fun withRemovedHost(deviceId: String): AxonConnectionProfile {
        val next = effectiveHosts().filterNot { it.deviceId == deviceId.trim() }
        val nextSelected = if (defaultHostDeviceId.trim() == deviceId.trim()) {
            next.firstOrNull()
        } else {
            next.firstOrNull { it.deviceId == defaultHostDeviceId.trim() } ?: next.firstOrNull()
        }
        return copy(
            hosts = next,
            defaultHostDeviceId = nextSelected?.deviceId ?: "",
            staticLanAddr = nextSelected?.staticLanAddr ?: ""
        )
    }

    fun isReadyToConnect(): Boolean {
        if (relayAddr.isBlank() || relayPubKeyHex.isBlank()) {
            return false
        }
        return useWebPki || spkiPinHex.isNotBlank()
    }

    fun toConfigJson(identityBundleJson: String): String {
        val root = JSONObject()
        root.put("identity_json", JSONObject(identityBundleJson))
        root.put("relay_addr", relayAddr.trim())
        root.put("server_name", resolvedServerName())
        root.put("use_webpki", useWebPki)
        val pins = JSONArray()
        spkiPinHex.split(",", ";", " ", "\n")
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .forEach { pins.put(it) }
        root.put("spki_pins", pins)
        root.put("relay_pubkey_hex", relayPubKeyHex.trim())
        if (inviteCode.isNotBlank()) {
            root.put("invite_code", inviteCode.trim())
        }
        root.put("enable_lan", enableLan)
        root.put("enable_mdns", enableMdns)
        root.put("relay_only", relayOnly)
        val staticPeers = JSONObject()
        effectiveHosts().forEach { h ->
            if (h.deviceId.isNotBlank() && h.staticLanAddr.isNotBlank()) {
                staticPeers.put(h.deviceId.trim(), h.staticLanAddr.trim())
            }
        }
        if (staticPeers.length() > 0) {
            root.put("static_lan_peers", staticPeers)
        }
        return root.toString()
    }

    fun toStorageJson(): String {
        val o = JSONObject()
            .put("relayAddr", relayAddr)
            .put("serverName", serverName)
            .put("spkiPinHex", spkiPinHex)
            .put("relayPubKeyHex", relayPubKeyHex)
            .put("useWebPki", useWebPki)
            .put("inviteCode", inviteCode)
            .put("defaultHostDeviceId", defaultHostDeviceId)
            .put("staticLanAddr", staticLanAddr)
            .put("enableLan", enableLan)
            .put("enableMdns", enableMdns)
            .put("relayOnly", relayOnly)
            .put("displayName", displayName)
            .put("autoStartOnBoot", autoStartOnBoot)
        if (hosts.isNotEmpty()) {
            val arr = JSONArray()
            hosts.forEach { arr.put(it.toJson()) }
            o.put("hosts", arr)
        }
        return o.toString()
    }

    fun mergeFromImportJson(raw: String): AxonConnectionProfile {
        val o = JSONObject(raw)
        fun str(snake: String, camel: String, fallback: String): String {
            return when {
                o.has(snake) && !o.isNull(snake) -> o.optString(snake, fallback).trim()
                o.has(camel) && !o.isNull(camel) -> o.optString(camel, fallback).trim()
                else -> fallback
            }
        }
        fun boolVal(snake: String, camel: String, fallback: Boolean): Boolean {
            return when {
                o.has(snake) && !o.isNull(snake) -> o.optBoolean(snake, fallback)
                o.has(camel) && !o.isNull(camel) -> o.optBoolean(camel, fallback)
                else -> fallback
            }
        }
        val spkiFromPins = o.optJSONArray("spki_pins")?.let { arr ->
            (0 until arr.length()).mapNotNull { idx ->
                arr.optString(idx).trim().takeIf { it.isNotEmpty() }
            }.joinToString(",")
        }
        val nextSpki = if (!spkiFromPins.isNullOrEmpty()) {
            spkiFromPins
        } else {
            str("spki_pin_hex", "spkiPinHex", spkiPinHex)
        }
        val nextRelayPub = str(
            "relay_pubkey_hex",
            "relayPubKeyHex",
            str("relay_pub_key_hex", "relayPubKeyHex", relayPubKeyHex)
        )
        val importedHostId = str(
            "default_host_device_id",
            "defaultHostDeviceId",
            str("host_device_id", "hostDeviceId", "")
        )
        val importedLan = str("static_lan_addr", "staticLanAddr", "")
        val importedHostName = str("host_name", "hostName", "")

        var next = copy(
            relayAddr = str("relay_addr", "relayAddr", relayAddr),
            serverName = str("server_name", "serverName", serverName),
            spkiPinHex = nextSpki,
            relayPubKeyHex = nextRelayPub,
            useWebPki = boolVal("use_webpki", "useWebPki", useWebPki),
            inviteCode = str("invite_code", "inviteCode", inviteCode),
            enableLan = boolVal("enable_lan", "enableLan", enableLan),
            enableMdns = boolVal("enable_mdns", "enableMdns", enableMdns),
            relayOnly = boolVal("relay_only", "relayOnly", relayOnly),
            displayName = str("display_name", "displayName", displayName),
            autoStartOnBoot = boolVal("auto_start_on_boot", "autoStartOnBoot", autoStartOnBoot)
        )

        val hostsArr = o.optJSONArray("hosts")
        if (hostsArr != null) {
            for (i in 0 until hostsArr.length()) {
                val itemObj = hostsArr.optJSONObject(i) ?: continue
                val item = SavedHostItem.fromJson(itemObj) ?: continue
                next = next.withUpsertedHost(item, select = next.defaultHostDeviceId.isBlank())
            }
        }
        if (importedHostId.isNotEmpty()) {
            val existingName = next.effectiveHosts().firstOrNull { it.deviceId == importedHostId }?.name
            val resolvedName = importedHostName.ifEmpty {
                existingName ?: inferHostName(importedHostId, importedLan)
            }
            next = next.withUpsertedHost(
                SavedHostItem(
                    deviceId = importedHostId,
                    name = resolvedName,
                    staticLanAddr = importedLan
                ),
                select = true
            )
        }
        return next
    }

    companion object {
        fun inferHostName(deviceId: String, staticLanAddr: String): String {
            val lan = staticLanAddr.trim()
            return if (lan.isNotEmpty()) {
                "主机 ${lan.substringBefore(':')}"
            } else {
                "主机 ${deviceId.take(6)}"
            }
        }

        fun fromStorageJson(raw: String): AxonConnectionProfile {
            val o = JSONObject(raw)
            val parsedHosts = mutableListOf<SavedHostItem>()
            val arr = o.optJSONArray("hosts")
            if (arr != null) {
                for (i in 0 until arr.length()) {
                    val itemObj = arr.optJSONObject(i) ?: continue
                    SavedHostItem.fromJson(itemObj)?.let { parsedHosts.add(it) }
                }
            }
            return AxonConnectionProfile(
                relayAddr = o.optString("relayAddr", ""),
                serverName = o.optString("serverName", "localhost"),
                spkiPinHex = o.optString("spkiPinHex", ""),
                relayPubKeyHex = o.optString("relayPubKeyHex", ""),
                useWebPki = o.optBoolean("useWebPki", false),
                inviteCode = o.optString("inviteCode", ""),
                defaultHostDeviceId = o.optString("defaultHostDeviceId", ""),
                staticLanAddr = o.optString("staticLanAddr", ""),
                enableLan = o.optBoolean("enableLan", true),
                enableMdns = o.optBoolean("enableMdns", true),
                relayOnly = o.optBoolean("relayOnly", false),
                displayName = o.optString("displayName", "Axon Android"),
                hosts = parsedHosts,
                autoStartOnBoot = o.optBoolean("autoStartOnBoot", true)
            )
        }
    }
}

data class SealedIdentityMetadata(
    val userId: String,
    val deviceId: String,
    val userPubHex: String
)

data class PeerPathState(
    val peerDeviceId: String,
    val pathKind: String,
    val lanAddr: String? = null,
    val rttMs: Int? = null
)

data class FriendItem(
    val userId: String,
    val displayName: String,
    val deviceIds: List<String>,
    val verified: Boolean,
    val safetyCode: String,
    val keyAlert: Boolean = false
)

data class GroupItem(
    val groupId: String,
    val name: String,
    val epoch: Long = 1
)

data class ChatMessageItem(
    val msgId: String,
    val conversationId: String,
    val isGroup: Boolean,
    val senderUserId: String,
    val text: String,
    val sentAtMs: Long,
    val viaOffline: Boolean = false,
    val outgoing: Boolean = false,
    val deliveryState: String = ""
)

data class TerminalSessionItem(
    val sessionId: String,
    val name: String,
    val backend: String,
    val cols: Int,
    val rows: Int,
    val mode: Int,
    val writerDeviceId: String? = null,
    val attachedCount: Int = 0
)

data class AgentInfoItem(
    val agentId: String,
    val name: String,
    val backendKind: String,
    val version: String,
    val available: Boolean,
    val activeTasks: Int,
    val models: List<String> = emptyList(),
    val defaultModel: String? = null,
    val workspaces: List<String> = emptyList()
)

data class AgentStreamLine(
    val taskId: String,
    val eventSeq: Long,
    val kind: Int,
    val text: String,
    val toolName: String? = null,
    val timestampMs: Long = 0L
) {
    fun toJson(): JSONObject = JSONObject()
        .put("task_id", taskId)
        .put("event_seq", eventSeq)
        .put("kind", kind)
        .put("text", text)
        .put("tool_name", toolName ?: JSONObject.NULL)
        .put("timestamp_ms", timestampMs)

    companion object {
        fun fromJson(o: JSONObject): AgentStreamLine {
            return AgentStreamLine(
                taskId = o.optString("task_id", ""),
                eventSeq = o.optLong("event_seq", 0L),
                kind = o.optInt("kind", 0),
                text = o.optString("text", ""),
                toolName = if (o.isNull("tool_name")) null else o.optString("tool_name", "").ifBlank { null },
                timestampMs = o.optLong("timestamp_ms", 0L)
            )
        }
    }
}

data class ApprovalOptionItem(
    val optionId: String,
    val label: String,
    val kind: Int
)

data class ApprovalPromptItem(
    val askId: String,
    val taskId: String,
    val hostDeviceId: String,
    val riskLevel: Int,
    val title: String,
    val detail: String,
    val options: List<ApprovalOptionItem>,
    val timeoutSec: Int,
    val createdAtMs: Long,
    val closed: Boolean = false,
    val closedMessage: String? = null,
    val applied: Boolean? = null
)

data class AxonUiState(
    val serviceRunning: Boolean = false,
    val relayConnected: Boolean = false,
    val lastDisconnectReason: String? = null,
    val userId: String = "",
    val deviceId: String = "",
    val hasIdentity: Boolean = false,
    val profile: AxonConnectionProfile = AxonConnectionProfile(),
    val heartbeatIntervalSecs: Int = 25,
    val mailboxPendingCount: Int = 0,
    val lastPulledMailboxCount: Int = 0,
    val peerPaths: Map<String, PeerPathState> = emptyMap(),
    val discoveredLanCount: Int = 0,
    val discoveredLanPeers: List<DiscoveredLanPeerItem> = emptyList(),
    val friends: List<FriendItem> = emptyList(),
    val groups: List<GroupItem> = emptyList(),
    val selectedConversationId: String? = null,
    val selectedConversationIsGroup: Boolean = false,
    val messagesByConversation: Map<String, List<ChatMessageItem>> = emptyMap(),
    val terminalSessions: List<TerminalSessionItem> = emptyList(),
    val activeTerminalSessionId: String? = null,
    val terminalAccessMode: Int = TerminalModes.ATTACH_READ_ONLY,
    val terminalSessionMode: Int = 0,
    val terminalWriterDeviceId: String? = null,
    val terminalOutputText: String = "",
    val terminalErrorBanner: String? = null,
    val agents: List<AgentInfoItem> = emptyList(),
    val agentsCheckedHostId: String? = null,
    val activeTaskId: String? = null,
    val agentStreamByTask: Map<String, List<AgentStreamLine>> = emptyMap(),
    val agentTimelineByHost: Map<String, List<AgentStreamLine>> = emptyMap(),
    val activeTaskIdByHost: Map<String, String> = emptyMap(),
    val taskHostMap: Map<String, String> = emptyMap(),
    val selectedAgentIdByHost: Map<String, String> = emptyMap(),
    val selectedModelByHost: Map<String, String> = emptyMap(),
    val selectedWorkspaceByHost: Map<String, String> = emptyMap(),
    val agentModelsByHost: Map<String, List<String>> = emptyMap(),
    val agentWorkspacesByHost: Map<String, List<String>> = emptyMap(),
    val approvals: List<ApprovalPromptItem> = emptyList(),
    val recentLogs: List<String> = emptyList(),
    val bannerMessage: String? = null
) {
    val pendingApprovalCount: Int
        get() = approvals.count { !it.closed }

    fun currentHostId(): String = profile.defaultHostDeviceId.trim()

    fun currentHostAgentTimeline(): List<AgentStreamLine> {
        val hid = currentHostId()
        val byHost = if (hid.isNotEmpty()) agentTimelineByHost[hid].orEmpty() else emptyList()
        if (byHost.isNotEmpty()) {
            return byHost
        }
        return activeTaskId?.let { agentStreamByTask[it].orEmpty() }.orEmpty()
    }

    fun currentHostActiveTaskId(): String? {
        val hid = currentHostId()
        if (hid.isNotEmpty()) {
            return activeTaskIdByHost[hid]
        }
        return activeTaskId
    }

    fun currentHostModels(): List<String> {
        val hid = currentHostId()
        val cached = if (hid.isNotEmpty()) agentModelsByHost[hid].orEmpty() else emptyList()
        if (cached.isNotEmpty()) {
            return cached
        }
        return agents.firstOrNull { it.available && it.models.isNotEmpty() }?.models
            ?: agents.firstOrNull { it.models.isNotEmpty() }?.models
            ?: emptyList()
    }

    fun currentHostWorkspaces(): List<String> {
        val hid = currentHostId()
        val cached = if (hid.isNotEmpty()) agentWorkspacesByHost[hid].orEmpty() else emptyList()
        if (cached.isNotEmpty()) {
            return cached
        }
        return agents.firstOrNull { it.workspaces.isNotEmpty() }?.workspaces ?: emptyList()
    }

    fun currentHostSelectedAgentId(): String {
        val hid = currentHostId()
        val chosen = if (hid.isNotEmpty()) selectedAgentIdByHost[hid].orEmpty() else ""
        if (chosen.isNotBlank() && (agents.isEmpty() || agents.any { it.agentId == chosen && it.available })) {
            return chosen
        }
        return agents.firstOrNull { it.available }?.agentId ?: chosen.ifBlank { "opencode-acp" }
    }

    fun currentHostSelectedModel(): String {
        val hid = currentHostId()
        val chosen = if (hid.isNotEmpty()) selectedModelByHost[hid].orEmpty() else ""
        if (chosen.isNotBlank()) {
            return chosen
        }
        val hostDefault = agents.firstOrNull { it.available && !it.defaultModel.isNullOrBlank() }?.defaultModel
        if (!hostDefault.isNullOrBlank()) {
            return hostDefault
        }
        val models = currentHostModels()
        return models.firstOrNull { it == "zhipuai-coding-plan/glm-5.3-flash" }
            ?: models.firstOrNull { it.endsWith("/glm-5.3-flash") }
            ?: models.firstOrNull().orEmpty()
    }

    fun currentHostSelectedWorkspace(): String {
        val hid = currentHostId()
        val chosen = if (hid.isNotEmpty()) selectedWorkspaceByHost[hid].orEmpty() else ""
        if (chosen.isNotBlank()) {
            return chosen
        }
        return currentHostWorkspaces().firstOrNull().orEmpty()
    }

    fun hostPathLabel(hostDeviceId: String): String {
        val host = hostDeviceId.trim()
        if (host.isEmpty()) {
            return if (relayConnected) "Relay" else "Offline"
        }
        val path = peerPaths[host]
        return when {
            path?.pathKind == "LanDirect" -> {
                val rtt = path.rttMs?.let { " ${it}ms" } ?: ""
                "LAN Direct$rtt"
            }
            relayConnected -> if (profile.relayOnly) "Relay Only" else "Cloud Relay"
            else -> "Reconnecting"
        }
    }

    fun activeHostPathLabel(): String {
        return hostPathLabel(profile.defaultHostDeviceId)
    }

    companion object {
        fun shortModelLabel(modelId: String): String {
            val trimmed = modelId.trim()
            if (trimmed.isEmpty()) {
                return "默认模型"
            }
            val slash = trimmed.indexOf('/')
            return if (slash in 0 until trimmed.length - 1) trimmed.substring(slash + 1) else trimmed
        }

        fun shortWorkspaceLabel(path: String): String {
            val trimmed = path.trim().trimEnd('/')
            if (trimmed.isEmpty()) {
                return "默认目录"
            }
            val slash = trimmed.lastIndexOf('/')
            return if (slash in 0 until trimmed.length - 1) trimmed.substring(slash + 1) else trimmed
        }
    }
}
