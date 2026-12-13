package io.axon.app.state

import io.axon.app.model.AgentStreamLine
import io.axon.app.model.ApprovalOptionItem
import io.axon.app.model.ApprovalPromptItem
import io.axon.app.model.AxonEventTypes
import io.axon.app.model.AxonUiState
import io.axon.app.model.ChatMessageItem
import io.axon.app.model.GroupItem
import io.axon.app.model.PeerPathState
import org.json.JSONObject

sealed class EventSideEffect {
    data class NotifyImMessage(
        val senderUserId: String,
        val conversationId: String,
        val text: String
    ) : EventSideEffect()

    data class NotifyApprovalPrompt(
        val askId: String,
        val title: String,
        val detail: String,
        val riskLevel: Int
    ) : EventSideEffect()

    data object RefreshFriendsAndStatus : EventSideEffect()
    data object DrainMailbox : EventSideEffect()
    data object PersistAgentHistory : EventSideEffect()
}

data class ReduceResult(
    val state: AxonUiState,
    val sideEffects: List<EventSideEffect> = emptyList()
)

object AxonEventReducer {
    fun reduceEnvelope(
        current: AxonUiState,
        envelopeJson: String,
        terminalBuffer: TerminalBuffer
    ): ReduceResult {
        val env = JSONObject(envelopeJson)
        val eventType = env.optInt("event_type", AxonEventTypes.NONE)
        val payload = env.optJSONObject("payload") ?: JSONObject()
        return reduce(current, eventType, payload, terminalBuffer)
    }

    fun reduce(
        current: AxonUiState,
        eventType: Int,
        payload: JSONObject,
        terminalBuffer: TerminalBuffer
    ): ReduceResult {
        return when (eventType) {
            AxonEventTypes.RELAY_CONNECTED -> ReduceResult(
                state = current.copy(
                    relayConnected = true,
                    lastDisconnectReason = null,
                    bannerMessage = "Connected to Axon relay"
                ),
                sideEffects = listOf(
                    EventSideEffect.RefreshFriendsAndStatus,
                    EventSideEffect.DrainMailbox
                )
            )

            AxonEventTypes.RELAY_DISCONNECTED -> {
                val reason = payload.optString("reason", "disconnected")
                ReduceResult(
                    state = current.copy(
                        relayConnected = false,
                        lastDisconnectReason = reason,
                        bannerMessage = "Relay disconnected: $reason"
                    )
                )
            }

            AxonEventTypes.MAILBOX_PENDING -> {
                val count = payload.optInt("count", 0)
                ReduceResult(
                    state = current.copy(mailboxPendingCount = count),
                    sideEffects = if (count > 0) listOf(EventSideEffect.DrainMailbox) else emptyList()
                )
            }

            AxonEventTypes.PATH_SWITCHED -> {
                val peer = payload.optString("peer_device_id", "")
                val kind = payload.optString("path_kind", "CloudRelay")
                val lanAddr = if (payload.isNull("lan_addr")) null else payload.optString("lan_addr")
                val rttMs = if (payload.isNull("rtt_ms")) null else payload.optInt("rtt_ms")
                if (peer.isEmpty()) {
                    ReduceResult(current)
                } else {
                    val updatedPaths = current.peerPaths.toMutableMap()
                    updatedPaths[peer] = PeerPathState(
                        peerDeviceId = peer,
                        pathKind = kind,
                        lanAddr = lanAddr,
                        rttMs = rttMs
                    )
                    ReduceResult(
                        state = current.copy(
                            peerPaths = updatedPaths,
                            bannerMessage = "Path switched ($kind)"
                        )
                    )
                }
            }

            AxonEventTypes.LAN_PEER_DISCOVERED -> ReduceResult(
                state = current.copy(discoveredLanCount = current.discoveredLanCount + 1),
                sideEffects = listOf(EventSideEffect.RefreshFriendsAndStatus)
            )

            AxonEventTypes.LAN_AUTH_REJECTED -> {
                val addr = payload.optString("addr", "")
                val reason = payload.optString("reason", "auth rejected")
                ReduceResult(
                    state = current.copy(
                        bannerMessage = "Blocked spoofed LAN peer $addr: $reason"
                    )
                )
            }

            AxonEventTypes.DEVICE_REVOKED -> {
                val dev = payload.optString("device_id", "")
                ReduceResult(
                    state = current.copy(
                        relayConnected = false,
                        bannerMessage = "Device revoked: $dev"
                    )
                )
            }

            AxonEventTypes.IM_MESSAGE -> {
                val msgId = payload.optString("msg_id", "")
                val convKind = payload.optInt("conversation_kind", 1)
                val groupId = if (payload.isNull("group_id")) null else payload.optString("group_id")
                val sender = payload.optString("sender_user_id", "")
                val text = payload.optString("text", "")
                val viaOffline = payload.optBoolean("via_offline", false)
                val sentAtMs = payload.optLong("sent_at_ms", System.currentTimeMillis())
                val isGroup = convKind == 2 && !groupId.isNullOrEmpty()
                val convId = if (isGroup) groupId!! else sender
                val msg = ChatMessageItem(
                    msgId = msgId,
                    conversationId = convId,
                    isGroup = isGroup,
                    senderUserId = sender,
                    text = text,
                    sentAtMs = sentAtMs,
                    viaOffline = viaOffline,
                    outgoing = sender == current.userId
                )
                val nextMap = appendUniqueMessage(current.messagesByConversation, convId, msg)
                val effects = if (!msg.outgoing && text.isNotEmpty()) {
                    listOf(EventSideEffect.NotifyImMessage(sender, convId, text))
                } else {
                    emptyList()
                }
                ReduceResult(
                    state = current.copy(messagesByConversation = nextMap),
                    sideEffects = effects
                )
            }

            AxonEventTypes.IM_RECEIPT -> {
                val kind = payload.optInt("receipt_kind", 1)
                val label = if (kind >= 2) "Read" else "Delivered"
                val ids = mutableSetOf<String>()
                val arr = payload.optJSONArray("msg_ids")
                if (arr != null) {
                    for (i in 0 until arr.length()) {
                        ids.add(arr.optString(i))
                    }
                }
                if (ids.isEmpty()) {
                    ReduceResult(current)
                } else {
                    val updated = current.messagesByConversation.mapValues { (_, list) ->
                        list.map { item ->
                            if (item.msgId in ids) item.copy(deliveryState = label) else item
                        }
                    }
                    ReduceResult(current.copy(messagesByConversation = updated))
                }
            }

            AxonEventTypes.IM_DELIVERY_QUEUED -> {
                val msgId = payload.optString("msg_id", "")
                val updated = current.messagesByConversation.mapValues { (_, list) ->
                    list.map { item ->
                        if (item.msgId == msgId) item.copy(deliveryState = "Offline Queued") else item
                    }
                }
                ReduceResult(current.copy(messagesByConversation = updated))
            }

            AxonEventTypes.IM_FRIEND_ACCEPTED, AxonEventTypes.IM_FRIEND_REQUEST -> ReduceResult(
                state = current,
                sideEffects = listOf(EventSideEffect.RefreshFriendsAndStatus)
            )

            AxonEventTypes.IM_FRIEND_KEY_ALERT -> {
                val uid = payload.optString("user_id", "")
                val friends = current.friends.map { f ->
                    if (f.userId == uid) f.copy(keyAlert = true, verified = false) else f
                }
                ReduceResult(
                    state = current.copy(
                        friends = friends,
                        bannerMessage = "Security alert: identity key changed for $uid"
                    )
                )
            }

            AxonEventTypes.IM_GROUP_UPDATED -> {
                val gid = payload.optString("group_id", "")
                val name = payload.optString("group_name", gid.take(8))
                val epoch = payload.optLong("epoch", 1)
                if (gid.isEmpty()) {
                    ReduceResult(current)
                } else {
                    val others = current.groups.filterNot { it.groupId == gid }
                    ReduceResult(
                        state = current.copy(
                            groups = others + GroupItem(groupId = gid, name = name, epoch = epoch)
                        )
                    )
                }
            }

            AxonEventTypes.TERM_OUTPUT -> {
                val sid = payload.optString("session_id", "")
                val chunk = payload.optString("data_utf8_lossy", "")
                if (current.activeTerminalSessionId == null || current.activeTerminalSessionId == sid) {
                    val nextText = terminalBuffer.append(chunk)
                    ReduceResult(
                        state = current.copy(
                            activeTerminalSessionId = current.activeTerminalSessionId ?: sid,
                            terminalOutputText = nextText
                        )
                    )
                } else {
                    ReduceResult(current)
                }
            }

            AxonEventTypes.TERM_MODE_CHANGED -> {
                val sid = payload.optString("session_id", "")
                val mode = payload.optInt("mode", 0)
                val writer = if (payload.isNull("writer_device_id")) {
                    null
                } else {
                    payload.optString("writer_device_id")
                }
                val access = payload.optInt("your_access", 0)
                if (current.activeTerminalSessionId == null || current.activeTerminalSessionId == sid) {
                    ReduceResult(
                        state = current.copy(
                            terminalSessionMode = mode,
                            terminalWriterDeviceId = writer,
                            terminalAccessMode = access,
                            terminalErrorBanner = null
                        )
                    )
                } else {
                    ReduceResult(current)
                }
            }

            AxonEventTypes.TERM_HOST_ERROR -> {
                val msg = payload.optString("message", "terminal host error")
                ReduceResult(
                    state = current.copy(terminalErrorBanner = msg)
                )
            }

            AxonEventTypes.AGENT_STREAM -> {
                val taskId = payload.optString("task_id", "")
                val line = AgentStreamLine(
                    taskId = taskId,
                    eventSeq = payload.optLong("event_seq", 0L),
                    kind = payload.optInt("kind", 0),
                    text = payload.optString("text", ""),
                    toolName = if (payload.isNull("tool_name")) null else payload.optString("tool_name"),
                    timestampMs = payload.optLong("timestamp_ms", System.currentTimeMillis())
                )
                val taskMap = current.agentStreamByTask.toMutableMap()
                taskMap[taskId] = appendAgentLine(taskMap[taskId].orEmpty(), line, maxItems = 500)

                val hostId = current.taskHostMap[taskId]
                    ?: current.profile.defaultHostDeviceId.trim()
                val timelineMap = current.agentTimelineByHost.toMutableMap()
                if (hostId.isNotEmpty()) {
                    timelineMap[hostId] = appendAgentLine(
                        timelineMap[hostId].orEmpty(),
                        line,
                        maxItems = 300
                    )
                }

                val isTerminal = line.kind in 5..8
                val activeMap = current.activeTaskIdByHost.toMutableMap()
                if (hostId.isNotEmpty()) {
                    if (isTerminal) {
                        if (activeMap[hostId] == taskId) {
                            activeMap.remove(hostId)
                        }
                    } else {
                        activeMap[hostId] = taskId
                    }
                }
                val nextActive = if (isTerminal && current.activeTaskId == taskId) {
                    null
                } else if (!isTerminal) {
                    current.activeTaskId ?: taskId
                } else {
                    current.activeTaskId
                }

                val effects = if (isTerminal) {
                    listOf(EventSideEffect.PersistAgentHistory)
                } else {
                    emptyList()
                }
                ReduceResult(
                    state = current.copy(
                        activeTaskId = nextActive,
                        agentStreamByTask = taskMap,
                        agentTimelineByHost = timelineMap,
                        activeTaskIdByHost = activeMap
                    ),
                    sideEffects = effects
                )
            }

            AxonEventTypes.AGENT_PROMPT_ASK -> {
                val askId = payload.optString("ask_id", "")
                val taskId = payload.optString("task_id", "")
                val risk = payload.optInt("risk_level", 1)
                val title = payload.optString("title", "Tool Approval Required")
                val detail = payload.optString("detail", "")
                val timeoutSec = payload.optInt("timeout_sec", 60)
                val createdAtMs = payload.optLong("created_at_ms", System.currentTimeMillis())
                val options = mutableListOf<ApprovalOptionItem>()
                val optArr = payload.optJSONArray("options")
                if (optArr != null) {
                    for (i in 0 until optArr.length()) {
                        val o = optArr.optJSONObject(i) ?: continue
                        options.add(
                            ApprovalOptionItem(
                                optionId = o.optString("option_id", "deny"),
                                label = o.optString("label", "Option"),
                                kind = o.optInt("kind", 0)
                            )
                        )
                    }
                }
                val item = ApprovalPromptItem(
                    askId = askId,
                    taskId = taskId,
                    hostDeviceId = current.profile.defaultHostDeviceId,
                    riskLevel = risk,
                    title = title,
                    detail = detail,
                    options = options,
                    timeoutSec = timeoutSec,
                    createdAtMs = createdAtMs
                )
                val filtered = current.approvals.filterNot { it.askId == askId }
                ReduceResult(
                    state = current.copy(approvals = listOf(item) + filtered),
                    sideEffects = listOf(
                        EventSideEffect.NotifyApprovalPrompt(askId, title, detail, risk)
                    )
                )
            }

            AxonEventTypes.AGENT_PROMPT_CLOSED -> {
                val askId = payload.optString("ask_id", "")
                val applied = payload.optBoolean("applied", false)
                val msg = if (payload.isNull("message")) null else payload.optString("message")
                val updated = current.approvals.map { prompt ->
                    if (prompt.askId == askId) {
                        prompt.copy(
                            closed = true,
                            applied = applied,
                            closedMessage = msg ?: if (applied) "Applied" else "Closed"
                        )
                    } else {
                        prompt
                    }
                }
                ReduceResult(current.copy(approvals = updated))
            }

            else -> ReduceResult(current)
        }
    }

    fun appendAgentLine(
        existing: List<AgentStreamLine>,
        line: AgentStreamLine,
        maxItems: Int = 300
    ): List<AgentStreamLine> {
        val cleaned = existing.filterNot { it.kind == -2 && it.taskId == line.taskId }
        val merged = if (
            (line.kind == 1 || line.kind == 2) &&
            cleaned.isNotEmpty() &&
            cleaned.last().taskId == line.taskId &&
            cleaned.last().kind == line.kind
        ) {
            val last = cleaned.last()
            cleaned.dropLast(1) + last.copy(
                text = last.text + line.text,
                timestampMs = line.timestampMs
            )
        } else {
            cleaned + line
        }
        return merged.takeLast(maxItems)
    }

    fun appendUniqueMessage(
        existing: Map<String, List<ChatMessageItem>>,
        conversationId: String,
        message: ChatMessageItem
    ): Map<String, List<ChatMessageItem>> {
        val map = existing.toMutableMap()
        val list = map[conversationId].orEmpty()
        if (message.msgId.isNotEmpty() && list.any { it.msgId == message.msgId }) {
            return existing
        }
        map[conversationId] = (list + message).takeLast(400)
        return map
    }
}
