package io.axon.app

import io.axon.app.model.AxonConnectionProfile
import io.axon.app.model.AxonEventTypes
import io.axon.app.model.AxonUiState
import io.axon.app.state.AxonEventReducer
import io.axon.app.state.EventSideEffect
import io.axon.app.state.TerminalBuffer
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AxonEventReducerTest {
    @Test
    fun relayConnectedTriggersMailboxDrainAndStatusRefresh() {
        val buf = TerminalBuffer()
        val res = AxonEventReducer.reduceEnvelope(
            current = AxonUiState(),
            envelopeJson = """{"event_type":${AxonEventTypes.RELAY_CONNECTED},"payload":{}}""",
            terminalBuffer = buf
        )
        assertTrue(res.state.relayConnected)
        assertTrue(res.sideEffects.contains(EventSideEffect.DrainMailbox))
        assertTrue(res.sideEffects.contains(EventSideEffect.RefreshFriendsAndStatus))
    }

    @Test
    fun imMessageDeduplicatesByMsgIdAndEmitsNotification() {
        val buf = TerminalBuffer()
        val env = """
            {
              "event_type": ${AxonEventTypes.IM_MESSAGE},
              "payload": {
                "msg_id": "msg-001",
                "conversation_kind": 1,
                "group_id": null,
                "sender_user_id": "alice-uid",
                "from_device_id": "alice-dev",
                "via_offline": true,
                "text": "offline hello",
                "sent_at_ms": 1700000000000
              }
            }
        """.trimIndent()
        val first = AxonEventReducer.reduceEnvelope(AxonUiState(userId = "bob-uid"), env, buf)
        assertEquals(1, first.state.messagesByConversation["alice-uid"]?.size)
        assertTrue(first.state.messagesByConversation["alice-uid"]!!.first().viaOffline)
        assertTrue(first.sideEffects.any { it is EventSideEffect.NotifyImMessage })

        val second = AxonEventReducer.reduceEnvelope(first.state, env, buf)
        assertEquals(1, second.state.messagesByConversation["alice-uid"]?.size)
    }

    @Test
    fun approvalPromptAskAndCloseUpdatePendingBadgeCount() {
        val buf = TerminalBuffer()
        val askEnv = """
            {
              "event_type": ${AxonEventTypes.AGENT_PROMPT_ASK},
              "payload": {
                "ask_id": "ask-42",
                "task_id": "task-9",
                "risk_level": 3,
                "title": "Run shell command",
                "detail": "rm -rf /tmp/build",
                "options": [
                  {"option_id": "allow_once", "label": "Allow Once", "kind": 1},
                  {"option_id": "deny", "label": "Deny", "kind": 2}
                ],
                "timeout_sec": 60,
                "created_at_ms": 1700000000000
              }
            }
        """.trimIndent()
        val asked = AxonEventReducer.reduceEnvelope(AxonUiState(), askEnv, buf)
        assertEquals(1, asked.state.pendingApprovalCount)
        assertTrue(asked.sideEffects.any { it is EventSideEffect.NotifyApprovalPrompt })

        val closeEnv = """
            {
              "event_type": ${AxonEventTypes.AGENT_PROMPT_CLOSED},
              "payload": {
                "ask_id": "ask-42",
                "applied": false,
                "decided_by": null,
                "message": "timeout denied"
              }
            }
        """.trimIndent()
        val closed = AxonEventReducer.reduceEnvelope(asked.state, closeEnv, buf)
        assertEquals(0, closed.state.pendingApprovalCount)
        assertTrue(closed.state.approvals.first().closed)
        assertEquals("timeout denied", closed.state.approvals.first().closedMessage)
    }

    @Test
    fun pathSwitchedAndConnectionProfileSerializationRoundTrip() {
        val buf = TerminalBuffer()
        val profile = AxonConnectionProfile(
            relayAddr = "relay.example.com:3001",
            serverName = "relay.example.com",
            spkiPinHex = "aa".repeat(32),
            relayPubKeyHex = "bb".repeat(32),
            defaultHostDeviceId = "host-dev-1",
            staticLanAddr = "192.168.2.2:55123"
        )
        assertTrue(profile.isReadyToConnect())
        val restored = AxonConnectionProfile.fromStorageJson(profile.toStorageJson())
        assertEquals(profile, restored)

        val cfg = JSONObject(profile.toConfigJson("""{"user_id":"u1","device_id":"d1"}"""))
        assertEquals("relay.example.com:3001", cfg.getString("relay_addr"))
        assertEquals("192.168.2.2:55123", cfg.getJSONObject("static_lan_peers").getString("host-dev-1"))

        val switched = AxonEventReducer.reduceEnvelope(
            AxonUiState(relayConnected = true, profile = profile),
            """{"event_type":${AxonEventTypes.PATH_SWITCHED},"payload":{"peer_device_id":"host-dev-1","path_kind":"LanDirect","lan_addr":"192.168.2.2:55123","rtt_ms":2}}""",
            buf
        )
        assertEquals("LAN Direct 2ms", switched.state.activeHostPathLabel())
        assertFalse(switched.state.profile.relayOnly)
    }

    @Test
    fun terminalActionConstantsMatchWireEnumAndMultiHostMergePreservesHosts() {
        assertEquals(0, io.axon.app.model.TerminalModes.ACTION_RELEASE_CONTROL)
        assertEquals(1, io.axon.app.model.TerminalModes.ACTION_TAKE_CONTROL)
        assertEquals(2, io.axon.app.model.TerminalModes.ACTION_FORCE_TAKEOVER)

        var profile = AxonConnectionProfile()
        profile = profile.mergeFromImportJson(
            """{"relay_addr":"10.0.0.1:3001","relay_pubkey_hex":"aa","spki_pin_hex":"bb","host_name":"Ubuntu","default_host_device_id":"host-1","static_lan_addr":"192.168.2.2:39102"}"""
        )
        profile = profile.mergeFromImportJson(
            """{"host_name":"RK3566","default_host_device_id":"host-2","static_lan_addr":"192.168.2.3:39103"}"""
        )
        assertEquals(2, profile.effectiveHosts().size)
        assertEquals("host-2", profile.defaultHostDeviceId)
        assertEquals("10.0.0.1", profile.resolvedServerName())

        val cfg = JSONObject(profile.toConfigJson("""{"user_id":"u1","device_id":"d1"}"""))
        val staticPeers = cfg.getJSONObject("static_lan_peers")
        assertEquals("192.168.2.2:39102", staticPeers.getString("host-1"))
        assertEquals("192.168.2.3:39103", staticPeers.getString("host-2"))
    }

    @Test
    fun agentStreamPersistsPerHostTimelineAndClearsActiveOnCompletion() {
        val buf = TerminalBuffer()
        val profile = AxonConnectionProfile(defaultHostDeviceId = "host-ubuntu")
        val initial = AxonUiState(
            profile = profile,
            activeTaskId = "task-1",
            activeTaskIdByHost = mapOf("host-ubuntu" to "task-1"),
            taskHostMap = mapOf("task-1" to "host-ubuntu"),
            agentTimelineByHost = mapOf(
                "host-ubuntu" to listOf(
                    io.axon.app.model.AgentStreamLine("task-1", -2L, -1, "hello", null, 100L),
                    io.axon.app.model.AgentStreamLine("task-1", -1L, -2, "thinking", null, 101L)
                )
            )
        )
        val r1 = AxonEventReducer.reduceEnvelope(
            initial,
            """{"event_type":${AxonEventTypes.AGENT_STREAM},"payload":{"task_id":"task-1","event_seq":1,"kind":1,"text":"Hi ","timestamp_ms":200}}""",
            buf
        )
        val r2 = AxonEventReducer.reduceEnvelope(
            r1.state,
            """{"event_type":${AxonEventTypes.AGENT_STREAM},"payload":{"task_id":"task-1","event_seq":2,"kind":1,"text":"there","timestamp_ms":201}}""",
            buf
        )
        val r3 = AxonEventReducer.reduceEnvelope(
            r2.state,
            """{"event_type":${AxonEventTypes.AGENT_STREAM},"payload":{"task_id":"task-1","event_seq":3,"kind":5,"text":"completed","timestamp_ms":202}}""",
            buf
        )
        val timeline = r3.state.currentHostAgentTimeline()
        assertEquals(3, timeline.size)
        assertEquals("hello", timeline[0].text)
        assertEquals("Hi there", timeline[1].text)
        assertEquals(5, timeline[2].kind)
        assertEquals(null, r3.state.currentHostActiveTaskId())
        assertTrue(r3.sideEffects.contains(EventSideEffect.PersistAgentHistory))

        assertEquals("glm-5.3-flash", AxonUiState.shortModelLabel("zhipuai-coding-plan/glm-5.3-flash"))
        assertEquals("axon", AxonUiState.shortWorkspaceLabel("/home/wanghao/work/axon"))
    }
}
