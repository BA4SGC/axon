package io.axon.app.nativebridge

object AxonNative {
    @Volatile
    private var loaded: Boolean = false

    fun ensureLoaded() {
        if (!loaded) {
            synchronized(this) {
                if (!loaded) {
                    System.loadLibrary("axon_android")
                    initAndroidLogging()
                    loaded = true
                }
            }
        }
    }

    external fun abiVersion(): Int
    external fun versionString(): String
    external fun initAndroidLogging()
    external fun recentLogsJson(): String

    external fun generateUserJson(): String
    external fun provisionDeviceJson(
        userSecretHex: String,
        role: Int,
        validSecs: Long,
        certSeq: Long
    ): String
    external fun exportContactCardJson(deviceJson: String, displayName: String): String
    external fun computeSafetyCode(localUserPubHex: String, peerUserPubHex: String): String

    external fun createClient(dataDir: String, configJson: String): Long
    external fun startClient(handle: Long)
    external fun stopClient(handle: Long)
    external fun destroyClient(handle: Long)
    external fun waitConnected(handle: Long, timeoutMs: Int)
    external fun getStatusJson(handle: Long): String
    external fun setRelayOnly(handle: Long, relayOnly: Boolean)
    external fun addStaticLanPeer(handle: Long, deviceId: String, socketAddr: String)
    external fun drainMailbox(handle: Long, timeoutMs: Int): Int
    external fun notifyNetworkChanged(handle: Long)
    external fun setHeartbeatInterval(handle: Long, intervalSecs: Int)
    external fun pollEventJson(handle: Long, timeoutMs: Int): String?

    external fun imAddContactJson(handle: Long, contactCardJson: String): String
    external fun imVerifyFriend(handle: Long, friendUserId: String)
    external fun imSendText(handle: Long, targetId: String, utf8Text: String): String
    external fun imCreateGroup(
        handle: Long,
        groupName: String,
        memberUserIdsJson: String
    ): String
    external fun imSendGroupText(handle: Long, groupId: String, utf8Text: String): String
    external fun imListFriendsJson(handle: Long): String
    external fun imListMessagesJson(handle: Long, conversationId: String, limit: Int): String

    external fun termListJson(handle: Long, hostDeviceId: String): String
    external fun termCreate(
        handle: Long,
        hostDeviceId: String,
        createReqJson: String
    ): String
    external fun termAttach(
        handle: Long,
        hostDeviceId: String,
        sessionId: String,
        mode: Int
    )
    external fun termWrite(handle: Long, sessionId: String, data: ByteArray)
    external fun termResize(handle: Long, sessionId: String, cols: Int, rows: Int)
    external fun termChangeMode(handle: Long, sessionId: String, action: Int)
    external fun termDetach(handle: Long, sessionId: String)
    external fun termClose(handle: Long, hostDeviceId: String, sessionId: String)

    external fun agentListJson(handle: Long, hostDeviceId: String): String
    external fun agentSubmitTask(
        handle: Long,
        hostDeviceId: String,
        taskReqJson: String
    ): String
    external fun agentReplyPrompt(
        handle: Long,
        hostDeviceId: String,
        askId: String,
        replyJson: String
    )
    external fun agentCancelTask(handle: Long, hostDeviceId: String, taskId: String)
}
