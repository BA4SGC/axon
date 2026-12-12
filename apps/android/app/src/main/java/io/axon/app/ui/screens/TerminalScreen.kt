package io.axon.app.ui.screens

import android.content.ClipData
import android.content.ClipboardManager
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.ime
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Computer
import androidx.compose.material.icons.filled.ExpandLess
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalSoftwareKeyboardController
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.axon.app.model.AxonUiState
import io.axon.app.model.TerminalModes
import io.axon.app.state.AxonRepository
import io.axon.app.ui.theme.AxonTerminalBg
import io.axon.app.ui.theme.AxonTerminalFg
import io.axon.app.ui.theme.QqBg
import io.axon.app.ui.theme.QqBlue
import io.axon.app.ui.theme.QqCard
import io.axon.app.ui.theme.QqDangerRed
import io.axon.app.ui.theme.QqLanTeal
import io.axon.app.ui.theme.QqOnlineGreen
import io.axon.app.ui.theme.QqTextPrimary
import io.axon.app.ui.theme.QqTextSecondary
import io.axon.app.ui.theme.QqWarnAmber
import kotlinx.coroutines.launch

@Composable
fun TerminalScreen(
    state: AxonUiState,
    repository: AxonRepository
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var cmdInput by remember { mutableStateOf("") }
    var showAddHostDialog by remember { mutableStateOf(false) }
    var expandHeaderInIme by remember { mutableStateOf(false) }
    val scrollState = rememberScrollState()
    val cmdFocusRequester = remember { FocusRequester() }
    val keyboardController = LocalSoftwareKeyboardController.current
    val imeVisible = WindowInsets.ime.getBottom(LocalDensity.current) > 0

    val savedHosts = state.profile.effectiveHosts()
    val savedIds = savedHosts.map { it.deviceId }.toSet()
    val unsavedLanPeers = state.discoveredLanPeers.filter { it.deviceId !in savedIds }
    val currentHostId = state.profile.defaultHostDeviceId.trim()
    val currentHostName = state.profile.selectedHost()?.name ?: currentHostId.take(8).ifEmpty { "未选主机" }
    val activeSession = state.terminalSessions.firstOrNull { it.sessionId == state.activeTerminalSessionId }
    val activeSessionLabel = activeSession?.name ?: state.activeTerminalSessionId?.take(8) ?: "未连会话"

    fun sendCurrentCommand() {
        val line = cmdInput
        cmdInput = ""
        repository.launchSendTerminalBytes((line + "\n").toByteArray(Charsets.UTF_8))
    }

    LaunchedEffect(imeVisible) {
        if (!imeVisible) {
            expandHeaderInIme = false
        }
    }

    LaunchedEffect(state.terminalOutputText, imeVisible) {
        scrollState.animateScrollTo(scrollState.maxValue)
    }

    LaunchedEffect(state.relayConnected, currentHostId) {
        if (state.relayConnected && currentHostId.isNotBlank() && state.terminalSessions.isEmpty()) {
            repository.refreshTerminalSessions()
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(QqBg)
            .padding(horizontal = 8.dp, vertical = if (imeVisible) 4.dp else 8.dp),
        verticalArrangement = Arrangement.spacedBy(if (imeVisible) 5.dp else 8.dp)
    ) {
        if (imeVisible && !expandHeaderInIme) {
            val isControl = state.terminalAccessMode == TerminalModes.ATTACH_CONTROL
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(10.dp))
                    .background(QqCard)
                    .padding(horizontal = 10.dp, vertical = 6.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Text(
                    text = "$currentHostName · $activeSessionLabel",
                    fontSize = 12.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = QqTextPrimary,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f)
                )
                if (state.activeTerminalSessionId != null) {
                    Box(
                        modifier = Modifier
                            .clip(RoundedCornerShape(10.dp))
                            .background((if (isControl) QqOnlineGreen else QqWarnAmber).copy(alpha = 0.16f))
                            .clickable {
                                scope.launch {
                                    repository.changeTerminalMode(takeControl = !isControl)
                                }
                            }
                            .padding(horizontal = 8.dp, vertical = 3.dp)
                    ) {
                        Text(
                            text = if (isControl) "可写 · 点此只读" else "只读 · 点此接管",
                            fontSize = 11.sp,
                            fontWeight = FontWeight.SemiBold,
                            color = if (isControl) QqOnlineGreen else QqWarnAmber
                        )
                    }
                }
                Row(
                    modifier = Modifier
                        .clip(RoundedCornerShape(8.dp))
                        .clickable { expandHeaderInIme = true }
                        .padding(horizontal = 4.dp, vertical = 2.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text("主机", fontSize = 11.sp, color = QqBlue)
                    Icon(Icons.Default.ExpandMore, contentDescription = null, tint = QqBlue)
                }
            }
        } else {
            Card(
                colors = CardDefaults.cardColors(containerColor = QqCard),
                shape = RoundedCornerShape(14.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(
                    modifier = Modifier.padding(10.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = "我的主机（${savedHosts.size} 台）",
                            fontSize = 13.sp,
                            fontWeight = FontWeight.Bold,
                            color = QqTextPrimary
                        )
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            if (imeVisible) {
                                TextButton(
                                    onClick = { expandHeaderInIme = false },
                                    contentPadding = PaddingValues(horizontal = 6.dp, vertical = 2.dp)
                                ) {
                                    Icon(Icons.Default.ExpandLess, contentDescription = null)
                                    Text("收起", fontSize = 12.sp)
                                }
                            }
                            TextButton(
                                onClick = { showAddHostDialog = true },
                                contentPadding = PaddingValues(horizontal = 8.dp, vertical = 2.dp)
                            ) {
                                Icon(Icons.Default.Add, contentDescription = null)
                                Text("添加主机", fontSize = 12.sp)
                            }
                        }
                    }

                    LazyRow(
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                        contentPadding = PaddingValues(vertical = 2.dp)
                    ) {
                        items(savedHosts, key = { it.deviceId }) { host ->
                            val selected = host.deviceId == currentHostId
                            val pathTag = state.hostPathLabel(host.deviceId)
                            FilterChip(
                                selected = selected,
                                onClick = { repository.selectHost(host.deviceId) },
                                leadingIcon = { Icon(Icons.Default.Computer, contentDescription = null) },
                                label = {
                                    Text(
                                        text = "${host.name} · $pathTag",
                                        fontSize = 12.sp
                                    )
                                }
                            )
                        }
                        items(unsavedLanPeers, key = { "lan_${it.deviceId}" }) { peer ->
                            val addrHint = peer.addrs.firstOrNull()?.substringBefore(':') ?: peer.deviceId.take(6)
                            AssistChip(
                                onClick = { repository.addDiscoveredLanHost(peer) },
                                label = {
                                    Text(
                                        text = "+ 内网发现 $addrHint",
                                        fontSize = 12.sp,
                                        color = QqLanTeal
                                    )
                                }
                            )
                        }
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Button(
                            onClick = { scope.launch { repository.createTerminalSession("mobile-shell") } },
                            shape = RoundedCornerShape(20.dp),
                            colors = ButtonDefaults.buttonColors(containerColor = QqBlue),
                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp)
                        ) {
                            Icon(Icons.Default.Add, contentDescription = null)
                            Text("新建终端", color = Color.White, fontSize = 13.sp)
                        }
                        OutlinedButton(
                            onClick = { scope.launch { repository.refreshTerminalSessions() } },
                            shape = RoundedCornerShape(20.dp),
                            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp)
                        ) {
                            Icon(Icons.Default.Refresh, contentDescription = null)
                            Text("会话", fontSize = 13.sp)
                        }
                        if (state.activeTerminalSessionId != null) {
                            val hasControl = state.terminalAccessMode == TerminalModes.ATTACH_CONTROL
                            Button(
                                onClick = {
                                    scope.launch {
                                        repository.changeTerminalMode(takeControl = !hasControl)
                                    }
                                },
                                shape = RoundedCornerShape(20.dp),
                                colors = ButtonDefaults.buttonColors(
                                    containerColor = if (hasControl) QqWarnAmber else QqOnlineGreen
                                ),
                                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp)
                            ) {
                                Text(
                                    text = if (hasControl) "释放只读" else "接管控制",
                                    color = Color.White,
                                    fontSize = 13.sp
                                )
                            }
                        }
                    }

                    if (state.terminalSessions.isNotEmpty()) {
                        LazyRow(
                            horizontalArrangement = Arrangement.spacedBy(6.dp),
                            contentPadding = PaddingValues(vertical = 2.dp)
                        ) {
                            items(state.terminalSessions, key = { it.sessionId }) { session ->
                                val isActive = state.activeTerminalSessionId == session.sessionId
                                FilterChip(
                                    selected = isActive,
                                    onClick = {
                                        scope.launch {
                                            if (isActive) {
                                                repository.detachTerminal()
                                            } else {
                                                repository.attachTerminalSession(
                                                    session.sessionId,
                                                    TerminalModes.ATTACH_CONTROL
                                                )
                                            }
                                        }
                                    },
                                    label = { Text("${session.name} (${session.backend})", fontSize = 12.sp) },
                                    trailingIcon = if (isActive) {
                                        {
                                            Icon(
                                                Icons.Default.Close,
                                                contentDescription = "分离",
                                                modifier = Modifier.padding(start = 4.dp)
                                            )
                                        }
                                    } else null
                                )
                            }
                        }
                    }

                    if (state.activeTerminalSessionId != null) {
                        val isControl = state.terminalAccessMode == TerminalModes.ATTACH_CONTROL
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(
                                text = "状态: ${TerminalModes.sessionModeLabel(state.terminalSessionMode)} · 权限: ${if (isControl) "可写接管" else "只读围观"}",
                                fontSize = 12.sp,
                                fontWeight = FontWeight.SemiBold,
                                color = if (isControl) QqOnlineGreen else QqWarnAmber
                            )
                            Text(
                                text = state.activeTerminalSessionId.take(8),
                                fontSize = 11.sp,
                                fontFamily = FontFamily.Monospace,
                                color = QqTextSecondary
                            )
                        }
                    }
                }
            }
        }

        if (!state.terminalErrorBanner.isNullOrBlank()) {
            Text(
                text = state.terminalErrorBanner,
                color = QqDangerRed,
                fontSize = 12.sp,
                modifier = Modifier.padding(horizontal = 4.dp)
            )
        }

        Box(
            modifier = Modifier
                .weight(1f)
                .fillMaxWidth()
                .heightIn(min = 120.dp)
                .clip(RoundedCornerShape(12.dp))
                .background(AxonTerminalBg)
                .clickable {
                    cmdFocusRequester.requestFocus()
                    keyboardController?.show()
                }
                .padding(horizontal = 10.dp, vertical = 8.dp)
                .verticalScroll(scrollState)
        ) {
            val displayText = when {
                state.activeTerminalSessionId == null -> {
                    "点击上方「新建终端」或选择一个已有会话即可接入终端（点此区域可直接唤起键盘输入）。"
                }
                state.terminalOutputText.isEmpty() -> {
                    "已接入会话，点此区域输入命令或按下方「回车」刷新提示符... ▌"
                }
                else -> "${state.terminalOutputText} ▌"
            }
            Text(
                text = displayText,
                color = AxonTerminalFg,
                fontFamily = FontFamily.Monospace,
                fontSize = 12.sp,
                lineHeight = 16.sp
            )
        }

        val quickKeys = listOf(
            "回车" to byteArrayOf('\n'.code.toByte()),
            "Ctrl+C" to byteArrayOf(0x03),
            "Ctrl+D" to byteArrayOf(0x04),
            "Tab" to byteArrayOf(0x09),
            "Esc" to byteArrayOf(0x1B),
            "↑" to byteArrayOf(0x1B, '['.code.toByte(), 'A'.code.toByte()),
            "↓" to byteArrayOf(0x1B, '['.code.toByte(), 'B'.code.toByte())
        )
        LazyRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            items(quickKeys) { (label, bytes) ->
                TerminalQuickKeyPill(label = label) {
                    repository.launchSendTerminalBytes(bytes)
                }
            }
            item {
                TerminalQuickKeyPill(label = "复制") {
                    val cm = context.getSystemService(ClipboardManager::class.java)
                    cm?.setPrimaryClip(ClipData.newPlainText("Axon Terminal", state.terminalOutputText))
                }
            }
            item {
                TerminalQuickKeyPill(label = "清屏") {
                    repository.clearTerminalViewport()
                }
            }
        }

        val isReadOnlyAttached = state.activeTerminalSessionId != null &&
            state.terminalAccessMode != TerminalModes.ATTACH_CONTROL
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(22.dp))
                .background(QqCard)
                .padding(horizontal = 8.dp, vertical = 2.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            OutlinedTextField(
                value = cmdInput,
                onValueChange = { cmdInput = it },
                modifier = Modifier
                    .weight(1f)
                    .focusRequester(cmdFocusRequester),
                placeholder = {
                    Text(
                        text = if (isReadOnlyAttached) "当前只读，请先点「接管」" else "输入命令，回车执行...",
                        fontSize = 13.sp
                    )
                },
                colors = OutlinedTextFieldDefaults.colors(
                    focusedBorderColor = Color.Transparent,
                    unfocusedBorderColor = Color.Transparent
                ),
                singleLine = true,
                keyboardOptions = KeyboardOptions(imeAction = ImeAction.Send),
                keyboardActions = KeyboardActions(onSend = { sendCurrentCommand() })
            )
            Button(
                onClick = { sendCurrentCommand() },
                shape = RoundedCornerShape(18.dp),
                colors = ButtonDefaults.buttonColors(containerColor = QqBlue),
                contentPadding = PaddingValues(horizontal = 14.dp, vertical = 6.dp)
            ) {
                Text("执行", color = Color.White, fontSize = 13.sp)
            }
        }
    }

    if (showAddHostDialog) {
        AddHostDialog(
            onDismiss = { showAddHostDialog = false },
            onSave = { name, devId, lan ->
                repository.upsertHost(name = name, deviceId = devId, staticLanAddr = lan, select = true)
                showAddHostDialog = false
            }
        )
    }
}

@Composable
private fun TerminalQuickKeyPill(
    label: String,
    onClick: () -> Unit
) {
    Box(
        modifier = Modifier
            .clip(RoundedCornerShape(8.dp))
            .background(QqCard)
            .clickable(onClick = onClick)
            .padding(horizontal = 10.dp, vertical = 5.dp),
        contentAlignment = Alignment.Center
    ) {
        Text(
            text = label,
            fontSize = 11.sp,
            fontWeight = FontWeight.Medium,
            color = QqTextPrimary
        )
    }
}

@Composable
fun AddHostDialog(
    onDismiss: () -> Unit,
    onSave: (name: String, deviceId: String, staticLanAddr: String) -> Unit
) {
    var name by remember { mutableStateOf("") }
    var deviceId by remember { mutableStateOf("") }
    var staticLan by remember { mutableStateOf("") }
    var errorText by remember { mutableStateOf<String?>(null) }

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("添加我的主机") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(
                    text = "同一账号名下可添加多台 Linux/开发板主机。同 Wi-Fi 下会自动 mDNS 发现，静态内网地址通常无需填写。",
                    fontSize = 12.sp,
                    color = QqTextSecondary
                )
                OutlinedTextField(
                    value = name,
                    onValueChange = { name = it },
                    label = { Text("主机备注名（如：书房 Ubuntu）") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = deviceId,
                    onValueChange = { deviceId = it },
                    label = { Text("主机 DeviceID（必填）") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = staticLan,
                    onValueChange = { staticLan = it },
                    label = { Text("可选静态内网 IP:Port（一般留空）") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                if (errorText != null) {
                    Text(errorText ?: "", color = QqDangerRed, fontSize = 12.sp)
                }
            }
        },
        confirmButton = {
            Button(
                onClick = {
                    val did = deviceId.trim()
                    if (did.isEmpty()) {
                        errorText = "请填写主机 DeviceID"
                    } else {
                        onSave(name.trim(), did, staticLan.trim())
                    }
                }
            ) { Text("保存主机") }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("取消") }
        }
    )
}
