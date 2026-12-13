package io.axon.app.ui.screens

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.net.Uri
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.DeleteOutline
import androidx.compose.material.icons.filled.ExpandLess
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.axon.app.model.AxonConnectionProfile
import io.axon.app.model.AxonUiState
import io.axon.app.service.AxonForegroundService
import io.axon.app.state.AxonRepository
import io.axon.app.ui.theme.QqBg
import io.axon.app.ui.theme.QqBlue
import io.axon.app.ui.theme.QqCard
import io.axon.app.ui.theme.QqDangerRed
import io.axon.app.ui.theme.QqDivider
import io.axon.app.ui.theme.QqLanTeal
import io.axon.app.ui.theme.QqOnlineGreen
import io.axon.app.ui.theme.QqTextPrimary
import io.axon.app.ui.theme.QqTextSecondary
import kotlinx.coroutines.launch

@Composable
fun SettingsScreen(
    state: AxonUiState,
    repository: AxonRepository
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val scroll = rememberScrollState()

    var relayAddr by remember(state.profile.relayAddr) { mutableStateOf(state.profile.relayAddr) }
    var serverName by remember(state.profile.serverName) { mutableStateOf(state.profile.serverName) }
    var spkiPin by remember(state.profile.spkiPinHex) { mutableStateOf(state.profile.spkiPinHex) }
    var relayPub by remember(state.profile.relayPubKeyHex) { mutableStateOf(state.profile.relayPubKeyHex) }
    var inviteCode by remember(state.profile.inviteCode) { mutableStateOf(state.profile.inviteCode) }
    var displayName by remember(state.profile.displayName) { mutableStateOf(state.profile.displayName) }
    var useWebPki by remember(state.profile.useWebPki) { mutableStateOf(state.profile.useWebPki) }
    var enableLan by remember(state.profile.enableLan) { mutableStateOf(state.profile.enableLan) }
    var enableMdns by remember(state.profile.enableMdns) { mutableStateOf(state.profile.enableMdns) }
    var relayOnly by remember(state.profile.relayOnly) { mutableStateOf(state.profile.relayOnly) }
    var autoStartOnBoot by remember(state.profile.autoStartOnBoot) { mutableStateOf(state.profile.autoStartOnBoot) }

    var showImportDialog by remember { mutableStateOf(false) }
    var showConfigImportDialog by remember { mutableStateOf(false) }
    var showConfirmResetKeyDialog by remember { mutableStateOf(false) }
    var showAddHostDialog by remember { mutableStateOf(false) }
    var expandRelayAdvanced by remember(state.profile.isReadyToConnect()) {
        mutableStateOf(!state.profile.isReadyToConnect())
    }
    var expandLogs by remember { mutableStateOf(false) }

    val savedHosts = state.profile.effectiveHosts()
    val savedIds = savedHosts.map { it.deviceId }.toSet()
    val unsavedLanPeers = state.discoveredLanPeers.filter { it.deviceId !in savedIds }

    fun copyToClipboard(label: String, value: String) {
        val cm = context.getSystemService(ClipboardManager::class.java)
        cm?.setPrimaryClip(ClipData.newPlainText(label, value))
    }

    fun currentEditedProfile(): AxonConnectionProfile = state.profile.copy(
        relayAddr = relayAddr.trim(),
        serverName = serverName.trim(),
        spkiPinHex = spkiPin.trim(),
        relayPubKeyHex = relayPub.trim(),
        useWebPki = useWebPki,
        inviteCode = inviteCode.trim(),
        enableLan = enableLan,
        enableMdns = enableMdns,
        relayOnly = relayOnly,
        displayName = displayName.trim().ifEmpty { "Axon Android" },
        autoStartOnBoot = autoStartOnBoot
    )

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(QqBg)
            .verticalScroll(scroll)
            .padding(12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Card(
            colors = CardDefaults.cardColors(containerColor = QqCard),
            shape = RoundedCornerShape(16.dp),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(
                modifier = Modifier.padding(14.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    QqAvatarCircle(
                        label = displayName.firstOrNull()?.uppercaseChar()?.toString() ?: "A",
                        seed = state.userId.ifEmpty { displayName },
                        sizeDp = 52
                    )
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = displayName.ifBlank { "Axon Android" },
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.Bold
                        )
                        if (state.hasIdentity) {
                            Text(
                                text = "账号 UserID: ${state.userId}",
                                fontFamily = FontFamily.Monospace,
                                fontSize = 11.sp,
                                color = QqTextSecondary
                            )
                            Text(
                                text = "本机 DeviceID: ${state.deviceId}",
                                fontFamily = FontFamily.Monospace,
                                fontSize = 11.sp,
                                color = QqTextSecondary
                            )
                        } else {
                            Text(
                                text = "尚未创建或导入加密账号身份",
                                fontSize = 12.sp,
                                color = QqTextSecondary
                            )
                        }
                    }
                }
                Text(
                    text = "加密密钥即你的唯一账号：同一 UserID 下的电脑/开发板自动归属你的主机；不同 UserID 仅作为好友加密聊天，绝不拥有主机权限。",
                    fontSize = 12.sp,
                    color = QqTextSecondary,
                    lineHeight = 17.sp
                )
                if (state.hasIdentity) {
                    Button(
                        onClick = {
                            scope.launch {
                                repository.exportMyContactCard().onSuccess { card ->
                                    copyToClipboard("Axon Contact Card", card)
                                }
                            }
                        },
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(20.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = QqBlue)
                    ) { Text("复制我的好友名片 JSON", color = Color.White) }
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        OutlinedButton(
                            onClick = { showImportDialog = true },
                            modifier = Modifier.weight(1f),
                            shape = RoundedCornerShape(20.dp)
                        ) { Text("导入其他账号") }
                        OutlinedButton(
                            onClick = { showConfirmResetKeyDialog = true },
                            modifier = Modifier.weight(1f),
                            shape = RoundedCornerShape(20.dp)
                        ) { Text("重置新密钥", color = QqDangerRed) }
                    }
                } else {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Button(
                            onClick = { scope.launch { repository.generateNewIdentity() } },
                            modifier = Modifier.weight(1f),
                            shape = RoundedCornerShape(20.dp),
                            colors = ButtonDefaults.buttonColors(containerColor = QqBlue)
                        ) { Text("创建新账号", color = Color.White) }
                        OutlinedButton(
                            onClick = { showImportDialog = true },
                            modifier = Modifier.weight(1f),
                            shape = RoundedCornerShape(20.dp)
                        ) { Text("导入已有身份") }
                    }
                }
            }
        }

        Card(
            colors = CardDefaults.cardColors(containerColor = QqCard),
            shape = RoundedCornerShape(16.dp),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(
                modifier = Modifier.padding(14.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "我的主机列表（${savedHosts.size} 台）",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.Bold
                    )
                    TextButton(onClick = { showAddHostDialog = true }) {
                        Icon(Icons.Default.Add, contentDescription = null)
                        Text("添加主机")
                    }
                }
                Text(
                    text = "可添加多台自己的电脑或开发板（例如 Ubuntu 装有 OpenCode AI，开发板仅提供终端），在「主机」与「AI」页可随时一键切换。",
                    fontSize = 12.sp,
                    color = QqTextSecondary
                )
                if (savedHosts.isEmpty()) {
                    Text(
                        text = "暂无已保存主机。导入配置 JSON、点击上方「添加主机」或在同 Wi-Fi 下自动发现内网主机即可加入。",
                        fontSize = 12.sp,
                        color = QqTextSecondary
                    )
                } else {
                    savedHosts.forEachIndexed { idx, host ->
                        if (idx > 0) {
                            HorizontalDivider(color = QqDivider)
                        }
                        val isCurrent = host.deviceId == state.profile.defaultHostDeviceId.trim()
                        val pathLabel = state.hostPathLabel(host.deviceId)
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable { repository.selectHost(host.deviceId) }
                                .padding(vertical = 4.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = if (isCurrent) "${host.name}（当前选中）" else host.name,
                                    fontWeight = if (isCurrent) FontWeight.Bold else FontWeight.Medium,
                                    fontSize = 14.sp,
                                    color = if (isCurrent) QqBlue else QqTextPrimary
                                )
                                Text(
                                    text = "ID: ${host.deviceId.take(12)}… · $pathLabel",
                                    fontSize = 11.sp,
                                    fontFamily = FontFamily.Monospace,
                                    color = QqTextSecondary
                                )
                                if (host.staticLanAddr.isNotBlank()) {
                                    Text(
                                        text = "备用静态内网: ${host.staticLanAddr}",
                                        fontSize = 11.sp,
                                        color = QqTextSecondary
                                    )
                                }
                            }
                            IconButton(onClick = { repository.removeHost(host.deviceId) }) {
                                Icon(
                                    Icons.Default.DeleteOutline,
                                    contentDescription = "删除主机",
                                    tint = QqTextSecondary
                                )
                            }
                        }
                    }
                }
                if (unsavedLanPeers.isNotEmpty()) {
                    HorizontalDivider(color = QqDivider)
                    unsavedLanPeers.forEach { peer ->
                        val addr = peer.addrs.firstOrNull().orEmpty()
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Text(
                                text = "内网自动发现: ${addr.ifEmpty { peer.deviceId.take(10) }}",
                                fontSize = 12.sp,
                                color = QqLanTeal,
                                modifier = Modifier.weight(1f)
                            )
                            TextButton(onClick = { repository.addDiscoveredLanHost(peer) }) {
                                Text("加入主机")
                            }
                        }
                    }
                }
            }
        }

        Card(
            colors = CardDefaults.cardColors(containerColor = QqCard),
            shape = RoundedCornerShape(16.dp),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(
                modifier = Modifier.padding(14.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "云中继网络",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.Bold
                    )
                    TextButton(onClick = { showConfigImportDialog = true }) {
                        Text("一键导入 JSON")
                    }
                }
                Text(
                    text = if (state.relayConnected) {
                        "已安全连接至 ${state.profile.relayAddr}（保存后自动重连，无需手动启停）"
                    } else if (state.profile.isReadyToConnect()) {
                        "中继 ${state.profile.relayAddr} 正在后台自动连接..."
                    } else {
                        "点击右上角「一键导入 JSON」即可自动填入全部中继参数并连网"
                    },
                    fontSize = 12.sp,
                    color = if (state.relayConnected) QqOnlineGreen else QqTextSecondary
                )
                OutlinedTextField(
                    value = displayName,
                    onValueChange = { displayName = it },
                    label = { Text("我的昵称") },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true
                )
                OutlinedTextField(
                    value = relayAddr,
                    onValueChange = { relayAddr = it },
                    label = { Text("云中继地址 (host:port)") },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true
                )
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable { expandRelayAdvanced = !expandRelayAdvanced }
                        .padding(vertical = 4.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = if (expandRelayAdvanced) "收起高级安全与路由参数" else "展开高级安全与路由参数（公钥 / TLS / mDNS）",
                        fontSize = 13.sp,
                        fontWeight = FontWeight.Medium,
                        color = QqBlue
                    )
                    Icon(
                        if (expandRelayAdvanced) Icons.Default.ExpandLess else Icons.Default.ExpandMore,
                        contentDescription = null,
                        tint = QqBlue
                    )
                }

                if (expandRelayAdvanced) {
                    OutlinedTextField(
                        value = serverName,
                        onValueChange = { serverName = it },
                        label = { Text("TLS Server Name（留空默认同中继地址）") },
                        modifier = Modifier.fillMaxWidth(),
                        singleLine = true
                    )
                    OutlinedTextField(
                        value = relayPub,
                        onValueChange = { relayPub = it },
                        label = { Text("中继 Ed25519 公钥（防假冒中继）") },
                        modifier = Modifier.fillMaxWidth(),
                        singleLine = true
                    )
                    OutlinedTextField(
                        value = spkiPin,
                        onValueChange = { spkiPin = it },
                        label = { Text("TLS SPKI Pin（IP 自签证书防伪，域名用 WebPKI 可留空）") },
                        modifier = Modifier.fillMaxWidth(),
                        singleLine = true
                    )
                    OutlinedTextField(
                        value = inviteCode,
                        onValueChange = { inviteCode = it },
                        label = { Text("邀请码（首次接入防滥用带宽）") },
                        modifier = Modifier.fillMaxWidth(),
                        singleLine = true
                    )
                    ToggleRow("使用 WebPKI 域名证书（正式域名替代 SPKI Pin）", useWebPki) { useWebPki = it }
                    ToggleRow("开启局域网直连（同 Wi-Fi 自动不走云中继）", enableLan) { enableLan = it }
                    ToggleRow("开启 mDNS 自动发现（免填内网 IP）", enableMdns) { enableMdns = it }
                    ToggleRow("仅云中继模式 (Relay-Only)", relayOnly) {
                        relayOnly = it
                        scope.launch { repository.setRelayOnly(it) }
                    }
                }

                Button(
                    onClick = { repository.updateProfile(currentEditedProfile()) },
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(20.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = QqBlue)
                ) { Text("保存并自动连接", color = Color.White) }
            }
        }

        Card(
            colors = CardDefaults.cardColors(containerColor = QqCard),
            shape = RoundedCornerShape(16.dp),
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(
                modifier = Modifier.padding(14.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Text(
                    text = "后台自动保活与诊断",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.Bold
                )
                Text(
                    text = "状态: ${if (state.serviceRunning) "自动运行中" else "已手动停止"} · 心跳: ${state.heartbeatIntervalSecs}s · 内网发现: ${state.discoveredLanCount} 台",
                    fontSize = 12.sp,
                    color = QqTextSecondary
                )
                ToggleRow("打开 App 与开机时自动启动保活服务", autoStartOnBoot) {
                    autoStartOnBoot = it
                    repository.updateProfile(currentEditedProfile().copy(autoStartOnBoot = it))
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    OutlinedButton(
                        onClick = {
                            if (state.serviceRunning) {
                                repository.notifyNetworkChanged()
                            } else {
                                repository.updateProfile(currentEditedProfile())
                                AxonForegroundService.start(context)
                            }
                        },
                        modifier = Modifier.weight(1f),
                        shape = RoundedCornerShape(20.dp)
                    ) { Text(if (state.serviceRunning) "快切重连" else "立即启动") }
                    OutlinedButton(
                        onClick = {
                            runCatching {
                                val i = Intent(
                                    Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,
                                    Uri.parse("package:${context.packageName}")
                                )
                                context.startActivity(i)
                            }
                        },
                        modifier = Modifier.weight(1f),
                        shape = RoundedCornerShape(20.dp)
                    ) { Text("电池白名单") }
                }
                if (state.serviceRunning) {
                    TextButton(
                        onClick = { AxonForegroundService.stop(context) },
                        modifier = Modifier.align(Alignment.End)
                    ) { Text("临时停止后台服务", color = QqDangerRed, fontSize = 12.sp) }
                }

                HorizontalDivider(color = QqDivider)
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clickable {
                            expandLogs = !expandLogs
                            if (expandLogs) {
                                repository.refreshLogsNow()
                            }
                        }
                        .padding(vertical = 2.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = if (expandLogs) "收起原生 SDK 诊断日志" else "查看原生 SDK 诊断日志（已脱敏）",
                        fontSize = 12.sp,
                        color = QqTextSecondary
                    )
                    Icon(
                        if (expandLogs) Icons.Default.ExpandLess else Icons.Default.ExpandMore,
                        contentDescription = null,
                        tint = QqTextSecondary
                    )
                }
                if (expandLogs) {
                    val tail = state.recentLogs.takeLast(20)
                    if (tail.isEmpty()) {
                        Text("暂无日志。", fontSize = 11.sp, color = QqTextSecondary)
                    } else {
                        Text(
                            text = tail.joinToString("\n"),
                            fontFamily = FontFamily.Monospace,
                            fontSize = 10.sp,
                            lineHeight = 14.sp,
                            color = QqTextSecondary
                        )
                    }
                }
            }
        }

        Spacer(modifier = Modifier.height(16.dp))
    }

    if (showConfirmResetKeyDialog) {
        AlertDialog(
            onDismissRequest = { showConfirmResetKeyDialog = false },
            title = { Text("确认生成全新加密账号？") },
            text = {
                Text(
                    text = "这将生成一把全新的 UserRootKey（更换 UserID）。你当前已配对的主机和好友将不再识别新账号，需重新配置。确认继续？",
                    fontSize = 13.sp
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        showConfirmResetKeyDialog = false
                        scope.launch { repository.generateNewIdentity() }
                    },
                    colors = ButtonDefaults.buttonColors(containerColor = QqDangerRed)
                ) { Text("确认重置", color = Color.White) }
            },
            dismissButton = {
                TextButton(onClick = { showConfirmResetKeyDialog = false }) { Text("取消") }
            }
        )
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

    if (showImportDialog) {
        var input by remember { mutableStateOf("") }
        var isUserSecret by remember { mutableStateOf(true) }
        var errorText by remember { mutableStateOf<String?>(null) }
        AlertDialog(
            onDismissRequest = { showImportDialog = false },
            title = { Text("导入并硬件加密封装身份") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    ToggleRow("按 User Secret Hex 签发新手机设备证书", isUserSecret) {
                        isUserSecret = it
                    }
                    OutlinedTextField(
                        value = input,
                        onValueChange = { input = it },
                        label = { Text(if (isUserSecret) "64 位 User Secret Hex" else "设备身份 JSON") },
                        minLines = 3,
                        maxLines = 6
                    )
                    if (errorText != null) {
                        Text(errorText ?: "", fontSize = 12.sp, color = QqDangerRed)
                    }
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        scope.launch {
                            val res = if (isUserSecret) {
                                repository.importUserSecretAndProvision(input)
                            } else {
                                repository.importDeviceBundleJson(input)
                            }
                            if (res.isSuccess) {
                                repository.restartOrStartServiceIfReady(forceRestart = true)
                                showImportDialog = false
                            } else {
                                errorText = res.exceptionOrNull()?.message ?: "导入失败"
                            }
                        }
                    }
                ) { Text("写入 Keystore") }
            },
            dismissButton = {
                TextButton(onClick = { showImportDialog = false }) { Text("取消") }
            }
        )
    }

    if (showConfigImportDialog) {
        var input by remember { mutableStateOf("") }
        var errorText by remember { mutableStateOf<String?>(null) }
        val filePicker = rememberLauncherForActivityResult(
            ActivityResultContracts.OpenDocument()
        ) { uri ->
            if (uri != null) {
                runCatching {
                    context.contentResolver.openInputStream(uri)?.bufferedReader()?.use { it.readText() }
                        ?: error("无法读取所选文件")
                }.onSuccess { text ->
                    input = text
                    errorText = null
                }.onFailure { err ->
                    errorText = err.message ?: "读取文件失败"
                }
            }
        }
        AlertDialog(
            onDismissRequest = { showConfigImportDialog = false },
            title = { Text("一键导入配置 JSON") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        text = "可从 Download 选择配置 JSON，导入后会自动保留并追加多台主机，同时立即自动连接。",
                        fontSize = 12.sp,
                        color = QqTextSecondary
                    )
                    OutlinedButton(
                        onClick = { filePicker.launch(arrayOf("application/json", "text/*", "*/*")) },
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(18.dp)
                    ) { Text("从手机文件选择 JSON") }
                    OutlinedTextField(
                        value = input,
                        onValueChange = { input = it },
                        label = { Text("配置 JSON") },
                        minLines = 4,
                        maxLines = 8
                    )
                    if (errorText != null) {
                        Text(errorText ?: "", fontSize = 12.sp, color = QqDangerRed)
                    }
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        scope.launch {
                            val res = repository.importConfigBundleJson(input)
                            if (res.isSuccess) {
                                showConfigImportDialog = false
                            } else {
                                errorText = res.exceptionOrNull()?.message ?: "JSON 解析失败"
                            }
                        }
                    }
                ) { Text("导入并自动连接") }
            },
            dismissButton = {
                TextButton(onClick = { showConfigImportDialog = false }) { Text("取消") }
            }
        )
    }
}

@Composable
private fun ToggleRow(
    label: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(text = label, fontSize = 13.sp, modifier = Modifier.weight(1f))
        Switch(checked = checked, onCheckedChange = onCheckedChange)
    }
}
