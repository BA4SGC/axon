package io.axon.app.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.ime
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Cancel
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Computer
import androidx.compose.material.icons.filled.DeleteSweep
import androidx.compose.material.icons.filled.ExpandLess
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material.icons.filled.FolderOpen
import androidx.compose.material.icons.filled.Memory
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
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
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.axon.app.model.AxonUiState
import io.axon.app.state.AxonRepository
import io.axon.app.ui.theme.QqBg
import io.axon.app.ui.theme.QqBlue
import io.axon.app.ui.theme.QqCard
import io.axon.app.ui.theme.QqDangerRed
import io.axon.app.ui.theme.QqDivider
import io.axon.app.ui.theme.QqOnlineGreen
import io.axon.app.ui.theme.QqTextPrimary
import io.axon.app.ui.theme.QqTextSecondary
import io.axon.app.ui.theme.QqWarnAmber

@Composable
fun AgentScreen(
    state: AxonUiState,
    repository: AxonRepository
) {
    var promptText by remember { mutableStateOf("") }
    var showModelDialog by remember { mutableStateOf(false) }
    var showWorkspaceDialog by remember { mutableStateOf(false) }
    var expandHeaderInIme by remember { mutableStateOf(false) }
    val imeVisible = WindowInsets.ime.getBottom(LocalDensity.current) > 0

    val savedHosts = state.profile.effectiveHosts()
    val currentHostId = state.currentHostId()
    val currentHostName = state.profile.selectedHost()?.name ?: currentHostId.take(8)
    val availableAgents = state.agents.filter { it.available }
    val hostHasNoAi = state.agentsCheckedHostId == currentHostId && currentHostId.isNotEmpty() && availableAgents.isEmpty()

    val selectedAgentId = state.currentHostSelectedAgentId()
    val models = state.currentHostModels()
    val selectedModel = state.currentHostSelectedModel()
    val workspaces = state.currentHostWorkspaces()
    val selectedWorkspace = state.currentHostSelectedWorkspace()

    val activeTaskId = state.currentHostActiveTaskId()
    val streamLines = state.currentHostAgentTimeline()
    val listState = rememberLazyListState()

    fun sendPrompt() {
        if (promptText.isNotBlank()) {
            val p = promptText
            promptText = ""
            repository.launchSubmitAgentTask(
                agentId = selectedAgentId,
                prompt = p,
                workspace = selectedWorkspace,
                model = selectedModel
            )
        }
    }

    LaunchedEffect(imeVisible) {
        if (!imeVisible) {
            expandHeaderInIme = false
        }
    }

    LaunchedEffect(streamLines.size, streamLines.lastOrNull()?.text?.length, imeVisible) {
        if (streamLines.isNotEmpty()) {
            listState.animateScrollToItem(streamLines.size - 1)
        }
    }

    LaunchedEffect(state.relayConnected, currentHostId) {
        if (state.relayConnected && currentHostId.isNotBlank() && state.agentsCheckedHostId != currentHostId) {
            repository.launchRefreshAgents()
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
                    text = "$currentHostName · $selectedAgentId · ${AxonUiState.shortModelLabel(selectedModel)}",
                    fontSize = 12.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = QqTextPrimary,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f)
                )
                Row(
                    modifier = Modifier
                        .clip(RoundedCornerShape(8.dp))
                        .clickable { expandHeaderInIme = true }
                        .padding(horizontal = 4.dp, vertical = 2.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text("设置", fontSize = 11.sp, color = QqBlue)
                    Icon(Icons.Default.ExpandMore, contentDescription = null, tint = QqBlue)
                }
            }
        } else {
            if (savedHosts.isNotEmpty()) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    LazyRow(
                        modifier = Modifier.weight(1f),
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        items(savedHosts, key = { it.deviceId }) { host ->
                            val selected = host.deviceId == currentHostId
                            FilterChip(
                                selected = selected,
                                onClick = { repository.selectHost(host.deviceId) },
                                leadingIcon = { Icon(Icons.Default.Computer, contentDescription = null) },
                                label = { Text(host.name, fontSize = 12.sp) }
                            )
                        }
                    }
                    if (imeVisible) {
                        TextButton(
                            onClick = { expandHeaderInIme = false },
                            contentPadding = PaddingValues(horizontal = 6.dp, vertical = 2.dp)
                        ) {
                            Icon(Icons.Default.ExpandLess, contentDescription = null)
                            Text("收起", fontSize = 12.sp)
                        }
                    }
                }
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                OutlinedButton(
                    onClick = { repository.launchRefreshAgents() },
                    shape = RoundedCornerShape(20.dp),
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp)
                ) {
                    Icon(Icons.Default.Refresh, contentDescription = null)
                    Text("探测 AI", fontSize = 12.sp)
                }
                if (streamLines.isNotEmpty()) {
                    OutlinedButton(
                        onClick = { repository.clearCurrentHostAgentChat() },
                        shape = RoundedCornerShape(20.dp),
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp)
                    ) {
                        Icon(Icons.Default.DeleteSweep, contentDescription = null)
                        Text("新对话", fontSize = 12.sp)
                    }
                }
                if (activeTaskId != null) {
                    OutlinedButton(
                        onClick = { repository.launchCancelAgentTask(activeTaskId) },
                        shape = RoundedCornerShape(20.dp),
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 4.dp)
                    ) {
                        Icon(Icons.Default.Cancel, contentDescription = null, tint = QqDangerRed)
                        Text("停止", color = QqDangerRed, fontSize = 12.sp)
                    }
                }
            }

            if (availableAgents.isNotEmpty()) {
                LazyRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    items(availableAgents, key = { it.agentId }) { agent ->
                        val shortDesc = if (agent.agentId == "opencode-acp") {
                            "ACP · 交互审批"
                        } else if (agent.agentId == "opencode-cli") {
                            "CLI · 单次流式"
                        } else {
                            agent.version
                        }
                        FilterChip(
                            selected = selectedAgentId == agent.agentId,
                            onClick = { repository.selectAgentForCurrentHost(agent.agentId) },
                            label = { Text("${agent.agentId} ($shortDesc)", fontSize = 12.sp) }
                        )
                    }
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    SelectorPillCard(
                        icon = { Icon(Icons.Default.Memory, contentDescription = null, tint = QqBlue) },
                        title = "模型",
                        value = AxonUiState.shortModelLabel(selectedModel),
                        modifier = Modifier.weight(1f),
                        onClick = { showModelDialog = true }
                    )
                    SelectorPillCard(
                        icon = { Icon(Icons.Default.FolderOpen, contentDescription = null, tint = QqBlue) },
                        title = "目录",
                        value = AxonUiState.shortWorkspaceLabel(selectedWorkspace),
                        modifier = Modifier.weight(1f),
                        onClick = { showWorkspaceDialog = true }
                    )
                }
            } else if (hostHasNoAi) {
                Card(
                    colors = CardDefaults.cardColors(containerColor = QqWarnAmber.copy(alpha = 0.14f)),
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = "当前主机「$currentHostName」未安装可用 AI Agent（例如嵌入式开发板仅提供终端）。可在上方一键切换至装有 OpenCode 的主机。",
                        fontSize = 12.sp,
                        color = QqTextPrimary,
                        modifier = Modifier.padding(10.dp)
                    )
                }
            }
        }

        ApprovalsSection(state = state, repository = repository)

        LazyColumn(
            state = listState,
            modifier = Modifier
                .weight(1f)
                .fillMaxWidth()
                .heightIn(min = 120.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            if (streamLines.isEmpty()) {
                item(key = "welcome_card") {
                    Card(
                        colors = CardDefaults.cardColors(containerColor = QqCard),
                        shape = RoundedCornerShape(14.dp),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(
                            modifier = Modifier.padding(14.dp),
                            verticalArrangement = Arrangement.spacedBy(6.dp)
                        ) {
                            Text(
                                text = "OpenCode 远程 AI 助手",
                                fontWeight = FontWeight.Bold,
                                fontSize = 15.sp,
                                color = QqTextPrimary
                            )
                            Text(
                                text = "已默认选用高速模型（如 glm-5.3-flash），上方可随时点选模型与工作目录。任务在家里主机后台运行，切到其他页面或稍后返回都不会丢失记录。",
                                fontSize = 13.sp,
                                color = QqTextSecondary
                            )
                        }
                    }
                }
            } else {
                itemsIndexed(
                    items = streamLines,
                    key = { idx, line -> "${idx}_${line.taskId}_${line.eventSeq}_${line.kind}" }
                ) { _, line ->
                    if (line.kind == -1) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.End
                        ) {
                            Column(
                                modifier = Modifier
                                    .widthIn(max = 280.dp)
                                    .clip(RoundedCornerShape(16.dp, 4.dp, 16.dp, 16.dp))
                                    .background(QqBlue)
                                    .padding(horizontal = 12.dp, vertical = 9.dp)
                            ) {
                                Text(
                                    text = line.text,
                                    fontSize = 14.sp,
                                    color = Color.White
                                )
                            }
                        }
                    } else {
                        val accent = when (line.kind) {
                            2 -> QqTextSecondary
                            3 -> QqWarnAmber
                            4 -> QqBlue
                            5 -> QqOnlineGreen
                            6 -> QqDangerRed
                            7, 8 -> QqWarnAmber
                            else -> QqBlue
                        }
                        val badgeLabel = when {
                            !line.toolName.isNullOrBlank() -> "工具: ${line.toolName}"
                            line.kind == -2 -> "思考中"
                            line.kind == 2 -> "思考过程"
                            line.kind == 3 -> "工具调用"
                            line.kind == 4 -> "工具返回"
                            line.kind == 5 -> "已完成"
                            line.kind == 6 -> "执行失败"
                            line.kind == 7 -> "已取消"
                            line.kind == 8 -> "已暂停（人工接管）"
                            else -> null
                        }
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.Top
                        ) {
                            QqAvatarCircle(label = "AI", seed = selectedAgentId, sizeDp = 32)
                            Spacer(modifier = Modifier.width(8.dp))
                            Column(
                                modifier = Modifier
                                    .widthIn(max = 290.dp)
                                    .clip(RoundedCornerShape(4.dp, 16.dp, 16.dp, 16.dp))
                                    .background(QqCard)
                                    .padding(horizontal = 12.dp, vertical = 9.dp),
                                verticalArrangement = Arrangement.spacedBy(4.dp)
                            ) {
                                if (badgeLabel != null) {
                                    Box(
                                        modifier = Modifier
                                            .clip(RoundedCornerShape(6.dp))
                                            .background(accent.copy(alpha = 0.14f))
                                            .padding(horizontal = 6.dp, vertical = 2.dp)
                                    ) {
                                        Text(
                                            text = badgeLabel,
                                            color = accent,
                                            fontSize = 11.sp,
                                            fontWeight = FontWeight.Bold
                                        )
                                    }
                                }
                                if (line.text.isNotBlank() && !(line.kind == 5 && line.text == "completed")) {
                                    Text(
                                        text = line.text,
                                        fontSize = 13.sp,
                                        fontFamily = if (!line.toolName.isNullOrBlank()) FontFamily.Monospace else FontFamily.Default,
                                        color = if (line.kind == 6) QqDangerRed else if (line.kind == -2 || line.kind == 2) QqTextSecondary else QqTextPrimary
                                    )
                                }
                            }
                        }
                    }
                }
                if (activeTaskId != null && streamLines.lastOrNull()?.kind != -2) {
                    item(key = "running_status_$activeTaskId") {
                        Text(
                            text = "AI 仍在后台处理中（可切去其他页面，结果会自动保留）...",
                            fontSize = 11.sp,
                            color = QqTextSecondary,
                            modifier = Modifier.padding(horizontal = 8.dp, vertical = 2.dp)
                        )
                    }
                }
            }
        }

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
                value = promptText,
                onValueChange = { promptText = it },
                modifier = Modifier.weight(1f),
                placeholder = {
                    Text(
                        text = if (hostHasNoAi) {
                            "当前主机无 AI，请在上方切换主机"
                        } else {
                            "给 $currentHostName (${AxonUiState.shortModelLabel(selectedModel)}) 发指令..."
                        },
                        fontSize = 13.sp
                    )
                },
                colors = OutlinedTextFieldDefaults.colors(
                    focusedBorderColor = Color.Transparent,
                    unfocusedBorderColor = Color.Transparent
                ),
                maxLines = 3,
                keyboardOptions = KeyboardOptions(imeAction = ImeAction.Send),
                keyboardActions = KeyboardActions(onSend = { sendPrompt() })
            )
            Button(
                onClick = { sendPrompt() },
                shape = RoundedCornerShape(18.dp),
                colors = ButtonDefaults.buttonColors(containerColor = QqBlue),
                contentPadding = PaddingValues(horizontal = 14.dp, vertical = 6.dp)
            ) {
                Text("发送", color = Color.White, fontSize = 13.sp)
            }
        }
    }

    if (showModelDialog) {
        ModelPickerDialog(
            models = models,
            selectedModel = selectedModel,
            onDismiss = { showModelDialog = false },
            onSelect = { chosen ->
                repository.selectModelForCurrentHost(chosen)
                showModelDialog = false
            }
        )
    }

    if (showWorkspaceDialog) {
        WorkspacePickerDialog(
            workspaces = workspaces,
            selectedWorkspace = selectedWorkspace,
            onDismiss = { showWorkspaceDialog = false },
            onSelect = { chosen ->
                repository.selectWorkspaceForCurrentHost(chosen)
                showWorkspaceDialog = false
            }
        )
    }
}

@Composable
private fun SelectorPillCard(
    icon: @Composable () -> Unit,
    title: String,
    value: String,
    modifier: Modifier = Modifier,
    onClick: () -> Unit
) {
    Row(
        modifier = modifier
            .clip(RoundedCornerShape(12.dp))
            .background(QqCard)
            .clickable(onClick = onClick)
            .padding(horizontal = 10.dp, vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(6.dp)
    ) {
        icon()
        Column(modifier = Modifier.weight(1f)) {
            Text(text = title, fontSize = 10.sp, color = QqTextSecondary)
            Text(
                text = value,
                fontSize = 12.sp,
                fontWeight = FontWeight.SemiBold,
                color = QqTextPrimary,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
        Icon(Icons.Default.ExpandMore, contentDescription = null, tint = QqTextSecondary)
    }
}

@Composable
private fun ModelPickerDialog(
    models: List<String>,
    selectedModel: String,
    onDismiss: () -> Unit,
    onSelect: (String) -> Unit
) {
    var customModel by remember(selectedModel) { mutableStateOf(selectedModel) }
    val scroll = rememberScrollState()
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("选择 OpenCode 模型") },
        text = {
            Column(
                modifier = Modifier
                    .heightIn(max = 360.dp)
                    .verticalScroll(scroll),
                verticalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                if (models.isEmpty()) {
                    Text(
                        text = "主机暂未上报模型列表，可先点「探测 AI」或在下方手动输入 provider/model。",
                        fontSize = 12.sp,
                        color = QqTextSecondary
                    )
                } else {
                    models.forEachIndexed { idx, modelId ->
                        if (idx > 0) {
                            HorizontalDivider(color = QqDivider)
                        }
                        val isSelected = modelId == selectedModel
                        val isFlashDefault = modelId.endsWith("/glm-5.3-flash")
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable { onSelect(modelId) }
                                .padding(vertical = 8.dp, horizontal = 4.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = if (isFlashDefault) {
                                        "${AxonUiState.shortModelLabel(modelId)}（推荐默认 · 极速）"
                                    } else {
                                        AxonUiState.shortModelLabel(modelId)
                                    },
                                    fontSize = 13.sp,
                                    fontWeight = if (isSelected) FontWeight.Bold else FontWeight.Medium,
                                    color = if (isSelected) QqBlue else QqTextPrimary
                                )
                                Text(
                                    text = modelId,
                                    fontSize = 11.sp,
                                    fontFamily = FontFamily.Monospace,
                                    color = QqTextSecondary
                                )
                            }
                            if (isSelected) {
                                Icon(Icons.Default.Check, contentDescription = null, tint = QqBlue)
                            }
                        }
                    }
                }
                HorizontalDivider(color = QqDivider)
                OutlinedTextField(
                    value = customModel,
                    onValueChange = { customModel = it },
                    label = { Text("或手动输入模型 ID (provider/model)") },
                    singleLine = true,
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(top = 6.dp)
                )
            }
        },
        confirmButton = {
            Button(onClick = { onSelect(customModel.trim()) }) {
                Text("确定")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("取消") }
        }
    )
}

@Composable
private fun WorkspacePickerDialog(
    workspaces: List<String>,
    selectedWorkspace: String,
    onDismiss: () -> Unit,
    onSelect: (String) -> Unit
) {
    var customPath by remember(selectedWorkspace) { mutableStateOf(selectedWorkspace) }
    val scroll = rememberScrollState()
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("选择主机工作目录") },
        text = {
            Column(
                modifier = Modifier
                    .heightIn(max = 360.dp)
                    .verticalScroll(scroll),
                verticalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                if (workspaces.isEmpty()) {
                    Text(
                        text = "主机暂未上报可选目录，可先点「探测 AI」或在下方手动输入允许目录路径。",
                        fontSize = 12.sp,
                        color = QqTextSecondary
                    )
                } else {
                    workspaces.forEachIndexed { idx, path ->
                        if (idx > 0) {
                            HorizontalDivider(color = QqDivider)
                        }
                        val isSelected = path == selectedWorkspace
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable { onSelect(path) }
                                .padding(vertical = 8.dp, horizontal = 4.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = AxonUiState.shortWorkspaceLabel(path),
                                    fontSize = 13.sp,
                                    fontWeight = if (isSelected) FontWeight.Bold else FontWeight.Medium,
                                    color = if (isSelected) QqBlue else QqTextPrimary
                                )
                                Text(
                                    text = path,
                                    fontSize = 11.sp,
                                    fontFamily = FontFamily.Monospace,
                                    color = QqTextSecondary
                                )
                            }
                            if (isSelected) {
                                Icon(Icons.Default.Check, contentDescription = null, tint = QqBlue)
                            }
                        }
                    }
                }
                HorizontalDivider(color = QqDivider)
                OutlinedTextField(
                    value = customPath,
                    onValueChange = { customPath = it },
                    label = { Text("或自定义白名单子目录路径") },
                    singleLine = true,
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(top = 6.dp)
                )
            }
        },
        confirmButton = {
            Button(onClick = { onSelect(customPath.trim()) }) {
                Text("使用此目录")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("取消") }
        }
    )
}
