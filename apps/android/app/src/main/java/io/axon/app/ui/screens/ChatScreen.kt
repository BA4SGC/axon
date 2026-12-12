package io.axon.app.ui.screens

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Groups
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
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
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.axon.app.model.AxonUiState
import io.axon.app.model.FriendItem
import io.axon.app.state.AxonRepository
import io.axon.app.ui.theme.QqBg
import io.axon.app.ui.theme.QqBlue
import io.axon.app.ui.theme.QqBlueSoft
import io.axon.app.ui.theme.QqCard
import io.axon.app.ui.theme.QqDangerRed
import io.axon.app.ui.theme.QqDivider
import io.axon.app.ui.theme.QqOnlineGreen
import io.axon.app.ui.theme.QqTextPrimary
import io.axon.app.ui.theme.QqTextSecondary
import kotlinx.coroutines.launch
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ChatScreen(
    state: AxonUiState,
    repository: AxonRepository,
    openAddFriendSignal: Boolean,
    onConsumeAddFriendSignal: () -> Unit,
    openNewGroupSignal: Boolean,
    onConsumeNewGroupSignal: () -> Unit,
    onJumpToApprovals: () -> Unit
) {
    val scope = rememberCoroutineScope()
    var searchQuery by remember { mutableStateOf("") }
    var messageInput by remember { mutableStateOf("") }
    var showAddFriendDialog by remember { mutableStateOf(false) }
    var showCreateGroupDialog by remember { mutableStateOf(false) }
    var verifyTarget by remember { mutableStateOf<FriendItem?>(null) }

    LaunchedEffect(openAddFriendSignal) {
        if (openAddFriendSignal) {
            showAddFriendDialog = true
            onConsumeAddFriendSignal()
        }
    }
    LaunchedEffect(openNewGroupSignal) {
        if (openNewGroupSignal) {
            showCreateGroupDialog = true
            onConsumeNewGroupSignal()
        }
    }

    val selectedId = state.selectedConversationId
    if (selectedId != null) {
        val isGroup = state.selectedConversationIsGroup
        val friend = state.friends.firstOrNull { !isGroup && it.userId == selectedId }
        val group = state.groups.firstOrNull { isGroup && it.groupId == selectedId }
        val title = when {
            friend != null -> friend.displayName
            group != null -> group.name
            else -> selectedId.take(12)
        }
        val messages = state.messagesByConversation[selectedId].orEmpty()
        val listState = rememberLazyListState()

        LaunchedEffect(messages.size) {
            if (messages.isNotEmpty()) {
                listState.animateScrollToItem(messages.size - 1)
            }
        }

        Column(
            modifier = Modifier
                .fillMaxSize()
                .background(QqBg)
        ) {
            TopAppBar(
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = QqCard,
                    titleContentColor = QqTextPrimary
                ),
                navigationIcon = {
                    IconButton(onClick = { repository.selectConversation(null, false) }) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "返回")
                    }
                },
                title = {
                    Column {
                        Text(
                            text = title,
                            fontWeight = FontWeight.SemiBold,
                            fontSize = 16.sp
                        )
                        Text(
                            text = if (isGroup) "成对端到端加密群聊" else "端到端加密 · 零主机权限",
                            fontSize = 11.sp,
                            color = QqTextSecondary
                        )
                    }
                },
                actions = {
                    if (friend != null) {
                        IconButton(onClick = { verifyTarget = friend }) {
                            Icon(
                                if (friend.keyAlert) Icons.Default.Warning else Icons.Default.VerifiedUser,
                                contentDescription = "核验安全码",
                                tint = when {
                                    friend.keyAlert -> QqDangerRed
                                    friend.verified -> QqOnlineGreen
                                    else -> QqBlue
                                }
                            )
                        }
                    }
                }
            )
            HorizontalDivider(color = QqDivider)

            LazyColumn(
                state = listState,
                modifier = Modifier
                    .weight(1f)
                    .fillMaxWidth()
                    .padding(horizontal = 12.dp, vertical = 10.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                items(messages, key = { "${it.msgId}_${it.sentAtMs}" }) { msg ->
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = if (msg.outgoing) Arrangement.End else Arrangement.Start,
                        verticalAlignment = Alignment.Top
                    ) {
                        if (!msg.outgoing) {
                            QqAvatarCircle(
                                label = title.firstOrNull()?.uppercaseChar()?.toString() ?: "F",
                                seed = msg.senderUserId,
                                sizeDp = 36
                            )
                            Spacer(modifier = Modifier.width(8.dp))
                        }
                        Column(
                            horizontalAlignment = if (msg.outgoing) Alignment.End else Alignment.Start
                        ) {
                            if (!msg.outgoing && msg.isGroup) {
                                Text(
                                    text = msg.senderUserId.take(10),
                                    fontSize = 11.sp,
                                    color = QqTextSecondary,
                                    modifier = Modifier.padding(bottom = 2.dp)
                                )
                            }
                            Box(
                                modifier = Modifier
                                    .widthIn(max = 260.dp)
                                    .clip(
                                        RoundedCornerShape(
                                            topStart = if (msg.outgoing) 16.dp else 4.dp,
                                            topEnd = if (msg.outgoing) 4.dp else 16.dp,
                                            bottomStart = 16.dp,
                                            bottomEnd = 16.dp
                                        )
                                    )
                                    .background(if (msg.outgoing) QqBlue else QqCard)
                                    .padding(horizontal = 13.dp, vertical = 9.dp)
                            ) {
                                Text(
                                    text = msg.text,
                                    color = if (msg.outgoing) Color.White else QqTextPrimary,
                                    fontSize = 15.sp,
                                    lineHeight = 20.sp
                                )
                            }
                            val meta = buildList {
                                if (msg.viaOffline) add("离线信箱")
                                if (msg.deliveryState.isNotEmpty()) add(msg.deliveryState)
                            }.joinToString(" · ")
                            if (meta.isNotEmpty()) {
                                Text(
                                    text = meta,
                                    fontSize = 10.sp,
                                    color = QqTextSecondary,
                                    modifier = Modifier.padding(top = 2.dp, start = 4.dp, end = 4.dp)
                                )
                            }
                        }
                        if (msg.outgoing) {
                            Spacer(modifier = Modifier.width(8.dp))
                            QqAvatarCircle(
                                label = state.profile.displayName.firstOrNull()?.uppercaseChar()?.toString() ?: "我",
                                seed = state.userId,
                                sizeDp = 36
                            )
                        }
                    }
                }
            }

            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(QqCard)
                    .padding(horizontal = 10.dp, vertical = 8.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                val sendCurrentMsg = {
                    val txt = messageInput.trim()
                    if (txt.isNotEmpty()) {
                        messageInput = ""
                        scope.launch {
                            repository.sendChatMessage(
                                targetId = selectedId,
                                isGroup = isGroup,
                                text = txt
                            )
                        }
                    }
                }
                OutlinedTextField(
                    value = messageInput,
                    onValueChange = { messageInput = it },
                    modifier = Modifier.weight(1f),
                    placeholder = { Text("输入加密消息...", fontSize = 14.sp) },
                    shape = RoundedCornerShape(24.dp),
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedContainerColor = QqBg,
                        unfocusedContainerColor = QqBg,
                        focusedBorderColor = QqBlue,
                        unfocusedBorderColor = Color.Transparent
                    ),
                    singleLine = true,
                    keyboardOptions = KeyboardOptions(imeAction = ImeAction.Send),
                    keyboardActions = KeyboardActions(onSend = { sendCurrentMsg() })
                )
                Button(
                    onClick = { sendCurrentMsg() },
                    shape = RoundedCornerShape(22.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = QqBlue)
                ) {
                    Text("发送", color = Color.White)
                }
            }
        }
    } else {
        val latestPendingTitle = state.approvals.firstOrNull { !it.closed }?.title ?: ""
        val filteredFriends = state.friends.filter {
            searchQuery.isBlank() ||
                it.displayName.contains(searchQuery, ignoreCase = true) ||
                it.userId.contains(searchQuery, ignoreCase = true)
        }
        val filteredGroups = state.groups.filter {
            searchQuery.isBlank() || it.name.contains(searchQuery, ignoreCase = true)
        }

        Column(
            modifier = Modifier
                .fillMaxSize()
                .background(QqBg)
        ) {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .background(QqCard)
                    .padding(horizontal = 12.dp, vertical = 8.dp)
            ) {
                OutlinedTextField(
                    value = searchQuery,
                    onValueChange = { searchQuery = it },
                    modifier = Modifier.fillMaxWidth(),
                    placeholder = { Text("搜索好友、群聊或会话", fontSize = 14.sp) },
                    leadingIcon = { Icon(Icons.Default.Search, contentDescription = null, tint = QqTextSecondary) },
                    shape = RoundedCornerShape(22.dp),
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedContainerColor = QqBg,
                        unfocusedContainerColor = QqBg,
                        focusedBorderColor = QqBlue,
                        unfocusedBorderColor = Color.Transparent
                    ),
                    singleLine = true
                )
            }

            PendingApprovalPinnedBanner(
                pendingCount = state.pendingApprovalCount,
                latestTitle = latestPendingTitle,
                onClick = onJumpToApprovals
            )

            LazyColumn(
                modifier = Modifier
                    .weight(1f)
                    .fillMaxWidth()
                    .background(QqCard)
            ) {
                if (filteredFriends.isEmpty() && filteredGroups.isEmpty()) {
                    item {
                        Column(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(28.dp),
                            horizontalAlignment = Alignment.CenterHorizontally,
                            verticalArrangement = Arrangement.spacedBy(10.dp)
                        ) {
                            Text(
                                text = "还没有聊天会话",
                                style = MaterialTheme.typography.titleMedium,
                                fontWeight = FontWeight.SemiBold
                            )
                            Text(
                                text = "点击右上角「+」添加同学/好友名片，或直接发起端到端加密群聊。好友权限与家庭主机完全隔离。",
                                fontSize = 13.sp,
                                color = QqTextSecondary
                            )
                            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                                Button(
                                    onClick = { showAddFriendDialog = true },
                                    shape = RoundedCornerShape(20.dp)
                                ) { Text("添加好友") }
                                OutlinedButton(
                                    onClick = { showCreateGroupDialog = true },
                                    shape = RoundedCornerShape(20.dp)
                                ) { Text("创建群聊") }
                            }
                        }
                    }
                } else {
                    items(filteredGroups, key = { "g_${it.groupId}" }) { group ->
                        val lastMsg = state.messagesByConversation[group.groupId]?.lastOrNull()
                        ConversationRow(
                            title = group.name,
                            subtitle = lastMsg?.text ?: "端到端成对加密群聊",
                            timeLabel = lastMsg?.let { formatShortTime(it.sentAtMs) } ?: "",
                            isGroup = true,
                            verified = true,
                            keyAlert = false,
                            seed = group.groupId,
                            onClick = { repository.selectConversation(group.groupId, isGroup = true) }
                        )
                        HorizontalDivider(
                            modifier = Modifier.padding(start = 72.dp),
                            color = QqDivider
                        )
                    }
                    items(filteredFriends, key = { "f_${it.userId}" }) { friend ->
                        val lastMsg = state.messagesByConversation[friend.userId]?.lastOrNull()
                        ConversationRow(
                            title = friend.displayName,
                            subtitle = lastMsg?.text ?: "点击开始端到端加密聊天",
                            timeLabel = lastMsg?.let { formatShortTime(it.sentAtMs) } ?: "",
                            isGroup = false,
                            verified = friend.verified,
                            keyAlert = friend.keyAlert,
                            seed = friend.userId,
                            onClick = { repository.selectConversation(friend.userId, isGroup = false) }
                        )
                        HorizontalDivider(
                            modifier = Modifier.padding(start = 72.dp),
                            color = QqDivider
                        )
                    }
                }
            }
        }
    }

    if (showAddFriendDialog) {
        val ctx = LocalContext.current
        var cardJson by remember { mutableStateOf("") }
        var errorText by remember { mutableStateOf<String?>(null) }
        val cardPicker = rememberLauncherForActivityResult(
            ActivityResultContracts.OpenDocument()
        ) { uri ->
            if (uri != null) {
                runCatching {
                    ctx.contentResolver.openInputStream(uri)?.bufferedReader()?.use { it.readText() }
                        ?: error("无法读取所选文件")
                }.onSuccess { text ->
                    cardJson = text
                    errorText = null
                }.onFailure { err ->
                    errorText = err.message ?: "读取文件失败"
                }
            }
        }
        AlertDialog(
            onDismissRequest = { showAddFriendDialog = false },
            title = { Text("添加好友（名片 JSON）") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedButton(
                        onClick = { cardPicker.launch(arrayOf("application/json", "text/*", "*/*")) },
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(18.dp)
                    ) { Text("从手机文件选择名片 JSON") }
                    OutlinedTextField(
                        value = cardJson,
                        onValueChange = { cardJson = it },
                        label = { Text("联系人名片 JSON") },
                        minLines = 4,
                        maxLines = 8
                    )
                    if (errorText != null) {
                        Text(errorText!!, color = QqDangerRed, fontSize = 12.sp)
                    }
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        scope.launch {
                            val res = repository.addFriendContact(cardJson)
                            if (res.isSuccess) {
                                showAddFriendDialog = false
                            } else {
                                errorText = res.exceptionOrNull()?.message
                            }
                        }
                    }
                ) { Text("添加") }
            },
            dismissButton = {
                TextButton(onClick = { showAddFriendDialog = false }) { Text("取消") }
            }
        )
    }

    if (showCreateGroupDialog) {
        var groupName by remember { mutableStateOf("") }
        var selectedMembers by remember { mutableStateOf(setOf<String>()) }
        AlertDialog(
            onDismissRequest = { showCreateGroupDialog = false },
            title = { Text("发起端到端加密群聊") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = groupName,
                        onValueChange = { groupName = it },
                        label = { Text("群名称") },
                        singleLine = true
                    )
                    if (state.friends.isEmpty()) {
                        Text("请先添加至少一名好友。", fontSize = 12.sp, color = QqTextSecondary)
                    } else {
                        state.friends.forEach { friend ->
                            val picked = friend.userId in selectedMembers
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(8.dp))
                                    .background(if (picked) QqBlueSoft else Color.Transparent)
                                    .clickable {
                                        selectedMembers = if (picked) {
                                            selectedMembers - friend.userId
                                        } else {
                                            selectedMembers + friend.userId
                                        }
                                    }
                                    .padding(horizontal = 8.dp, vertical = 6.dp),
                                horizontalArrangement = Arrangement.SpaceBetween
                            ) {
                                Text(friend.displayName)
                                Text(
                                    if (picked) "已选" else "选择",
                                    color = if (picked) QqBlue else QqTextSecondary
                                )
                            }
                        }
                    }
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        if (groupName.isNotBlank()) {
                            scope.launch {
                                repository.createGroup(groupName, selectedMembers.toList())
                                showCreateGroupDialog = false
                            }
                        }
                    }
                ) { Text("创建") }
            },
            dismissButton = {
                TextButton(onClick = { showCreateGroupDialog = false }) { Text("取消") }
            }
        )
    }

    verifyTarget?.let { friend ->
        AlertDialog(
            onDismissRequest = { verifyTarget = null },
            title = { Text("核验好友安全码") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("请通过线下/语音与「${friend.displayName}」比对以下 12 位安全码：")
                    Card(
                        colors = CardDefaults.cardColors(containerColor = QqBlueSoft),
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(
                            text = friend.safetyCode,
                            style = MaterialTheme.typography.headlineSmall,
                            color = QqBlue,
                            fontWeight = FontWeight.Bold,
                            modifier = Modifier.padding(14.dp)
                        )
                    }
                    Text("UserID: ${friend.userId}", fontSize = 11.sp, color = QqTextSecondary)
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        scope.launch {
                            repository.verifyFriend(friend.userId)
                            verifyTarget = null
                        }
                    }
                ) { Text("确认一致并标记已核验") }
            },
            dismissButton = {
                OutlinedButton(onClick = { verifyTarget = null }) { Text("关闭") }
            }
        )
    }
}

@Composable
private fun ConversationRow(
    title: String,
    subtitle: String,
    timeLabel: String,
    isGroup: Boolean,
    verified: Boolean,
    keyAlert: Boolean,
    seed: String,
    onClick: () -> Unit
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable { onClick() }
            .padding(horizontal = 14.dp, vertical = 12.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        if (isGroup) {
            Box(
                modifier = Modifier
                    .size(46.dp)
                    .clip(CircleShape)
                    .background(QqBlueSoft),
                contentAlignment = Alignment.Center
            ) {
                Icon(Icons.Default.Groups, contentDescription = null, tint = QqBlue)
            }
        } else {
            QqAvatarCircle(
                label = title.firstOrNull()?.uppercaseChar()?.toString() ?: "A",
                seed = seed,
                sizeDp = 46
            )
        }
        Column(modifier = Modifier.weight(1f)) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                Text(
                    text = title,
                    fontSize = 16.sp,
                    fontWeight = FontWeight.Medium,
                    color = QqTextPrimary,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                if (!isGroup && keyAlert) {
                    Icon(
                        Icons.Default.Warning,
                        contentDescription = null,
                        tint = QqDangerRed,
                        modifier = Modifier.size(14.dp)
                    )
                } else if (!isGroup && verified) {
                    Icon(
                        Icons.Default.VerifiedUser,
                        contentDescription = null,
                        tint = QqOnlineGreen,
                        modifier = Modifier.size(14.dp)
                    )
                }
            }
            Spacer(modifier = Modifier.height(3.dp))
            Text(
                text = subtitle,
                fontSize = 13.sp,
                color = QqTextSecondary,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
        }
        if (timeLabel.isNotEmpty()) {
            Text(
                text = timeLabel,
                fontSize = 11.sp,
                color = QqTextSecondary
            )
        }
    }
}

@Composable
fun QqAvatarCircle(
    label: String,
    seed: String,
    sizeDp: Int
) {
    val palette = listOf(
        Color(0xFF0099FF),
        Color(0xFF10B981),
        Color(0xFF6366F1),
        Color(0xFFF59E0B),
        Color(0xFFEC4899),
        Color(0xFF14B8A6)
    )
    val bg = palette[(seed.hashCode() and 0x7FFFFFFF) % palette.size]
    Box(
        modifier = Modifier
            .size(sizeDp.dp)
            .clip(CircleShape)
            .background(bg),
        contentAlignment = Alignment.Center
    ) {
        Text(
            text = label,
            color = Color.White,
            fontWeight = FontWeight.Bold,
            fontSize = (sizeDp * 0.42f).sp
        )
    }
}

private fun formatShortTime(tsMs: Long): String {
    if (tsMs <= 0L) {
        return ""
    }
    return SimpleDateFormat("HH:mm", Locale.getDefault()).format(Date(tsMs))
}
