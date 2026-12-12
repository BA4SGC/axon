package io.axon.app.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.ime
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.Chat
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Person
import androidx.compose.material.icons.filled.SmartToy
import androidx.compose.material.icons.filled.Terminal
import androidx.compose.material3.Badge
import androidx.compose.material3.BadgedBox
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.axon.app.service.AxonForegroundService
import io.axon.app.state.AxonRepository
import io.axon.app.ui.screens.AgentScreen
import io.axon.app.ui.screens.ChatScreen
import io.axon.app.ui.screens.SettingsScreen
import io.axon.app.ui.screens.TerminalScreen
import io.axon.app.ui.theme.QqBg
import io.axon.app.ui.theme.QqBlue
import io.axon.app.ui.theme.QqBlueDark
import io.axon.app.ui.theme.QqBlueSoft
import io.axon.app.ui.theme.QqCard
import io.axon.app.ui.theme.QqLanTeal
import io.axon.app.ui.theme.QqOnlineGreen
import io.axon.app.ui.theme.QqTextSecondary
import io.axon.app.ui.theme.QqWarnAmber
import kotlinx.coroutines.launch

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun AxonAppRoot(
    repository: AxonRepository,
    selectedTab: Int,
    onSelectTab: (Int) -> Unit
) {
    val state by repository.uiState.collectAsState()
    val snackbarHostState = remember { SnackbarHostState() }
    val scope = rememberCoroutineScope()
    var showQuickMenu by remember { mutableStateOf(false) }
    var triggerAddFriend by remember { mutableStateOf(false) }
    var triggerNewGroup by remember { mutableStateOf(false) }

    LaunchedEffect(state.bannerMessage) {
        val msg = state.bannerMessage
        if (!msg.isNullOrBlank()) {
            snackbarHostState.showSnackbar(msg)
            repository.clearBanner()
        }
    }

    val statusLabel = state.activeHostPathLabel()
    val onlineDotColor = when {
        statusLabel.startsWith("LAN") -> QqLanTeal
        state.relayConnected -> QqOnlineGreen
        state.serviceRunning -> QqWarnAmber
        else -> Color(0xFF94A3B8)
    }
    val displayTitle = state.profile.displayName.ifBlank { "Axon" }
    val avatarLetter = displayTitle.firstOrNull()?.uppercaseChar()?.toString() ?: "A"
    val inChatRoom = selectedTab == AxonForegroundService.TAB_CHAT && state.selectedConversationId != null
    val imeVisible = WindowInsets.ime.getBottom(LocalDensity.current) > 0
    val hideTopBar = inChatRoom || (
        imeVisible && (
            selectedTab == AxonForegroundService.TAB_TERMINAL ||
                selectedTab == AxonForegroundService.TAB_AGENT
            )
        )

    Scaffold(
        containerColor = QqBg,
        snackbarHost = { SnackbarHost(snackbarHostState) },
        topBar = {
            if (!hideTopBar) {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(
                            Brush.horizontalGradient(
                                colors = listOf(QqBlueDark, QqBlue)
                            )
                        )
                ) {
                    TopAppBar(
                        colors = TopAppBarDefaults.topAppBarColors(
                            containerColor = Color.Transparent,
                            titleContentColor = Color.White,
                            actionIconContentColor = Color.White
                        ),
                        title = {
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(10.dp),
                                modifier = Modifier.clickable {
                                    onSelectTab(AxonForegroundService.TAB_SETTINGS)
                                }
                            ) {
                                Box(modifier = Modifier.size(38.dp)) {
                                    Box(
                                        modifier = Modifier
                                            .size(36.dp)
                                            .clip(CircleShape)
                                            .background(Color.White.copy(alpha = 0.25f))
                                            .border(1.5.dp, Color.White.copy(alpha = 0.7f), CircleShape),
                                        contentAlignment = Alignment.Center
                                    ) {
                                        Text(
                                            text = avatarLetter,
                                            color = Color.White,
                                            fontWeight = FontWeight.Bold,
                                            fontSize = 16.sp
                                        )
                                    }
                                    Box(
                                        modifier = Modifier
                                            .size(11.dp)
                                            .align(Alignment.BottomEnd)
                                            .clip(CircleShape)
                                            .background(onlineDotColor)
                                            .border(1.5.dp, QqBlueDark, CircleShape)
                                    )
                                }
                                Column {
                                    Text(
                                        text = displayTitle,
                                        fontWeight = FontWeight.SemiBold,
                                        fontSize = 16.sp,
                                        color = Color.White
                                    )
                                    Text(
                                        text = if (state.relayConnected) "在线 · $statusLabel" else "未连接 · $statusLabel",
                                        fontSize = 11.sp,
                                        color = Color.White.copy(alpha = 0.88f)
                                    )
                                }
                            }
                        },
                        actions = {
                            Box {
                                IconButton(onClick = { showQuickMenu = true }) {
                                    Icon(Icons.Default.Add, contentDescription = "更多操作")
                                }
                                DropdownMenu(
                                    expanded = showQuickMenu,
                                    onDismissRequest = { showQuickMenu = false }
                                ) {
                                    DropdownMenuItem(
                                        text = { Text("添加好友") },
                                        onClick = {
                                            showQuickMenu = false
                                            onSelectTab(AxonForegroundService.TAB_CHAT)
                                            triggerAddFriend = true
                                        }
                                    )
                                    DropdownMenuItem(
                                        text = { Text("发起群聊") },
                                        onClick = {
                                            showQuickMenu = false
                                            onSelectTab(AxonForegroundService.TAB_CHAT)
                                            triggerNewGroup = true
                                        }
                                    )
                                    DropdownMenuItem(
                                        text = { Text("新建家里终端") },
                                        onClick = {
                                            showQuickMenu = false
                                            onSelectTab(AxonForegroundService.TAB_TERMINAL)
                                            scope.launch {
                                                repository.createTerminalSession("mobile-shell")
                                            }
                                        }
                                    )
                                    DropdownMenuItem(
                                        text = { Text("立即同步离线信箱") },
                                        onClick = {
                                            showQuickMenu = false
                                            scope.launch { repository.drainMailboxNow() }
                                        }
                                    )
                                    DropdownMenuItem(
                                        text = {
                                            Text(
                                                if (state.profile.relayOnly) "切回内网直连优先" else "切换仅云中继模式"
                                            )
                                        },
                                        onClick = {
                                            showQuickMenu = false
                                            scope.launch {
                                                repository.setRelayOnly(!state.profile.relayOnly)
                                            }
                                        }
                                    )
                                }
                            }
                        }
                    )
                }
            }
        },
        bottomBar = {
            if (!inChatRoom && !imeVisible) {
                NavigationBar(
                    containerColor = QqCard,
                    tonalElevation = 2.dp
                ) {
                    val itemColors = NavigationBarItemDefaults.colors(
                        selectedIconColor = QqBlue,
                        selectedTextColor = QqBlue,
                        indicatorColor = QqBlueSoft,
                        unselectedIconColor = QqTextSecondary,
                        unselectedTextColor = QqTextSecondary
                    )
                    NavigationBarItem(
                        selected = selectedTab == AxonForegroundService.TAB_CHAT,
                        onClick = { onSelectTab(AxonForegroundService.TAB_CHAT) },
                        colors = itemColors,
                        icon = { Icon(Icons.AutoMirrored.Filled.Chat, contentDescription = "消息") },
                        label = { Text("消息") }
                    )
                    NavigationBarItem(
                        selected = selectedTab == AxonForegroundService.TAB_TERMINAL,
                        onClick = { onSelectTab(AxonForegroundService.TAB_TERMINAL) },
                        colors = itemColors,
                        icon = { Icon(Icons.Default.Terminal, contentDescription = "主机") },
                        label = { Text("主机") }
                    )
                    NavigationBarItem(
                        selected = selectedTab == AxonForegroundService.TAB_AGENT,
                        onClick = { onSelectTab(AxonForegroundService.TAB_AGENT) },
                        colors = itemColors,
                        icon = {
                            BadgedBox(
                                badge = {
                                    if (state.pendingApprovalCount > 0) {
                                        Badge { Text(state.pendingApprovalCount.toString()) }
                                    }
                                }
                            ) {
                                Icon(Icons.Default.SmartToy, contentDescription = "AI 助手")
                            }
                        },
                        label = { Text("AI") }
                    )
                    NavigationBarItem(
                        selected = selectedTab == AxonForegroundService.TAB_SETTINGS,
                        onClick = { onSelectTab(AxonForegroundService.TAB_SETTINGS) },
                        colors = itemColors,
                        icon = { Icon(Icons.Default.Person, contentDescription = "我的") },
                        label = { Text("我的") }
                    )
                }
            }
        }
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .consumeWindowInsets(innerPadding)
                .imePadding()
                .fillMaxWidth()
        ) {
            when (selectedTab) {
                AxonForegroundService.TAB_CHAT -> ChatScreen(
                    state = state,
                    repository = repository,
                    openAddFriendSignal = triggerAddFriend,
                    onConsumeAddFriendSignal = { triggerAddFriend = false },
                    openNewGroupSignal = triggerNewGroup,
                    onConsumeNewGroupSignal = { triggerNewGroup = false },
                    onJumpToApprovals = { onSelectTab(AxonForegroundService.TAB_AGENT) }
                )
                AxonForegroundService.TAB_TERMINAL -> TerminalScreen(state, repository)
                AxonForegroundService.TAB_AGENT -> AgentScreen(state, repository)
                else -> SettingsScreen(state, repository)
            }
        }
    }
}
