package io.axon.app.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.GppMaybe
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.axon.app.model.ApprovalOptionItem
import io.axon.app.model.ApprovalPromptItem
import io.axon.app.model.AxonUiState
import io.axon.app.state.AxonRepository
import io.axon.app.ui.theme.QqBlue
import io.axon.app.ui.theme.QqCard
import io.axon.app.ui.theme.QqDangerRed
import io.axon.app.ui.theme.QqOnlineGreen
import io.axon.app.ui.theme.QqTextSecondary
import io.axon.app.ui.theme.QqWarnAmber
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

@Composable
fun PendingApprovalPinnedBanner(
    pendingCount: Int,
    latestTitle: String,
    onClick: () -> Unit
) {
    if (pendingCount <= 0) {
        return
    }
    Card(
        colors = CardDefaults.cardColors(containerColor = QqWarnAmber.copy(alpha = 0.14f)),
        shape = RoundedCornerShape(12.dp),
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 12.dp, vertical = 6.dp)
            .clickable { onClick() }
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 12.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Icon(
                Icons.Default.GppMaybe,
                contentDescription = null,
                tint = QqDangerRed
            )
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = "AI 工具待审批（$pendingCount 项）",
                    color = QqDangerRed,
                    fontWeight = FontWeight.Bold,
                    fontSize = 13.sp
                )
                Text(
                    text = latestTitle,
                    color = MaterialTheme.colorScheme.onSurface,
                    fontSize = 12.sp,
                    maxLines = 1
                )
            }
            Text(
                text = "去处理 >",
                color = QqBlue,
                fontWeight = FontWeight.SemiBold,
                fontSize = 12.sp
            )
        }
    }
}

@Composable
fun ApprovalsSection(
    state: AxonUiState,
    repository: AxonRepository
) {
    val scope = rememberCoroutineScope()
    var nowMs by remember { mutableLongStateOf(System.currentTimeMillis()) }

    LaunchedEffect(state.pendingApprovalCount) {
        while (state.pendingApprovalCount > 0) {
            delay(1_000L)
            nowMs = System.currentTimeMillis()
        }
    }

    val openPrompts = state.approvals.filter { !it.closed }
    if (openPrompts.isEmpty()) {
        return
    }

    Column(
        modifier = Modifier.fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        openPrompts.forEach { prompt ->
            ApprovalPromptCard(
                prompt = prompt,
                nowMs = nowMs,
                onSelectOption = { optionId ->
                    scope.launch {
                        repository.replyApprovalPrompt(
                            askId = prompt.askId,
                            taskId = prompt.taskId,
                            hostDeviceId = prompt.hostDeviceId,
                            optionId = optionId
                        )
                    }
                }
            )
        }
    }
}

@Composable
fun ApprovalPromptCard(
    prompt: ApprovalPromptItem,
    nowMs: Long,
    onSelectOption: (String) -> Unit
) {
    val riskColor = when (prompt.riskLevel) {
        3 -> QqDangerRed
        2 -> QqWarnAmber
        else -> QqBlue
    }
    val riskText = when (prompt.riskLevel) {
        3 -> "高风险操作"
        2 -> "中风险操作"
        else -> "权限确认"
    }
    val deadlineMs = prompt.createdAtMs + prompt.timeoutSec * 1000L
    val remainingSecs = ((deadlineMs - nowMs) / 1000L).coerceAtLeast(0L)

    Card(
        colors = CardDefaults.cardColors(containerColor = QqCard),
        shape = RoundedCornerShape(14.dp),
        elevation = CardDefaults.cardElevation(defaultElevation = 2.dp),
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
                Box(
                    modifier = Modifier
                        .clip(RoundedCornerShape(6.dp))
                        .background(riskColor.copy(alpha = 0.14f))
                        .padding(horizontal = 8.dp, vertical = 3.dp)
                ) {
                    Text(
                        text = riskText,
                        color = riskColor,
                        fontSize = 11.sp,
                        fontWeight = FontWeight.Bold
                    )
                }
                Text(
                    text = if (prompt.closed) {
                        prompt.closedMessage ?: "已结束"
                    } else {
                        "${remainingSecs}s 后默认拒绝"
                    },
                    fontSize = 12.sp,
                    color = if (prompt.closed) QqTextSecondary else QqDangerRed,
                    fontWeight = FontWeight.Medium
                )
            }

            Text(
                text = prompt.title,
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.Bold
            )

            if (prompt.detail.isNotBlank()) {
                Text(
                    text = prompt.detail,
                    fontFamily = FontFamily.Monospace,
                    fontSize = 12.sp,
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(8.dp))
                        .background(Color(0xFFF1F5F9))
                        .padding(8.dp)
                )
            }

            if (!prompt.closed) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    val opts = prompt.options.ifEmpty {
                        listOf(
                            ApprovalOptionItem("allow_once", "允许一次", 1),
                            ApprovalOptionItem("deny", "拒绝", 2)
                        )
                    }
                    opts.forEach { opt ->
                        val isDeny = opt.optionId.contains("deny", ignoreCase = true) ||
                            opt.optionId.contains("reject", ignoreCase = true)
                        if (isDeny) {
                            OutlinedButton(
                                onClick = { onSelectOption(opt.optionId) },
                                modifier = Modifier.weight(1f),
                                shape = RoundedCornerShape(20.dp)
                            ) {
                                Text(opt.label, color = QqDangerRed)
                            }
                        } else {
                            Button(
                                onClick = { onSelectOption(opt.optionId) },
                                modifier = Modifier.weight(1f),
                                shape = RoundedCornerShape(20.dp),
                                colors = ButtonDefaults.buttonColors(containerColor = QqOnlineGreen)
                            ) {
                                Text(opt.label, color = Color.White)
                            }
                        }
                    }
                }
            }
        }
    }
}
