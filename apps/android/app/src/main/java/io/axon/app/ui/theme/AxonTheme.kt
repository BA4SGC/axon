package io.axon.app.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

val QqBlue = Color(0xFF0099FF)
val QqBlueDark = Color(0xFF0077E6)
val QqBlueSoft = Color(0xFFE6F4FF)
val QqBg = Color(0xFFF3F5F8)
val QqCard = Color(0xFFFFFFFF)
val QqCardSubtle = Color(0xFFF7F9FC)
val QqDivider = Color(0xFFE5EAF0)
val QqTextPrimary = Color(0xFF1A1F29)
val QqTextSecondary = Color(0xFF6B778C)
val QqOnlineGreen = Color(0xFF22C55E)
val QqLanTeal = Color(0xFF0EA5E9)
val QqWarnAmber = Color(0xFFF59E0B)
val QqDangerRed = Color(0xFFEF4444)
val AxonTerminalBg = Color(0xFF0D1117)
val AxonTerminalFg = Color(0xFFE2E8F0)

private val QqLightColors = lightColorScheme(
    primary = QqBlue,
    onPrimary = Color.White,
    primaryContainer = QqBlueSoft,
    onPrimaryContainer = QqBlueDark,
    secondary = QqOnlineGreen,
    onSecondary = Color.White,
    tertiary = QqWarnAmber,
    onTertiary = Color.White,
    background = QqBg,
    onBackground = QqTextPrimary,
    surface = QqCard,
    onSurface = QqTextPrimary,
    surfaceVariant = QqCardSubtle,
    onSurfaceVariant = QqTextSecondary,
    outline = QqDivider,
    error = QqDangerRed,
    onError = Color.White
)

@Composable
fun AxonTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = QqLightColors,
        content = content
    )
}
