package dev.pocketpam.app

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color

/** The app's colours: graphite with a mint accent in dark, the same roles in light. */
@Immutable
data class Palette(
    val bg: Color,
    val surface: Color,
    val surface2: Color,
    val line: Color,
    val text: Color,
    val muted: Color,
    val accent: Color,
    val onAccent: Color,
    val accentSoft: Color,
    val warn: Color,
    val warnSoft: Color,
    val danger: Color,
    val onDanger: Color,
    val dangerSoft: Color,
    /** The selected segment of a segmented control. */
    val segment: Color,
)

val DarkPalette = Palette(
    bg = Color(0xFF0B0D11),
    surface = Color(0xFF14171D),
    surface2 = Color(0xFF1C2027),
    line = Color(0xFF272C36),
    text = Color(0xFFEDEFF3),
    muted = Color(0xFFA0A8B6),
    accent = Color(0xFF4FE0AE),
    onAccent = Color(0xFF03241A),
    accentSoft = Color(0x214FE0AE),
    warn = Color(0xFFF2B65A),
    warnSoft = Color(0x21F2B65A),
    danger = Color(0xFFFF8F82),
    onDanger = Color(0xFF2B0A06),
    dangerSoft = Color(0x21FF8F82),
    segment = Color(0xFF2B303A),
)

val LightPalette = Palette(
    bg = Color(0xFFF2F3F6),
    surface = Color(0xFFFFFFFF),
    surface2 = Color(0xFFECEEF2),
    line = Color(0xFFDDE1E7),
    text = Color(0xFF0E1116),
    muted = Color(0xFF535D6B),
    accent = Color(0xFF0A7A59),
    onAccent = Color(0xFFFFFFFF),
    accentSoft = Color(0x1A0A7A59),
    warn = Color(0xFF9A5800),
    warnSoft = Color(0x1FC47800),
    danger = Color(0xFFB42318),
    onDanger = Color(0xFFFFFFFF),
    dangerSoft = Color(0x17B42318),
    segment = Color(0xFFFFFFFF),
)

val LocalPalette = staticCompositionLocalOf { DarkPalette }

/** The Appearance setting; [key] is what is stored. */
enum class ThemeMode(val key: String) {
    Automatic("automatic"),
    Light("light"),
    Dark("dark"),
    ;

    companion object {
        fun fromKey(key: String?) = entries.firstOrNull { it.key == key } ?: Automatic
    }
}

/** Whether [mode] means dark right now: Automatic follows the phone's dark-mode setting. */
@Composable
fun ThemeMode.isDark(): Boolean = when (this) {
    ThemeMode.Automatic -> isSystemInDarkTheme()
    ThemeMode.Light -> false
    ThemeMode.Dark -> true
}

/** The app's colours, light or dark; Material components get the same colours. */
@Composable
fun PocketPamTheme(dark: Boolean, content: @Composable () -> Unit) {
    val p = if (dark) DarkPalette else LightPalette
    val base = if (dark) darkColorScheme() else lightColorScheme()
    val scheme = base.copy(
        primary = p.accent,
        onPrimary = p.onAccent,
        primaryContainer = p.accentSoft,
        onPrimaryContainer = p.accent,
        background = p.bg,
        onBackground = p.text,
        surface = p.surface,
        onSurface = p.text,
        surfaceVariant = p.surface2,
        onSurfaceVariant = p.muted,
        surfaceContainerLowest = p.surface,
        surfaceContainerLow = p.surface,
        surfaceContainer = p.surface,
        surfaceContainerHigh = p.surface2,
        surfaceContainerHighest = p.surface2,
        outline = p.line,
        outlineVariant = p.line,
        error = p.danger,
        onError = p.onDanger,
    )
    CompositionLocalProvider(LocalPalette provides p) {
        MaterialTheme(colorScheme = scheme, content = content)
    }
}
