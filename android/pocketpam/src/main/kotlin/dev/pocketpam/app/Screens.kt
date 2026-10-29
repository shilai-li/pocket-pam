package dev.pocketpam.app

import android.content.pm.PackageManager
import androidx.activity.compose.BackHandler
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.AnimatedContentTransitionScope
import androidx.compose.animation.ContentTransform
import androidx.compose.animation.core.CubicBezierEasing
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.slideOutHorizontally
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.wrapContentHeight
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.RadioButton
import androidx.compose.material3.RadioButtonDefaults
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.layout.Layout
import androidx.compose.ui.layout.Placeable
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.Constraints
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.em
import androidx.compose.ui.unit.sp
import dev.pocketpam.core.Carrier
import dev.pocketpam.core.EnrollmentDisplay
import dev.pocketpam.core.PromptView
import dev.pocketpam.core.ProtocolV2

/** What the screens ask the activity to do. */
class UiActions(
    val approve: (ticket: Long) -> Unit,
    val deny: (ticket: Long) -> Unit,
    val usePassword: (ticket: Long) -> Unit,
    val unlock: () -> Unit,
    val lock: () -> Unit,
    val startPairing: () -> Unit,
    val stopScan: () -> Unit,
    val scanned: (String) -> Unit,
    val pairingFingerprint: () -> Unit,
    val cancelPairing: () -> Unit,
    val confirmCode: () -> Unit,
    val dismissPairing: () -> Unit,
    val tryAgain: () -> Unit,
    val removePairing: () -> Unit,
    val openAppSettings: () -> Unit,
    val setThemeMode: (ThemeMode) -> Unit,
    val setPauseAfterDeny: (Boolean) -> Unit,
    val setPauseAfterPassword: (Boolean) -> Unit,
    val pickCarrier: (Carrier) -> Unit,
    val pairPromptContinue: () -> Unit,
    val pairPromptNotNow: () -> Unit,
    val setBluetooth: (Boolean) -> Unit,
    val requestBluetoothPermission: () -> Unit,
    val enableBluetoothAdapter: () -> Unit,
    val setWifi: (Boolean) -> Unit,
    val approveNetwork: () -> Unit,
    val removeNetwork: (String) -> Unit,
    val setTailnet: (Boolean) -> Unit,
)

/** What the welcome screen is asking before pairing can start (shown inline, never in a new window). */
enum class PairPrompt { NONE, PERMISSION, ADAPTER }

/** The user's choice of carrier for the pairing about to start, and any question it raises. */
data class PairUi(val via: Carrier, val prompt: PairPrompt)

/** The phone's own settings (More options › Settings). */
data class Prefs(
    val themeMode: ThemeMode,
    /** Off: a Deny is sent as decision 5 and the computer starts no deny window (ADR 0013). */
    val pauseAfterDeny: Boolean,
    /** Off: "Use password" is sent as decision 6 and the computer starts no password window (ADR 0015). */
    val pauseAfterPassword: Boolean,
)

/** One screen at a time: a pending request first, then the camera, a pairing, and home. */
@Composable
fun AppScreen(s: AppState, scanning: Boolean, prefs: Prefs, pair: PairUi, a: UiActions) {
    val prompt = s.prompt
    val pairing = s.pairing
    // Settings is a page of its own: SETTINGS_CLOSED, SETTINGS_OPEN, or SETTINGS_REMOVING
    // (opened from a banner's Remove pairing, with the confirmation already shown).
    var settings by rememberSaveable { mutableIntStateOf(SETTINGS_CLOSED) }
    // A page that is animating out keeps drawing what it last showed. A tap on
    // a request page that is leaving does nothing: Runtime ignores a decision
    // for a request that is no longer pending (ADR 0006).
    val last = remember { LastShown() }
    if (prompt != null) last.prompt = prompt
    if (pairing != null) last.pairing = pairing
    val page = when {
        prompt != null -> Page.Request
        scanning -> Page.Scan
        pairing != null -> Page.Pairing
        settings != SETTINGS_CLOSED -> Page.Settings
        s.display == EnrollmentDisplay.NOT_PAIRED && !s.recordUnreadable -> Page.Welcome
        else -> Page.Home
    }
    AnimatedContent(targetState = page, transitionSpec = { pageTransition() }, label = "page") { shown ->
        when (shown) {
            Page.Request -> last.prompt?.let { RequestScreen(it, s.appSessionSeconds, a) }
            Page.Scan -> ScanScreen(a)
            Page.Pairing -> last.pairing?.let { PairingScreen(it, s, a) }
            Page.Settings ->
                SettingsScreen(s, prefs, a, startRemoving = settings == SETTINGS_REMOVING, onClose = { settings = SETTINGS_CLOSED })
            Page.Welcome -> WelcomeScreen(a, pair, onSettings = { settings = SETTINGS_OPEN })
            Page.Home -> HomeScreen(s, a, onSettings = { settings = SETTINGS_OPEN }, onRemove = { settings = SETTINGS_REMOVING })
        }
    }
}

private enum class Page { Request, Scan, Pairing, Settings, Welcome, Home }

private class LastShown {
    var prompt: PromptView? = null
    var pairing: PairingView? = null
}

private val PageEasing = CubicBezierEasing(0.2f, 0f, 0f, 1f)
private const val PAGE_MS = 320

/** Material's shared axis: the leaving page fades out within 120 ms, the new
 *  one fades in from 90 ms. Settings moves along the horizontal axis (in from
 *  the right, back out to the right); a request rises into view; any other
 *  change crossfades. */
private fun AnimatedContentTransitionScope<Page>.pageTransition(): ContentTransform {
    val slide = tween<IntOffset>(PAGE_MS, easing = PageEasing)
    val enterFade = fadeIn(tween(210, delayMillis = 90))
    val exitFade = fadeOut(tween(120))
    return when {
        targetState == Page.Request ->
            (slideInVertically(slide) { it / 8 } + enterFade) togetherWith exitFade
        targetState == Page.Settings ->
            (slideInHorizontally(slide) { it / 5 } + enterFade) togetherWith (slideOutHorizontally(slide) { -it / 10 } + exitFade)
        // The exact mirror of opening it: Settings fades out quickly while it
        // drifts right, then the page behind slides in from the left and fades
        // in, so the two pages never show through each other.
        initialState == Page.Settings ->
            (slideInHorizontally(slide) { -it / 5 } + enterFade) togetherWith (slideOutHorizontally(slide) { it / 10 } + exitFade)
        else -> enterFade togetherWith exitFade
    }
}

private const val SETTINGS_CLOSED = 0
private const val SETTINGS_OPEN = 1
private const val SETTINGS_REMOVING = 2

// ------------------------------------------------------------ home

@Composable
private fun HomeScreen(s: AppState, a: UiActions, onSettings: () -> Unit, onRemove: () -> Unit) {
    val p = LocalPalette.current
    // Normally everything fits one screen, the footnote pinned at the bottom and Recent filling
    // what is left; a warning banner can push the cards past the screen, so only then it scrolls.
    val btOk = s.bluetooth.enabled && s.bluetooth.permitted && s.bluetooth.adapterOn
    val wifiUnapproved = s.wifiEnabled && s.network != null && !s.networkApproved && !btOk
    val btNeedsAttention = s.bluetooth.enabled && s.bluetooth.supported && !(s.bluetooth.permitted && s.bluetooth.adapterOn)
    val warning = s.recordUnreadable || s.needsRepairing || wifiUnapproved || btNeedsAttention ||
        s.display in setOf(EnrollmentDisplay.CONFIRMING, EnrollmentDisplay.NOT_CONFIRMED, EnrollmentDisplay.ACTIVE_UNREACHABLE)
    Screen(
        top = { BrandBar { SettingsButton(onSettings) } },
        bottom = { Footnote("Your password still works whenever this phone is away.") },
        scroll = warning,
    ) {
        StateBanners(s, a, onRemove = onRemove)
        HostCard(s)
        if (btNeedsAttention) BluetoothAttention(s, a)
        if (wifiUnapproved) {
            Banner(
                Tone.Warn,
                Icons.Alert,
                "This Wi-Fi is not one you paired on",
                "PocketPAM only listens on networks you paired on. Join that network to get requests from " +
                    "${s.hostLabel ?: "your computer"}. Your password still works meanwhile.",
            ) {
                Row(
                    Modifier.fillMaxWidth().clip(RoundedCornerShape(14.dp)).background(p.surface).padding(horizontal = 14.dp, vertical = 12.dp),
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text("This network", fontSize = 13.sp, color = p.muted)
                    Text(
                        s.network.removePrefix("wifi "),
                        modifier = Modifier.weight(1f),
                        fontSize = 13.sp,
                        fontFamily = FontFamily.Monospace,
                        fontWeight = FontWeight.Medium,
                        textAlign = TextAlign.End,
                    )
                }
            }
        }
        SessionCard(s.appSessionSeconds, a)
        Recent(s.events, if (warning) Modifier else Modifier.weight(1f), fit = !warning)
    }
}

/** Bluetooth is switched on but cannot work yet: the permission is missing, or the phone's Bluetooth is off. */
@Composable
private fun BluetoothAttention(s: AppState, a: UiActions) {
    if (!s.bluetooth.permitted) {
        Banner(
            Tone.Warn,
            Icons.Alert,
            "\u201cNearby devices\u201d is off for PocketPAM",
            "PocketPAM can't receive requests over Bluetooth until it is allowed. Your password still works meanwhile.",
        ) { BannerButton("Open app settings", a.openAppSettings) }
    } else {
        Banner(
            Tone.Warn,
            Icons.BluetoothOff,
            "Bluetooth is off on this phone",
            "PocketPAM can't receive requests over Bluetooth until it is on. Your password still works meanwhile.",
        ) { BannerButton("Turn on Bluetooth", a.enableBluetoothAdapter) }
    }
}

@Composable
private fun StateBanners(s: AppState, a: UiActions, onRemove: () -> Unit) {
    if (s.recordUnreadable) {
        Banner(
            Tone.Danger,
            Icons.Alert,
            "The stored pairing cannot be read",
            "Remove it, revoke it on the computer, and pair again.",
        ) { BannerButton("Remove pairing", onRemove) }
    }
    if (s.needsRepairing) {
        Banner(
            Tone.Danger,
            Icons.Alert,
            "This phone's approval key no longer works",
            "The fingerprints changed? Remove the pairing, revoke it on the computer, and pair again.",
        ) { BannerButton("Remove pairing", onRemove) }
    }
    when (s.display) {
        EnrollmentDisplay.CONFIRMING -> Banner(
            Tone.Info,
            Icons.Clock,
            "Waiting for the computer to confirm",
            "Paired with ${s.hostLabel ?: "the computer"}. It has not confirmed the pairing yet.",
        )
        EnrollmentDisplay.NOT_CONFIRMED -> Banner(
            Tone.Warn,
            Icons.Alert,
            "Pairing not confirmed",
            "The computer has not confirmed this pairing. Check pocket-pam-ctl status there. " +
                "Keep trying, or remove the pairing and pair again.",
        ) { BannerButton("Try again", a.tryAgain) }
        EnrollmentDisplay.ACTIVE_UNREACHABLE -> Banner(
            Tone.Warn,
            Icons.WifiOff,
            "Cannot reach or confirm the computer",
            "Requests cannot arrive until it is reachable. Your password still works.",
        )
        else -> {}
    }
}

@Composable
private fun HostCard(s: AppState) {
    val p = LocalPalette.current
    val net = s.network
    val btOk = s.bluetooth.enabled && s.bluetooth.permitted && s.bluetooth.adapterOn
    val wifiOk = s.wifiEnabled && net != null && s.networkApproved
    val (dot, halo, status) = when {
        s.sessionReady -> Triple(p.accent, p.accentSoft, "Connected to the computer")
        s.listening -> Triple(p.muted, p.surface2, "Listening for the computer")
        !btOk && net == null && s.wifiEnabled -> Triple(p.warn, p.warnSoft, "Not on Wi-Fi")
        !btOk && !wifiOk -> Triple(p.warn, p.warnSoft, "Not listening")
        else -> Triple(p.muted, p.surface2, "Not listening")
    }
    Panel {
        Row(horizontalArrangement = Arrangement.spacedBy(14.dp), verticalAlignment = Alignment.CenterVertically) {
            IconTile(Icons.Laptop, 52.dp, 16.dp, p.surface2, if (s.sessionReady) p.text else p.muted, 26.dp)
            Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Overline("Paired computer")
                Text(
                    s.hostLabel ?: "Your computer",
                    fontSize = 26.sp,
                    fontWeight = FontWeight.SemiBold,
                    letterSpacing = (-0.02).em,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            InfoTile("Account", s.account ?: "–", Modifier.weight(1f))
            InfoTile("Approves", "sudo", Modifier.weight(1f))
        }
        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Box(Modifier.fillMaxWidth().height(1.dp).background(p.line))
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp), verticalAlignment = Alignment.CenterVertically) {
                Dot(dot, halo)
                Text(status, fontSize = 15.sp, fontWeight = FontWeight.Medium)
            }
            val address = s.computerAddress
            if (s.sessionReady && s.computerVia == Carrier.BLUETOOTH) {
                AddressRow(Icons.BluetoothConnected, "Connection", "Bluetooth", mono = false)
            } else if (s.sessionReady && s.computerVia == Carrier.TAILNET) {
                AddressRow(Icons.Network, "Connection", "Tailscale", mono = false, trailing = address)
            } else if (s.sessionReady && address != null) {
                AddressRow(Icons.Laptop, "Computer", address)
            } else {
                if (s.wifiEnabled && net != null && s.networkApproved) AddressRow(Icons.Wifi, "Wi-Fi", subnetOf(net))
                if (s.tailnet.listening) AddressRow(Icons.Network, "Listening on", "Tailscale", mono = false)
                if (s.bluetooth.listening) {
                    AddressRow(Icons.Bluetooth, "Listening on", "Bluetooth", mono = false)
                } else if (s.bluetooth.enabled && s.bluetooth.supported && !s.bluetooth.adapterOn) {
                    AddressRow(Icons.BluetoothOff, "", "Bluetooth is off on this phone", mono = false, tint = p.warn)
                }
            }
        }
    }
}

@Composable
private fun AddressRow(
    icon: ImageVector,
    label: String,
    value: String,
    mono: Boolean = true,
    tint: Color? = null,
    /** An address shown at the end of the row, in mono (the tailnet peer's). */
    trailing: String? = null,
) {
    val p = LocalPalette.current
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
        Icon(icon, contentDescription = null, tint = tint ?: p.muted, modifier = Modifier.size(16.dp))
        if (label.isNotEmpty()) Text(label, fontSize = 13.sp, color = p.muted)
        Text(
            value,
            fontSize = 13.sp,
            fontFamily = if (mono) FontFamily.Monospace else FontFamily.Default,
            fontWeight = FontWeight.Medium,
            color = tint ?: Color.Unspecified,
        )
        if (trailing != null) {
            Spacer(Modifier.weight(1f))
            Text(trailing, fontSize = 13.sp, fontFamily = FontFamily.Monospace, color = p.muted)
        }
    }
}

@Composable
private fun SessionCard(seconds: Long, a: UiActions) {
    val p = LocalPalette.current
    val total = Keys.APPROVAL_VALIDITY_SECONDS
    if (seconds > 0) {
        Panel(border = p.accent) {
            Row(horizontalArrangement = Arrangement.spacedBy(14.dp), verticalAlignment = Alignment.Top) {
                IconTile(Icons.LockOpen, 44.dp, 14.dp, p.accentSoft, p.accent, 22.dp)
                Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text("Approval session unlocked", fontSize = 17.sp, fontWeight = FontWeight.SemiBold)
                    Text("Requests until then need only the Approve tap.", fontSize = 14.sp, lineHeight = 20.sp, color = p.muted)
                }
                Text(
                    "%d:%02d".format(seconds / 60, seconds % 60),
                    fontSize = 22.sp,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.Medium,
                    color = p.accent,
                )
            }
            Box(Modifier.fillMaxWidth().height(6.dp).clip(RoundedCornerShape(3.dp)).background(p.surface2)) {
                Box(
                    Modifier.fillMaxWidth((seconds.toFloat() / total).coerceIn(0f, 1f)).height(6.dp)
                        .clip(RoundedCornerShape(3.dp)).background(p.accent),
                )
            }
            SecondaryButton("Lock now", a.lock, icon = Icons.Lock, container = Color.Transparent)
        }
    } else {
        Panel {
            Row(horizontalArrangement = Arrangement.spacedBy(14.dp), verticalAlignment = Alignment.Top) {
                IconTile(Icons.Lock, 44.dp, 14.dp, p.surface2, p.muted, 22.dp)
                Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text("Approval session locked", fontSize = 17.sp, fontWeight = FontWeight.SemiBold)
                    Text(
                        "Approving asks for your fingerprint first. One unlock lasts ${total / 60} minutes.",
                        fontSize = 14.sp,
                        lineHeight = 20.sp,
                        color = p.muted,
                    )
                }
            }
            TonalButton("Unlock with fingerprint", a.unlock, Icons.Fingerprint)
        }
    }
}

@Composable
private fun Recent(events: List<String>, modifier: Modifier = Modifier, fit: Boolean = false) {
    val p = LocalPalette.current
    var all by remember { mutableStateOf(false) }
    val body: @Composable () -> Unit = {
        Row(Modifier.fillMaxWidth().height(40.dp), verticalAlignment = Alignment.CenterVertically) {
            Overline("Recent", Modifier.weight(1f).padding(start = 4.dp))
            // Always offered once there is activity, so it does not come and go with the count.
            if (events.isNotEmpty()) {
                TextButton(onClick = { all = true }) {
                    Text("Show all", color = p.accent, fontSize = 14.sp, fontWeight = FontWeight.Medium)
                }
            }
        }
        if (events.isEmpty()) {
            Text("Nothing yet", fontSize = 14.sp, color = p.muted, modifier = Modifier.padding(4.dp))
        }
        events.take(RECENT_SHOWN).forEach { EventRow(it) }
    }
    if (fit) FitColumn(modifier.fillMaxWidth(), body) else Column(modifier) { body() }
    if (all) ActivitySheet(events, onDismiss = { all = false })
}

/** A column that shows only the children that fit its height (the first, the
 *  header, always), so a list takes the space left over without scrolling. */
@Composable
private fun FitColumn(modifier: Modifier, content: @Composable () -> Unit) {
    Layout(content = content, modifier = modifier) { measurables, constraints ->
        val loose = constraints.copy(minWidth = constraints.maxWidth, minHeight = 0, maxHeight = Constraints.Infinity)
        val placed = ArrayList<Placeable>()
        var used = 0
        for (m in measurables) {
            val pl = m.measure(loose)
            if (placed.isNotEmpty() && used + pl.height > constraints.maxHeight) break
            placed += pl
            used += pl.height
        }
        layout(constraints.maxWidth, used) {
            var y = 0
            for (pl in placed) {
                pl.placeRelative(0, y)
                y += pl.height
            }
        }
    }
}

private const val RECENT_SHOWN = 5

/** Every event the runtime keeps (Runtime.log: the last 40, in memory only), each in full. */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun ActivitySheet(events: List<String>, onDismiss: () -> Unit) {
    val p = LocalPalette.current
    ModalBottomSheet(onDismissRequest = onDismiss, containerColor = p.surface, contentColor = p.text) {
        Column(Modifier.fillMaxWidth().padding(horizontal = 20.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Title("Activity", 24)
            Body("The last 40 events at most, kept on this phone only until PocketPAM restarts.")
        }
        LazyColumn(Modifier.fillMaxWidth(), contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 12.dp, bottom = 28.dp)) {
            items(events) { EventRow(it, full = true) }
        }
    }
}

/** An event line is "HH:mm:ss  message" (Runtime.log); [full] shows all of it, with seconds. */
@Composable
private fun EventRow(event: String, full: Boolean = false) {
    val p = LocalPalette.current
    val time = event.substringBefore("  ").let { if (full) it else it.take(5) }
    val message = event.substringAfter("  ")
    val (icon, tone) = eventLook(message)
    val (bg, fg) = when (tone) {
        Tone.Info -> p.accentSoft to p.accent
        Tone.Warn -> p.warnSoft to p.warn
        Tone.Danger -> p.dangerSoft to p.danger
        Tone.Neutral -> p.surface2 to p.muted
    }
    Row(
        Modifier.fillMaxWidth().padding(horizontal = 4.dp, vertical = 8.dp),
        horizontalArrangement = Arrangement.spacedBy(12.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        IconTile(icon, 36.dp, 12.dp, bg, fg, 18.dp)
        Text(message, Modifier.weight(1f), fontSize = 15.sp, maxLines = if (full) Int.MAX_VALUE else 1, overflow = TextOverflow.Ellipsis)
        Text(time, fontSize = 13.sp, fontFamily = FontFamily.Monospace, color = p.muted)
    }
}

/** An icon for an event line; only how the line looks, nothing is decided from it. */
private fun eventLook(message: String): Pair<ImageVector, Tone> {
    val m = message.lowercase()
    return when {
        "connected over bluetooth" in m -> Icons.BluetoothConnected to Tone.Info
        "bluetooth" in m && listOf("failed", "missing", "cannot", "no usable", "not available").any { it in m } ->
            Icons.BluetoothOff to Tone.Warn
        "bluetooth" in m -> Icons.Bluetooth to Tone.Neutral
        "approved" in m -> Icons.Check to Tone.Info
        "denied" in m -> Icons.X to Tone.Neutral
        "password" in m -> Icons.Key to Tone.Neutral
        "expired" in m -> Icons.Clock to Tone.Neutral
        "unlocked" in m -> Icons.Fingerprint to Tone.Neutral
        "request received" in m -> Icons.Bell to Tone.Info
        listOf("failed", "cannot", "refused", "not sent", "rejected", "unreadable").any { it in m } -> Icons.Alert to Tone.Warn
        "not on wi-fi" in m || "stopped listening" in m -> Icons.WifiOff to Tone.Neutral
        listOf("connected", "listening", "wi-fi", "advertising").any { it in m } -> Icons.Wifi to Tone.Neutral
        "pair" in m || "codes confirmed" in m -> Icons.ShieldCheck to Tone.Neutral
        else -> Icons.Info to Tone.Neutral
    }
}

@Composable
private fun SettingsButton(onClick: () -> Unit) {
    val p = LocalPalette.current
    IconButton(onClick = onClick, modifier = Modifier.size(44.dp)) {
        Icon(Icons.Settings, contentDescription = "Settings", tint = p.text, modifier = Modifier.size(22.dp))
    }
}

// ------------------------------------------------------------ settings

/** Settings, a page of its own: the pairing, which is removed in place (the
 *  confirmation opens inside its card), Bluetooth, Wi-Fi, and Tailscale, the
 *  pauses after an answer, and Appearance. */
@Composable
private fun SettingsScreen(s: AppState, prefs: Prefs, a: UiActions, startRemoving: Boolean, onClose: () -> Unit) {
    val p = LocalPalette.current
    val paired = s.display != EnrollmentDisplay.NOT_PAIRED || s.recordUnreadable
    var removing by rememberSaveable { mutableStateOf(startRemoving) }
    val confirming = removing && paired
    BackHandler { if (confirming) removing = false else onClose() }
    val context = LocalContext.current
    val version = remember {
        runCatching { context.packageManager.getPackageInfo(context.packageName, PackageManager.PackageInfoFlags.of(0)).versionName }
            .getOrNull() ?: ""
    }
    Screen(top = {
        Row(Modifier.fillMaxWidth().height(48.dp).padding(end = 10.dp), verticalAlignment = Alignment.CenterVertically) {
            IconButton(onClick = onClose, modifier = Modifier.padding(end = 2.dp).size(44.dp)) {
                Icon(Icons.ArrowLeft, contentDescription = "Back", tint = p.text, modifier = Modifier.size(22.dp))
            }
            Text("Settings", fontSize = 20.sp, fontWeight = FontWeight.SemiBold, letterSpacing = (-0.01).em)
        }
    }, gap = 26.dp) {
        SettingsSection("Pairing") {
            val shape = RoundedCornerShape(20.dp)
            Column(Modifier.fillMaxWidth().clip(shape).background(p.surface).border(1.dp, p.line, shape)) {
                if (!paired) {
                    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text("Not paired", fontSize = 16.sp, fontWeight = FontWeight.Medium)
                        Text("Pair with a computer from the home screen.", fontSize = 13.sp, color = p.muted)
                    }
                } else {
                    Row(
                        Modifier.fillMaxWidth().padding(16.dp),
                        horizontalArrangement = Arrangement.spacedBy(14.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        IconTile(Icons.Laptop, 44.dp, 14.dp, p.surface2, p.text, 22.dp)
                        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                            Text(
                                s.hostLabel ?: "Your computer",
                                fontSize = 17.sp,
                                fontWeight = FontWeight.SemiBold,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                            Text(connectionLine(s), fontSize = 13.sp, color = p.muted)
                        }
                    }
                    s.account?.let { account ->
                        Box(Modifier.padding(horizontal = 16.dp).fillMaxWidth().height(1.dp).background(p.line))
                        Row(
                            Modifier.fillMaxWidth().height(46.dp).padding(horizontal = 16.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Text("Account", Modifier.weight(1f), fontSize = 14.sp, color = p.muted)
                            Text(account, fontSize = 14.sp, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Medium)
                        }
                    }
                    Box(Modifier.fillMaxWidth().height(1.dp).background(p.line))
                    if (!confirming) {
                        Row(
                            Modifier.fillMaxWidth().clickable(onClick = { removing = true }).padding(16.dp),
                            horizontalArrangement = Arrangement.spacedBy(14.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Icon(Icons.Trash, contentDescription = null, tint = p.danger, modifier = Modifier.size(20.dp))
                            Text("Remove pairing", fontSize = 16.sp, fontWeight = FontWeight.Medium, color = p.danger)
                        }
                    } else {
                        RemoveConfirmation(s.hostLabel, s.account, onCancel = { removing = false }, onRemove = {
                            removing = false
                            a.removePairing()
                        })
                    }
                }
            }
        }

        SettingsSection("Bluetooth") { BluetoothCard(s, a) }

        SettingsSection("Wi-Fi") { WifiCard(s, a) }

        SettingsSection("Tailscale") { TailnetCard(s, a) }

        SettingsSection("After you answer") {
            SwitchCard(
                "Pause sudo after a Deny",
                if (prefs.pauseAfterDeny) {
                    "For 1 minute after you deny, sudo on the computer is refused without asking this phone."
                } else {
                    "After you deny, the next sudo asks this phone again right away."
                },
                prefs.pauseAfterDeny,
                a.setPauseAfterDeny,
            )
            SwitchCard(
                "Pause sudo after Use password",
                if (prefs.pauseAfterPassword) {
                    "For 1 minute after you choose the password, sudo on the computer asks for the password without asking this phone."
                } else {
                    "After you choose the password, the next sudo asks this phone again right away."
                },
                prefs.pauseAfterPassword,
                a.setPauseAfterPassword,
            )
        }

        SettingsSection("Appearance") {
            Row(
                Modifier.fillMaxWidth().clip(RoundedCornerShape(16.dp)).background(p.surface2).padding(4.dp).selectableGroup(),
                horizontalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                for ((mode, icon, label) in listOf(
                    Triple(ThemeMode.Automatic, Icons.SunMoon, "Automatic"),
                    Triple(ThemeMode.Light, Icons.Sun, "Light"),
                    Triple(ThemeMode.Dark, Icons.Moon, "Dark"),
                )) {
                    val selected = prefs.themeMode == mode
                    val fg = if (selected) p.text else p.muted
                    Column(
                        Modifier.weight(1f).height(56.dp)
                            .then(if (selected) Modifier.shadow(1.dp, RoundedCornerShape(12.dp)) else Modifier)
                            .clip(RoundedCornerShape(12.dp))
                            .background(if (selected) p.segment else Color.Transparent)
                            .selectable(selected = selected, role = Role.RadioButton, onClick = { a.setThemeMode(mode) }),
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.spacedBy(4.dp, Alignment.CenterVertically),
                    ) {
                        Icon(icon, contentDescription = null, tint = fg, modifier = Modifier.size(20.dp))
                        Text(label, fontSize = 13.sp, fontWeight = FontWeight.SemiBold, color = fg)
                    }
                }
            }
            Text(
                "Automatic follows the phone's dark-mode setting.",
                Modifier.padding(horizontal = 4.dp),
                fontSize = 13.sp,
                color = p.muted,
            )
        }

        Text(
            "PocketPAM $version · protocol v2, revision ${ProtocolV2.SPEC_REVISION}",
            Modifier.fillMaxWidth().padding(top = 4.dp),
            fontSize = 12.sp,
            color = p.muted,
            textAlign = TextAlign.Center,
        )
    }
}

/** A settings card that is one switch: the whole card toggles it. */
@Composable
private fun SwitchCard(title: String, detail: String, checked: Boolean, onChange: (Boolean) -> Unit) {
    val p = LocalPalette.current
    Row(
        Modifier.fillMaxWidth().clip(RoundedCornerShape(20.dp)).background(p.surface)
            .border(1.dp, p.line, RoundedCornerShape(20.dp))
            .toggleable(value = checked, role = Role.Switch, onValueChange = onChange)
            .padding(16.dp),
        horizontalArrangement = Arrangement.spacedBy(14.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(title, fontSize = 16.sp, fontWeight = FontWeight.Medium)
            Text(detail, fontSize = 13.sp, lineHeight = 19.sp, color = p.muted)
        }
        Switch(
            checked = checked,
            onCheckedChange = null,
            colors = SwitchDefaults.colors(
                checkedThumbColor = p.onAccent,
                checkedTrackColor = p.accent,
                uncheckedThumbColor = p.muted,
                uncheckedTrackColor = p.surface2,
                uncheckedBorderColor = p.line,
            ),
        )
    }
}

@Composable
private fun SettingsSection(title: String, content: @Composable ColumnScope.() -> Unit) {
    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Overline(title, Modifier.padding(start = 4.dp))
        content()
    }
}

/** The removal, confirmed inside the pairing card: nothing opens over the page. */
@Composable
private fun RemoveConfirmation(hostLabel: String?, account: String?, onCancel: () -> Unit, onRemove: () -> Unit) {
    val p = LocalPalette.current
    Column(
        Modifier.fillMaxWidth().background(p.dangerSoft).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp), verticalAlignment = Alignment.CenterVertically) {
            Icon(Icons.Trash, contentDescription = null, tint = p.danger, modifier = Modifier.size(20.dp))
            Text("Remove this pairing?", fontSize = 16.sp, fontWeight = FontWeight.SemiBold)
        }
        Text(
            "This deletes this phone's keys${hostLabel?.let { " for $it" } ?: ""}. " +
                "The computer keeps its record until you revoke it there:",
            fontSize = 14.sp,
            lineHeight = 21.sp,
            color = p.muted,
        )
        SelectionContainer {
            Text(
                "sudo pocket-pam-ctl revoke --account ${account?.let(::shellQuote) ?: "<your account>"}",
                Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp)).background(p.surface)
                    .padding(horizontal = 12.dp, vertical = 10.dp),
                fontSize = 12.sp,
                fontFamily = FontFamily.Monospace,
            )
        }
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            OutlinedButton(
                onClick = onCancel,
                modifier = Modifier.weight(1f).height(48.dp),
                shape = RoundedCornerShape(14.dp),
                border = BorderStroke(1.dp, p.line),
                colors = ButtonDefaults.outlinedButtonColors(containerColor = p.surface, contentColor = p.text),
            ) { Text("Cancel", fontSize = 15.sp, fontWeight = FontWeight.Medium) }
            Button(
                onClick = onRemove,
                modifier = Modifier.weight(1f).height(48.dp),
                shape = RoundedCornerShape(14.dp),
                colors = ButtonDefaults.buttonColors(containerColor = p.danger, contentColor = p.onDanger),
            ) { Text("Remove", fontSize = 15.sp, fontWeight = FontWeight.SemiBold) }
        }
    }
}

/** The connection, in one line, for the pairing card. */
private fun connectionLine(s: AppState): String {
    val address = s.computerAddress
    return when {
        s.recordUnreadable -> "The stored pairing cannot be read"
        s.sessionReady && s.computerVia == Carrier.BLUETOOTH -> "Connected over Bluetooth"
        s.sessionReady && s.computerVia == Carrier.TAILNET && address != null -> "Connected over Tailscale \u00b7 $address"
        s.sessionReady && address != null -> "Connected \u00b7 $address"
        s.sessionReady -> "Connected"
        s.listening -> "Listening for the computer"
        s.network == null && s.wifiEnabled && !s.bluetooth.enabled -> "Not on Wi-Fi"
        else -> "Not connected"
    }
}

private enum class BtUi { OFF, PERMISSION, WAITING, CONNECTED, PHONE_OFF, DENIED }

/** The Bluetooth switch, and what is needed before it can work, asked inline (never in a new window). */
@Composable
private fun BluetoothCard(s: AppState, a: UiActions) {
    val p = LocalPalette.current
    val bt = s.bluetooth
    var asking by rememberSaveable { mutableStateOf(false) }
    val shape = RoundedCornerShape(20.dp)
    val state = when {
        asking -> BtUi.PERMISSION
        !bt.enabled -> BtUi.OFF
        !bt.permitted -> BtUi.DENIED
        !bt.adapterOn -> BtUi.PHONE_OFF
        bt.connected -> BtUi.CONNECTED
        else -> BtUi.WAITING
    }
    Column(Modifier.fillMaxWidth().clip(shape).background(p.surface).border(1.dp, p.line, shape)) {
        if (!bt.supported) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text("Bluetooth LE is not available", fontSize = 16.sp, fontWeight = FontWeight.Medium)
                Text("This phone cannot receive requests over Bluetooth.", fontSize = 13.sp, color = p.muted)
            }
            return@Column
        }
        val live = state == BtUi.WAITING || state == BtUi.CONNECTED
        val warn = state == BtUi.PHONE_OFF || state == BtUi.DENIED
        val on = state != BtUi.OFF
        val text = when (state) {
            BtUi.OFF -> "Approve sudo near your computer without a shared Wi-Fi network."
            BtUi.PERMISSION -> "Needs your permission first."
            BtUi.WAITING -> "Waiting for your computer. It sees a PocketPAM ID, not your name or account. Works within about 10 m."
            BtUi.CONNECTED -> "Connected to ${s.hostLabel ?: "your computer"} over Bluetooth."
            BtUi.PHONE_OFF -> "On, but Bluetooth is off on this phone."
            BtUi.DENIED -> "On, but PocketPAM may not use nearby devices."
        }
        Row(
            Modifier.fillMaxWidth()
                .toggleable(
                    value = on,
                    role = Role.Switch,
                    onValueChange = { turnOn ->
                        if (!turnOn) {
                            asking = false
                            a.setBluetooth(false)
                        } else if (bt.permitted) {
                            a.setBluetooth(true)
                        } else {
                            asking = true
                        }
                    },
                )
                .padding(16.dp),
            horizontalArrangement = Arrangement.spacedBy(14.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            IconTile(
                when (state) {
                    BtUi.CONNECTED -> Icons.BluetoothConnected
                    BtUi.PHONE_OFF -> Icons.BluetoothOff
                    else -> Icons.Bluetooth
                },
                44.dp,
                14.dp,
                if (live) p.accentSoft else if (warn) p.warnSoft else p.surface2,
                if (live) p.accent else if (warn) p.warn else p.muted,
                22.dp,
            )
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text("Receive requests over Bluetooth", fontSize = 16.sp, fontWeight = FontWeight.Medium)
                Text(text, fontSize = 13.sp, lineHeight = 19.sp, color = p.muted)
            }
            Switch(
                checked = on,
                onCheckedChange = null,
                colors = SwitchDefaults.colors(
                    checkedThumbColor = p.onAccent,
                    checkedTrackColor = p.accent,
                    uncheckedThumbColor = p.muted,
                    uncheckedTrackColor = p.surface2,
                    uncheckedBorderColor = p.line,
                ),
            )
        }
        if (state == BtUi.PERMISSION || state == BtUi.PHONE_OFF || state == BtUi.DENIED) {
            Box(Modifier.fillMaxWidth().height(1.dp).background(p.line))
        }
        when (state) {
            BtUi.PERMISSION -> NearbyDevicesPanel(
                rounded = false,
                onNotNow = { asking = false },
                onContinue = {
                    asking = false
                    a.setBluetooth(true)
                    a.requestBluetoothPermission()
                },
            )
            BtUi.PHONE_OFF -> BluetoothOffPanel(
                rounded = false,
                text = "Turn it on to receive requests this way. Your password still works meanwhile.",
                button = "Turn on Bluetooth",
                onClick = a.enableBluetoothAdapter,
            )
            BtUi.DENIED -> BluetoothOffPanel(
                rounded = false,
                title = "\u201cNearby devices\u201d is off for PocketPAM",
                icon = Icons.Alert,
                text = "Allow it in the app's settings, then come back. Your password still works meanwhile.",
                button = "Open app settings",
                onClick = a.openAppSettings,
            )
            else -> {}
        }
    }
}

/** The Tailscale switch (§9.4, ADR 0017), drawn like the Bluetooth card: while
 *  it is on, this phone's tailnet address and the command that lists it on the
 *  computer, or a warning when Tailscale is not connected on this phone. */
@Composable
private fun TailnetCard(s: AppState, a: UiActions) {
    val p = LocalPalette.current
    val t = s.tailnet
    val address = t.address
    val live = t.enabled && address != null
    val warn = t.enabled && address == null
    val shape = RoundedCornerShape(20.dp)
    Column(Modifier.fillMaxWidth().clip(shape).background(p.surface).border(1.dp, p.line, shape)) {
        Row(
            Modifier.fillMaxWidth().toggleable(value = t.enabled, role = Role.Switch, onValueChange = a.setTailnet).padding(16.dp),
            horizontalArrangement = Arrangement.spacedBy(14.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            IconTile(
                Icons.Network,
                44.dp,
                14.dp,
                if (live) p.accentSoft else if (warn) p.warnSoft else p.surface2,
                if (live) p.accent else if (warn) p.warn else p.muted,
                22.dp,
            )
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text("Receive requests over Tailscale", fontSize = 16.sp, fontWeight = FontWeight.Medium)
                Text(
                    when {
                        !t.enabled -> "Also receive requests away from home, when this phone and the computer are on the same tailnet."
                        address == null -> "On, but Tailscale is not connected on this phone."
                        t.connected -> "Connected to ${s.hostLabel ?: "your computer"} over Tailscale."
                        t.listening -> "On. Listening on this phone's tailnet address."
                        else -> "On. Waiting for a pairing."
                    },
                    fontSize = 13.sp,
                    lineHeight = 19.sp,
                    color = p.muted,
                )
            }
            Switch(
                checked = t.enabled,
                onCheckedChange = null,
                colors = SwitchDefaults.colors(
                    checkedThumbColor = p.onAccent,
                    checkedTrackColor = p.accent,
                    uncheckedThumbColor = p.muted,
                    uncheckedTrackColor = p.surface2,
                    uncheckedBorderColor = p.line,
                ),
            )
        }
        if (t.enabled && address != null) {
            Box(Modifier.fillMaxWidth().height(1.dp).background(p.line))
            Column(
                Modifier.fillMaxWidth().padding(start = 16.dp, end = 16.dp, top = 14.dp, bottom = 16.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                    Text("This phone on the tailnet", Modifier.weight(1f), fontSize = 14.sp, color = p.muted)
                    Text(address, fontSize = 14.sp, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Medium)
                }
                Text("On the computer, run once:", fontSize = 14.sp, lineHeight = 21.sp, color = p.muted)
                SelectionContainer {
                    Text(
                        "sudo pocket-pam-ctl tailnet add $address",
                        Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp)).background(p.surface2)
                            .padding(horizontal = 12.dp, vertical = 10.dp),
                        fontSize = 12.sp,
                        fontFamily = FontFamily.Monospace,
                        color = p.text,
                    )
                }
            }
        }
        if (warn) {
            Box(Modifier.fillMaxWidth().height(1.dp).background(p.line))
            Column(Modifier.fillMaxWidth().background(p.warnSoft).padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp), verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Alert, contentDescription = null, tint = p.warn, modifier = Modifier.size(20.dp))
                    Text("Tailscale is not connected on this phone", fontSize = 16.sp, fontWeight = FontWeight.SemiBold)
                }
                Text(
                    "Connect in the Tailscale app. Requests still come over Wi-Fi or Bluetooth meanwhile, and your password always works.",
                    fontSize = 14.sp,
                    lineHeight = 21.sp,
                    color = p.muted,
                )
            }
        }
    }
}

/** The Wi-Fi switch and the networks it listens on; the current one is approved on request (§5.4). */
@Composable
private fun WifiCard(s: AppState, a: UiActions) {
    val p = LocalPalette.current
    val on = s.wifiEnabled
    val net = s.network
    var declined by rememberSaveable { mutableStateOf<String?>(null) }
    val needsApproval = on && net != null && !s.networkApproved && declined != net
    val shape = RoundedCornerShape(20.dp)
    Column(Modifier.fillMaxWidth().clip(shape).background(p.surface).border(1.dp, p.line, shape)) {
        Row(
            Modifier.fillMaxWidth().toggleable(value = on, role = Role.Switch, onValueChange = a.setWifi).padding(16.dp),
            horizontalArrangement = Arrangement.spacedBy(14.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            IconTile(
                Icons.Wifi,
                44.dp,
                14.dp,
                if (!on) p.surface2 else if (needsApproval) p.warnSoft else p.accentSoft,
                if (!on) p.muted else if (needsApproval) p.warn else p.accent,
                22.dp,
            )
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text("Receive requests over Wi-Fi", fontSize = 16.sp, fontWeight = FontWeight.Medium)
                Text(
                    when {
                        !on -> "Also receive requests when this phone and the computer share a Wi-Fi network."
                        needsApproval -> "On. This network is not approved yet."
                        else -> "On. Listens on approved networks only."
                    },
                    fontSize = 13.sp,
                    lineHeight = 19.sp,
                    color = p.muted,
                )
            }
            Switch(
                checked = on,
                onCheckedChange = null,
                colors = SwitchDefaults.colors(
                    checkedThumbColor = p.onAccent,
                    checkedTrackColor = p.accent,
                    uncheckedThumbColor = p.muted,
                    uncheckedTrackColor = p.surface2,
                    uncheckedBorderColor = p.line,
                ),
            )
        }
        if (on) {
            Box(Modifier.fillMaxWidth().height(1.dp).background(p.line))
            Column(Modifier.fillMaxWidth().padding(start = 16.dp, end = 8.dp, top = 12.dp, bottom = 4.dp)) {
                Overline("Approved networks")
                if (s.approvedNetworks.isEmpty()) {
                    Text("None yet", Modifier.height(52.dp).wrapContentHeight(Alignment.CenterVertically), fontSize = 14.sp, color = p.muted)
                }
                for (id in s.approvedNetworks) {
                    // A network is named by its range; the addresses on it are the real ones (this phone, and the computer once connected).
                    val here = id == net
                    val addresses = if (here) {
                        listOfNotNull(
                            s.phoneAddress?.let { "Phone $it" },
                            s.computerAddress?.takeIf { s.computerVia == Carrier.WIFI }?.let { "Computer $it" },
                        ).joinToString("\n")
                    } else {
                        ""
                    }
                    Row(Modifier.fillMaxWidth().heightIn(min = 52.dp).padding(vertical = 4.dp), horizontalArrangement = Arrangement.spacedBy(10.dp), verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                            Text(subnetOf(id), fontSize = 14.sp, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Medium)
                            if (addresses.isNotEmpty()) Text(addresses, fontSize = 12.sp, fontFamily = FontFamily.Monospace, color = p.muted)
                        }
                        if (id == net) {
                            Text(
                                "This network",
                                Modifier.clip(RoundedCornerShape(12.dp)).background(p.accentSoft).padding(horizontal = 10.dp, vertical = 4.dp),
                                fontSize = 12.sp,
                                fontWeight = FontWeight.SemiBold,
                                color = p.accent,
                            )
                        }
                        TextButton(onClick = { a.removeNetwork(id) }) {
                            Text("Remove", color = p.danger, fontSize = 14.sp, fontWeight = FontWeight.Medium)
                        }
                    }
                }
            }
        }
        if (on && net != null && !s.networkApproved && declined != net) {
            Box(Modifier.fillMaxWidth().height(1.dp).background(p.line))
            Column(Modifier.fillMaxWidth().background(p.warnSoft).padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp), verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Wifi, contentDescription = null, tint = p.warn, modifier = Modifier.size(20.dp))
                    Text("Approve this Wi-Fi network?", fontSize = 16.sp, fontWeight = FontWeight.SemiBold)
                }
                Text(
                    buildAnnotatedString {
                        append("PocketPAM will accept requests from your computer whenever this phone is on ")
                        withStyle(SpanStyle(fontFamily = FontFamily.Monospace, color = p.text)) { append(subnetOf(net)) }
                        append(". Only approve a network you trust.")
                    },
                    fontSize = 14.sp,
                    lineHeight = 21.sp,
                    color = p.muted,
                )
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    OutlinedButton(
                        onClick = { if (s.approvedNetworks.isEmpty()) a.setWifi(false) else declined = net },
                        modifier = Modifier.weight(1f).height(48.dp),
                        shape = RoundedCornerShape(14.dp),
                        border = BorderStroke(1.dp, p.line),
                        colors = ButtonDefaults.outlinedButtonColors(containerColor = p.surface, contentColor = p.text),
                    ) { Text("Not now", fontSize = 15.sp, fontWeight = FontWeight.Medium) }
                    Button(
                        onClick = a.approveNetwork,
                        modifier = Modifier.weight(1f).height(48.dp),
                        shape = RoundedCornerShape(14.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = p.accent, contentColor = p.onAccent),
                    ) { Text("Approve", fontSize = 15.sp, fontWeight = FontWeight.SemiBold) }
                }
            }
        }
    }
}

// ------------------------------------------------------------ request

@Composable
private fun RequestScreen(r: PromptView, sessionSeconds: Long, a: UiActions) {
    val p = LocalPalette.current
    val unlocked = sessionSeconds > 0
    // The deadline is not in the prompt; the ring measures from when this screen first saw it.
    val total = remember(r.ticket) { r.remainingMs.coerceAtLeast(1L) }
    val seconds = (r.remainingMs + 999) / 1000
    val fraction by animateFloatAsState(
        (r.remainingMs.toFloat() / total).coerceIn(0f, 1f),
        tween(1_000, easing = LinearEasing),
        label = "deadline",
    )
    Screen(
        top = {
            Row(Modifier.fillMaxWidth().height(48.dp), verticalAlignment = Alignment.CenterVertically) {
                Dot(p.accent, p.accentSoft)
                Spacer(Modifier.width(10.dp))
                Text(
                    "SIGN-IN REQUEST",
                    Modifier.weight(1f),
                    fontSize = 12.sp,
                    fontWeight = FontWeight.SemiBold,
                    letterSpacing = 0.08.em,
                    color = p.accent,
                )
                SessionChip(sessionSeconds)
            }
        },
        bottom = {
            PrimaryButton(
                if (unlocked) "Approve" else "Unlock and approve",
                { a.approve(r.ticket) },
                icon = if (unlocked) Icons.Check else Icons.Fingerprint,
                enabled = r.approveEnabled,
            )
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                SecondaryButton("Deny", { a.deny(r.ticket) }, Modifier.weight(1f), Icons.X)
                SecondaryButton("Use password", { a.usePassword(r.ticket) }, Modifier.weight(1f), Icons.Key)
            }
        },
        gap = 22.dp,
    ) {
        DeadlineRing(fraction, seconds, Modifier.align(Alignment.CenterHorizontally))
        Column(Modifier.fillMaxWidth(), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text(
                buildAnnotatedString {
                    withStyle(SpanStyle(fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Medium)) { append(r.service) }
                    append(" request")
                },
                fontSize = 30.sp,
                fontWeight = FontWeight.SemiBold,
                letterSpacing = (-0.02).em,
                textAlign = TextAlign.Center,
            )
            Text("Someone is signing in on your computer", fontSize = 15.sp, color = p.muted, textAlign = TextAlign.Center)
        }
        Details(listOf(Triple("Computer", r.hostLabel, false), Triple("Account", r.account, true), Triple("Service", r.service, true)))
        Row(Modifier.padding(horizontal = 4.dp), horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            Icon(Icons.Info, contentDescription = null, tint = p.muted, modifier = Modifier.padding(top = 1.dp).size(18.dp))
            Text(
                "Approve only if you just asked for this on your computer. It approves this one sign-in, not what the command does.",
                fontSize = 13.sp,
                lineHeight = 20.sp,
                color = p.muted,
            )
        }
    }
}

@Composable
private fun DeadlineRing(fraction: Float, seconds: Long, modifier: Modifier) {
    val p = LocalPalette.current
    val color = if (seconds <= 10) p.warn else p.accent
    Box(modifier.size(208.dp).semantics { contentDescription = "$seconds seconds left" }, contentAlignment = Alignment.Center) {
        Canvas(Modifier.fillMaxSize()) {
            val inset = 10.dp.toPx()
            val arc = Size(size.width - 2 * inset, size.height - 2 * inset)
            val stroke = 8.dp.toPx()
            drawArc(p.line, 0f, 360f, false, Offset(inset, inset), arc, style = Stroke(stroke))
            drawArc(color, -90f, 360f * fraction, false, Offset(inset, inset), arc, style = Stroke(stroke, cap = StrokeCap.Round))
            drawCircle(p.surface, radius = 78.dp.toPx())
        }
        Column(horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(
                "$seconds",
                fontSize = 60.sp,
                lineHeight = 60.sp,
                fontFamily = FontFamily.Monospace,
                fontWeight = FontWeight.Medium,
                letterSpacing = (-0.04).em,
            )
            Text("seconds left", fontSize = 13.sp, color = p.muted)
        }
    }
}

@Composable
private fun SessionChip(seconds: Long) {
    val p = LocalPalette.current
    val unlocked = seconds > 0
    Row(
        Modifier.height(32.dp).clip(RoundedCornerShape(16.dp)).background(if (unlocked) p.accentSoft else p.surface2)
            .padding(horizontal = 12.dp),
        horizontalArrangement = Arrangement.spacedBy(6.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        val fg = if (unlocked) p.accent else p.muted
        Icon(if (unlocked) Icons.LockOpen else Icons.Lock, contentDescription = null, tint = fg, modifier = Modifier.size(15.dp))
        Text(if (unlocked) "Unlocked" else "Locked", fontSize = 13.sp, fontWeight = FontWeight.Medium, color = fg)
        if (unlocked) {
            Text("%d:%02d".format(seconds / 60, seconds % 60), fontSize = 13.sp, fontFamily = FontFamily.Monospace, color = fg)
        }
    }
}

// ------------------------------------------------------------ pairing

@Composable
private fun WelcomeScreen(a: UiActions, pair: PairUi, onSettings: () -> Unit) {
    val p = LocalPalette.current
    val bt = pair.via == Carrier.BLUETOOTH
    Screen(
        top = { BrandBar { SettingsButton(onSettings) } },
        bottom = {
            when (pair.prompt) {
                PairPrompt.PERMISSION -> NearbyDevicesPanel(rounded = true, onNotNow = a.pairPromptNotNow, onContinue = a.pairPromptContinue)
                PairPrompt.ADAPTER -> BluetoothOffPanel(
                    rounded = true,
                    text = "Turn it on to pair over Bluetooth.",
                    button = "Turn on",
                    onClick = a.pairPromptContinue,
                    secondary = "Not now" to a.pairPromptNotNow,
                )
                PairPrompt.NONE -> {
                    PrimaryButton("Pair with a computer", a.startPairing, icon = Icons.Scan)
                    Text(
                        if (bt) {
                            "Needs Bluetooth on, the phone within about 10 m of the computer, and a fingerprint on this phone."
                        } else {
                            "Needs the same Wi-Fi as the computer and a fingerprint on this phone."
                        },
                        Modifier.fillMaxWidth().padding(top = 4.dp),
                        fontSize = 13.sp,
                        lineHeight = 19.sp,
                        color = p.muted,
                        textAlign = TextAlign.Center,
                    )
                }
            }
        },
        gap = 22.dp,
    ) {
        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Title("Approve sudo from your phone", 30)
            Body("Pair once with your computer. Each sudo request then waits for your tap here, and your password keeps working as a fallback.")
        }
        CarrierChooser(pair.via, a.pickCarrier)
        Column(verticalArrangement = Arrangement.spacedBy(14.dp)) {
            Row(horizontalArrangement = Arrangement.spacedBy(14.dp)) {
                StepNumber(1, active = true)
                Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("On the computer, run", Modifier.padding(top = 4.dp), fontSize = 15.sp, fontWeight = FontWeight.Medium)
                    Text(
                        "sudo pocket-pam-ctl enroll --account <you>",
                        Modifier.fillMaxWidth().clip(RoundedCornerShape(14.dp)).background(p.surface)
                            .border(1.dp, p.line, RoundedCornerShape(14.dp)).padding(horizontal = 12.dp, vertical = 12.dp),
                        fontSize = 12.sp,
                        fontFamily = FontFamily.Monospace,
                    )
                }
            }
            Row(horizontalArrangement = Arrangement.spacedBy(14.dp), verticalAlignment = Alignment.CenterVertically) {
                StepNumber(2, active = false)
                Text("Scan the QR code it shows", fontSize = 15.sp, fontWeight = FontWeight.Medium)
            }
            Row(horizontalArrangement = Arrangement.spacedBy(14.dp), verticalAlignment = Alignment.CenterVertically) {
                StepNumber(3, active = false)
                Text("Type the six-digit code on the computer", fontSize = 15.sp, fontWeight = FontWeight.Medium)
            }
        }
    }
}

/** "Connect over": Bluetooth or Wi-Fi, chosen for this pairing. */
@Composable
private fun CarrierChooser(selected: Carrier, onPick: (Carrier) -> Unit) {
    Column(Modifier.selectableGroup(), verticalArrangement = Arrangement.spacedBy(10.dp)) {
        Overline("Connect over", Modifier.padding(start = 4.dp))
        CarrierOption(Icons.Bluetooth, "Bluetooth", "Phone near the computer. No shared Wi-Fi needed.", selected == Carrier.BLUETOOTH) {
            onPick(Carrier.BLUETOOTH)
        }
        CarrierOption(Icons.Wifi, "Wi-Fi", "Phone and computer on the same network.", selected == Carrier.WIFI) { onPick(Carrier.WIFI) }
    }
}

@Composable
private fun CarrierOption(icon: ImageVector, title: String, detail: String, selected: Boolean, onClick: () -> Unit) {
    val p = LocalPalette.current
    val shape = RoundedCornerShape(18.dp)
    Row(
        Modifier.fillMaxWidth().clip(shape).background(if (selected) p.accentSoft else p.surface)
            .border(1.dp, if (selected) p.accent else p.line, shape)
            .selectable(selected = selected, role = Role.RadioButton, onClick = onClick).padding(14.dp),
        horizontalArrangement = Arrangement.spacedBy(14.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        IconTile(icon, 40.dp, 13.dp, if (selected) p.accentSoft else p.surface2, if (selected) p.accent else p.muted, 20.dp)
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(title, fontSize = 16.sp, fontWeight = FontWeight.SemiBold)
            Text(detail, fontSize = 13.sp, lineHeight = 18.sp, color = p.muted)
        }
        RadioButton(
            selected = selected,
            onClick = null,
            colors = RadioButtonDefaults.colors(selectedColor = p.accent, unselectedColor = p.muted),
        )
    }
}

/** Why Android asks for "Nearby devices", said before the system dialog (§9.3): inline, with Not now and Continue. */
@Composable
private fun NearbyDevicesPanel(rounded: Boolean, onNotNow: () -> Unit, onContinue: () -> Unit) {
    val p = LocalPalette.current
    Column(
        Modifier.fillMaxWidth().then(if (rounded) Modifier.clip(RoundedCornerShape(20.dp)) else Modifier)
            .background(p.accentSoft).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp), verticalAlignment = Alignment.CenterVertically) {
            Icon(Icons.Info, contentDescription = null, tint = p.accent, modifier = Modifier.size(20.dp))
            Text("Allow “Nearby devices”", fontSize = 16.sp, fontWeight = FontWeight.SemiBold)
        }
        Text(
            "Android asks for this so your computer can find this phone and connect to it. " +
                "PocketPAM does not scan for, pair with, or read your other Bluetooth devices.",
            fontSize = 14.sp,
            lineHeight = 21.sp,
            color = p.muted,
        )
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            OutlinedButton(
                onClick = onNotNow,
                modifier = Modifier.weight(1f).heightIn(min = 48.dp),
                shape = RoundedCornerShape(14.dp),
                border = BorderStroke(1.dp, p.line),
                colors = ButtonDefaults.outlinedButtonColors(containerColor = p.surface, contentColor = p.text),
            ) { Text("Not now", fontSize = 15.sp, fontWeight = FontWeight.Medium) }
            Button(
                onClick = onContinue,
                modifier = Modifier.weight(1f).heightIn(min = 48.dp),
                shape = RoundedCornerShape(14.dp),
                colors = ButtonDefaults.buttonColors(containerColor = p.accent, contentColor = p.onAccent),
            ) { Text("Continue", fontSize = 15.sp, fontWeight = FontWeight.SemiBold) }
        }
    }
}

/** The phone's Bluetooth is off: an inline warning with the one button that fixes it. */
@Composable
private fun BluetoothOffPanel(
    rounded: Boolean,
    text: String,
    button: String,
    onClick: () -> Unit,
    title: String = "Bluetooth is off on this phone",
    icon: ImageVector = Icons.BluetoothOff,
    secondary: Pair<String, () -> Unit>? = null,
) {
    val p = LocalPalette.current
    Column(
        Modifier.fillMaxWidth().then(if (rounded) Modifier.clip(RoundedCornerShape(20.dp)) else Modifier)
            .background(p.warnSoft).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp), verticalAlignment = Alignment.CenterVertically) {
            Icon(icon, contentDescription = null, tint = p.warn, modifier = Modifier.size(20.dp))
            Text(title, fontSize = 16.sp, fontWeight = FontWeight.SemiBold)
        }
        Text(text, fontSize = 14.sp, lineHeight = 21.sp, color = p.muted)
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            if (secondary != null) {
                OutlinedButton(
                    onClick = secondary.second,
                    modifier = Modifier.weight(1f).heightIn(min = 48.dp),
                    shape = RoundedCornerShape(14.dp),
                    border = BorderStroke(1.dp, p.line),
                    colors = ButtonDefaults.outlinedButtonColors(containerColor = p.surface, contentColor = p.text),
                ) { Text(secondary.first, fontSize = 15.sp, fontWeight = FontWeight.Medium) }
            }
            Button(
                onClick = onClick,
                modifier = Modifier.weight(1f).heightIn(min = 48.dp),
                shape = RoundedCornerShape(14.dp),
                colors = ButtonDefaults.buttonColors(containerColor = p.surface, contentColor = p.text),
            ) { Text(button, fontSize = 15.sp, fontWeight = FontWeight.SemiBold) }
        }
    }
}

@Composable
private fun ScanScreen(a: UiActions) {
    val p = LocalPalette.current
    BackHandler(onBack = a.stopScan)
    Screen(
        top = { BackBar("Pair with a computer", a.stopScan) },
        bottom = { SecondaryButton("Cancel", a.stopScan, container = Color.Transparent) },
    ) {
        Stepper(0)
        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Title("Scan the code on the computer")
            Body(withMono("The QR code appears after you run " to false, "pocket-pam-ctl enroll" to true, " there." to false))
        }
        Box(Modifier.fillMaxWidth().aspectRatio(1f).clip(RoundedCornerShape(28.dp)).background(Color(0xFF050608))) {
            QrScanner(Modifier.fillMaxSize(), a.scanned)
            val accent = p.accent
            Canvas(Modifier.fillMaxSize()) {
                val inset = size.minDimension * 0.18f
                val len = 48.dp.toPx()
                val r = 18.dp.toPx()
                val stroke = Stroke(4.dp.toPx(), cap = StrokeCap.Round)
                fun corner(x: Float, y: Float, dx: Float, dy: Float) {
                    val path = Path().apply {
                        moveTo(x, y + dy * len)
                        lineTo(x, y + dy * r)
                        cubicTo(x, y, x, y, x + dx * r, y)
                        lineTo(x + dx * len, y)
                    }
                    drawPath(path, accent, style = stroke)
                }
                corner(inset, inset, 1f, 1f)
                corner(size.width - inset, inset, -1f, 1f)
                corner(inset, size.height - inset, 1f, -1f)
                corner(size.width - inset, size.height - inset, -1f, -1f)
            }
            Text(
                "Hold the phone steady",
                Modifier.align(Alignment.BottomCenter).padding(bottom = 16.dp).clip(RoundedCornerShape(16.dp))
                    .background(Color(0x1FFFFFFF)).padding(horizontal = 14.dp, vertical = 7.dp),
                fontSize = 13.sp,
                fontWeight = FontWeight.Medium,
                color = Color(0xFFF2F4F7),
            )
        }
        Row(Modifier.padding(horizontal = 4.dp), horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = Alignment.CenterVertically) {
            Icon(Icons.Fingerprint, contentDescription = null, tint = p.muted, modifier = Modifier.size(20.dp))
            Text("Next, confirm with your fingerprint to create this phone's keys.", fontSize = 13.sp, lineHeight = 19.sp, color = p.muted)
        }
    }
}

@Composable
private fun PairingScreen(v: PairingView, s: AppState, a: UiActions) {
    when (v.phase) {
        PairingPhase.SCANNED -> PairFingerprint(v, a)
        PairingPhase.WAITING -> PairWaiting(v, a)
        PairingPhase.CONFIRM -> PairCode(v, a)
        PairingPhase.SAVING -> PairSaving(v)
        PairingPhase.DONE -> PairDone(v, s.network, a)
        PairingPhase.FAILED -> PairFailed(v, a)
    }
}

@Composable
private fun PairFingerprint(v: PairingView, a: UiActions) {
    val p = LocalPalette.current
    Screen(
        top = { BackBar("Pair with a computer", a.cancelPairing) },
        bottom = {
            PrimaryButton("Continue", a.pairingFingerprint, icon = Icons.Fingerprint)
            SecondaryButton("Cancel pairing", a.cancelPairing, container = Color.Transparent)
        },
    ) {
        Stepper(0)
        Box(Modifier.fillMaxWidth().padding(top = 28.dp), contentAlignment = Alignment.Center) {
            Box(Modifier.size(112.dp).clip(CircleShape).background(p.accentSoft), contentAlignment = Alignment.Center) {
                Icon(Icons.Fingerprint, contentDescription = null, tint = p.accent, modifier = Modifier.size(48.dp))
            }
        }
        Column(Modifier.fillMaxWidth(), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Title("Confirm it's you", center = true)
            Body(
                withMono(
                    "Your fingerprint creates this phone's keys for " to false,
                    v.account to true,
                    " on ${v.hostLabel}." to false,
                ),
                center = true,
            )
        }
    }
}

@Composable
private fun PairWaiting(v: PairingView, a: UiActions) {
    val p = LocalPalette.current
    val pulse = rememberInfiniteTransition(label = "pulse")
    val phase by pulse.animateFloat(0f, 1f, infiniteRepeatable(tween(1_800, easing = LinearEasing)), label = "phase")
    Screen(
        top = { BackBar("Pair with a computer", a.cancelPairing) },
        bottom = { SecondaryButton("Cancel pairing", a.cancelPairing, container = Color.Transparent) },
    ) {
        Stepper(1)
        Box(Modifier.fillMaxWidth().padding(top = 8.dp), contentAlignment = Alignment.Center) {
            Box(Modifier.size(240.dp), contentAlignment = Alignment.Center) {
                val line = p.line
                val accent = p.accent
                val soft = p.accentSoft
                Canvas(Modifier.fillMaxSize()) {
                    val outer = size.minDimension / 2
                    drawCircle(line, radius = outer - 1, style = Stroke(1.dp.toPx()))
                    drawCircle(
                        accent.copy(alpha = 0.5f * (1 - phase)),
                        radius = 60.dp.toPx() + (outer - 60.dp.toPx()) * phase,
                        style = Stroke(1.5.dp.toPx()),
                    )
                    drawCircle(soft, radius = 60.dp.toPx())
                }
                Box(
                    Modifier.size(72.dp).clip(RoundedCornerShape(24.dp)).background(p.surface)
                        .border(1.dp, p.line, RoundedCornerShape(24.dp)),
                    contentAlignment = Alignment.Center,
                ) {
                    Icon(Icons.Laptop, contentDescription = null, tint = p.text, modifier = Modifier.size(32.dp))
                }
            }
        }
        Column(Modifier.fillMaxWidth(), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Title("Waiting for ${v.hostLabel}", center = true)
            Body(
                if (v.via == Carrier.BLUETOOTH) {
                    "Keep this screen open and the phone near the computer. It connects over Bluetooth."
                } else {
                    "Keep this screen open. The computer connects to this phone over this Wi-Fi."
                },
                center = true,
            )
        }
        Panel(padding = PaddingValues(horizontal = 18.dp, vertical = 6.dp), gap = 0.dp, radius = 20.dp) {
            CheckRow("Code scanned", "${v.account} on ${v.hostLabel}", done = true, divider = true)
            CheckRow("Keys created", null, done = true, divider = true)
            CheckRow(
                if (v.via == Carrier.BLUETOOTH) "Looking for the computer" else "Computer connecting",
                if (v.via == Carrier.BLUETOOTH) "Bluetooth" else null,
                done = false,
                divider = false,
            )
        }
    }
}

@Composable
private fun CheckRow(label: String, detail: String?, done: Boolean, divider: Boolean) {
    val p = LocalPalette.current
    Column {
        Row(Modifier.fillMaxWidth().height(48.dp), horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = Alignment.CenterVertically) {
            if (done) {
                IconTile(Icons.Check, 22.dp, 11.dp, p.accent, p.onAccent, 13.dp)
            } else {
                CircularProgressIndicator(Modifier.size(20.dp), color = p.accent, strokeWidth = 2.dp, trackColor = p.line)
            }
            Text(label, Modifier.weight(1f), fontSize = 14.sp)
            if (detail != null) {
                Text(detail, fontSize = 13.sp, fontFamily = FontFamily.Monospace, color = p.muted, maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
        }
        if (divider) Box(Modifier.fillMaxWidth().height(1.dp).background(p.line))
    }
}

@Composable
private fun PairCode(v: PairingView, a: UiActions) {
    val p = LocalPalette.current
    val code = v.code ?: ""
    Screen(
        top = { BackBar("Pair with a computer", a.cancelPairing) },
        bottom = {
            PrimaryButton("I typed it", a.confirmCode)
            SecondaryButton("Cancel", a.cancelPairing, container = Color.Transparent)
        },
    ) {
        Stepper(2)
        Column(Modifier.padding(top = 12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Title("Type this code on the computer", 28)
            Body(withMono("pocket-pam-ctl" to true, " on ${v.hostLabel} is asking for it." to false))
        }
        BoxWithConstraints(
            Modifier.fillMaxWidth().clip(RoundedCornerShape(24.dp)).background(p.surface)
                .border(1.dp, p.line, RoundedCornerShape(24.dp)).padding(horizontal = 16.dp, vertical = 28.dp)
                .semantics { contentDescription = "Pairing code ${code.toList().joinToString(" ")}" },
            contentAlignment = Alignment.Center,
        ) {
            val gap = 8.dp
            val groupGap = 10.dp
            val tile = minOf(48.dp, (maxWidth - gap * (code.length - 1).coerceAtLeast(0) - groupGap) / code.length.coerceAtLeast(1))
            Row(horizontalArrangement = Arrangement.spacedBy(gap)) {
                code.forEachIndexed { i, c ->
                    if (i == code.length / 2 && code.length > 4) Spacer(Modifier.width(groupGap - gap))
                    Box(
                        Modifier.width(tile).height(tile * 1.4f).clip(RoundedCornerShape(14.dp)).background(p.surface2),
                        contentAlignment = Alignment.Center,
                    ) {
                        Text("$c", fontSize = 34.sp, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Medium)
                    }
                }
            }
        }
        Row(
            Modifier.fillMaxWidth().clip(RoundedCornerShape(18.dp)).background(p.accentSoft).padding(16.dp),
            horizontalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Icon(Icons.ShieldCheck, contentDescription = null, tint = p.accent, modifier = Modifier.size(20.dp))
            Text(
                buildAnnotatedString {
                    append("Then confirm here that you are pairing with ")
                    withStyle(SpanStyle(fontWeight = FontWeight.SemiBold)) { append(v.hostLabel) }
                    append(" for ")
                    withStyle(SpanStyle(fontFamily = FontFamily.Monospace)) { append(v.account) }
                    append(". If anything looks wrong, cancel.")
                },
                fontSize = 14.sp,
                lineHeight = 21.sp,
            )
        }
    }
}

@Composable
private fun PairSaving(v: PairingView) {
    val p = LocalPalette.current
    Screen(top = { BackBar("Pair with a computer", null) }) {
        Stepper(2)
        Column(
            Modifier.fillMaxWidth().padding(top = 96.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            CircularProgressIndicator(Modifier.size(44.dp), color = p.accent, strokeWidth = 3.dp, trackColor = p.line)
            Title("Saving the pairing…", 24, center = true)
            Body("${v.hostLabel} is storing it. Keep this screen open.", center = true)
        }
    }
}

@Composable
private fun PairDone(v: PairingView, network: String?, a: UiActions) {
    val p = LocalPalette.current
    Screen(bottom = { PrimaryButton("Done", a.dismissPairing) }, gap = 22.dp) {
        Box(Modifier.fillMaxWidth().padding(top = 40.dp), contentAlignment = Alignment.Center) {
            Box(Modifier.size(112.dp).clip(CircleShape).background(p.accentSoft), contentAlignment = Alignment.Center) {
                IconTile(Icons.Check, 72.dp, 36.dp, p.accent, p.onAccent, 34.dp)
            }
        }
        Column(Modifier.fillMaxWidth(), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Title("Paired with ${v.hostLabel}", 30, center = true)
            Body("Approve sudo on ${v.hostLabel} from this phone.", center = true)
        }
        Details(
            listOfNotNull(
                Triple("Account", v.account, true),
                when {
                    v.via == Carrier.BLUETOOTH -> Triple("Connection", "Bluetooth", false)
                    v.computerAddress != null -> Triple("Computer", v.computerAddress, true)
                    else -> network?.let { Triple("Network", subnetOf(it), true) }
                },
            ),
        )
        Panel(padding = PaddingValues(18.dp), gap = 14.dp, radius = 20.dp) {
            Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                IconTile(Icons.Battery, 40.dp, 13.dp, p.warnSoft, p.warn, 20.dp)
                Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text("Keep requests arriving with the screen off", fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                    Text(
                        "Some phones pause background apps. Allow background activity in Settings › Apps › PocketPAM › Battery.",
                        fontSize = 13.sp,
                        lineHeight = 19.sp,
                        color = p.muted,
                    )
                }
            }
            Button(
                onClick = a.openAppSettings,
                modifier = Modifier.fillMaxWidth().height(44.dp),
                shape = RoundedCornerShape(14.dp),
                colors = ButtonDefaults.buttonColors(containerColor = p.surface2, contentColor = p.text),
            ) { Text("Open app settings", fontSize = 14.sp, fontWeight = FontWeight.Medium) }
        }
    }
}

@Composable
private fun PairFailed(v: PairingView, a: UiActions) {
    val p = LocalPalette.current
    Screen(bottom = { PrimaryButton("Dismiss", a.dismissPairing) }, gap = 22.dp) {
        Box(Modifier.fillMaxWidth().padding(top = 40.dp), contentAlignment = Alignment.Center) {
            Box(Modifier.size(112.dp).clip(CircleShape).background(p.dangerSoft), contentAlignment = Alignment.Center) {
                Icon(Icons.X, contentDescription = null, tint = p.danger, modifier = Modifier.size(44.dp))
            }
        }
        Column(Modifier.fillMaxWidth(), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Title("Not paired", 30, center = true)
            Body(v.note?.replaceFirstChar { it.uppercase() } ?: "The pairing failed.", center = true)
        }
    }
}

// ------------------------------------------------------------ building blocks

private enum class Tone { Neutral, Info, Warn, Danger }

/** "wifi 192.168.0.0/24 via 192.168.0.1" (Networks.identify) → "192.168.0.0/24". */
private fun subnetOf(networkId: String) = networkId.removePrefix("wifi ").substringBefore(" via ")

/** POSIX single-quoting for copyable shell commands when [s] has metacharacters. */
private fun shellQuote(s: String): String =
    if (s.isNotEmpty() && s[0] != '-' && s.all { it in 'a'..'z' || it in 'A'..'Z' || it in '0'..'9' || it in "._-" }) {
        s
    } else {
        "'" + s.replace("'", "'\\''") + "'"
    }

private fun withMono(vararg parts: Pair<String, Boolean>): AnnotatedString = buildAnnotatedString {
    for ((text, mono) in parts) {
        if (mono) withStyle(SpanStyle(fontFamily = FontFamily.Monospace)) { append(text) } else append(text)
    }
}

/** A screen: an optional fixed top bar, scrolling content, and fixed actions at the bottom. */
@Composable
private fun Screen(
    top: (@Composable () -> Unit)? = null,
    bottom: (@Composable ColumnScope.() -> Unit)? = null,
    gap: Dp = 20.dp,
    scroll: Boolean = true,
    content: @Composable ColumnScope.() -> Unit,
) {
    val p = LocalPalette.current
    Column(Modifier.fillMaxSize().background(p.bg).safeDrawingPadding()) {
        if (top != null) Box(Modifier.fillMaxWidth().padding(start = 20.dp, end = 10.dp, top = 8.dp)) { top() }
        Column(
            Modifier.weight(1f).fillMaxWidth()
                .then(if (scroll) Modifier.verticalScroll(rememberScrollState()) else Modifier)
                .padding(horizontal = 20.dp, vertical = 16.dp),
            verticalArrangement = Arrangement.spacedBy(gap),
            content = content,
        )
        if (bottom != null) {
            Column(
                Modifier.fillMaxWidth().padding(start = 20.dp, end = 20.dp, top = 4.dp, bottom = 16.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp),
                content = bottom,
            )
        }
    }
}

@Composable
private fun BrandBar(actions: (@Composable () -> Unit)? = null) {
    val p = LocalPalette.current
    Row(Modifier.fillMaxWidth().height(48.dp), verticalAlignment = Alignment.CenterVertically) {
        IconTile(Icons.Pocket, 32.dp, 10.dp, p.accentSoft, p.accent, 18.dp)
        Spacer(Modifier.width(10.dp))
        Text("PocketPAM", Modifier.weight(1f), fontSize = 18.sp, fontWeight = FontWeight.SemiBold, letterSpacing = (-0.01).em)
        actions?.invoke()
    }
}

@Composable
private fun BackBar(title: String, onBack: (() -> Unit)?) {
    val p = LocalPalette.current
    Row(Modifier.fillMaxWidth().height(48.dp).padding(end = 10.dp), verticalAlignment = Alignment.CenterVertically) {
        if (onBack != null) {
            IconButton(onClick = onBack, modifier = Modifier.padding(end = 2.dp).size(44.dp)) {
                Icon(Icons.ArrowLeft, contentDescription = "Cancel pairing", tint = p.text, modifier = Modifier.size(22.dp))
            }
        }
        Text(title, fontSize = 17.sp, fontWeight = FontWeight.SemiBold)
    }
}

@Composable
private fun Stepper(current: Int) {
    val p = LocalPalette.current
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        listOf("Scan", "Connect", "Compare").forEachIndexed { i, label ->
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Box(Modifier.fillMaxWidth().height(4.dp).clip(RoundedCornerShape(2.dp)).background(if (i <= current) p.accent else p.line))
                Text(
                    label,
                    fontSize = 12.sp,
                    fontWeight = if (i == current) FontWeight.SemiBold else FontWeight.Medium,
                    color = if (i == current) p.text else p.muted,
                )
            }
        }
    }
}

@Composable
private fun StepNumber(n: Int, active: Boolean) {
    val p = LocalPalette.current
    Box(
        Modifier.size(28.dp).clip(CircleShape).background(if (active) p.accentSoft else p.surface2),
        contentAlignment = Alignment.Center,
    ) {
        Text("$n", fontSize = 13.sp, fontWeight = FontWeight.SemiBold, fontFamily = FontFamily.Monospace, color = if (active) p.accent else p.muted)
    }
}

@Composable
private fun DashedLink(modifier: Modifier) {
    val line = LocalPalette.current.line
    Canvas(modifier.height(2.dp)) {
        drawLine(
            line,
            Offset(0f, size.height / 2),
            Offset(size.width, size.height / 2),
            strokeWidth = 2.dp.toPx(),
            pathEffect = PathEffect.dashPathEffect(floatArrayOf(6.dp.toPx(), 6.dp.toPx())),
        )
    }
}

@Composable
private fun Panel(
    modifier: Modifier = Modifier,
    border: Color? = null,
    padding: PaddingValues = PaddingValues(20.dp),
    gap: Dp = 18.dp,
    radius: Dp = 24.dp,
    content: @Composable ColumnScope.() -> Unit,
) {
    val p = LocalPalette.current
    val shape = RoundedCornerShape(radius)
    Column(
        modifier.fillMaxWidth().clip(shape).background(p.surface).border(1.dp, border ?: p.line, shape).padding(padding),
        verticalArrangement = Arrangement.spacedBy(gap),
        content = content,
    )
}

@Composable
private fun Banner(
    tone: Tone,
    icon: ImageVector,
    title: String,
    body: String,
    extra: (@Composable ColumnScope.() -> Unit)? = null,
) {
    val p = LocalPalette.current
    val (bg, fg) = when (tone) {
        Tone.Warn -> p.warnSoft to p.warn
        Tone.Danger -> p.dangerSoft to p.danger
        Tone.Info -> p.accentSoft to p.accent
        Tone.Neutral -> p.surface2 to p.muted
    }
    Column(
        Modifier.fillMaxWidth().clip(RoundedCornerShape(24.dp)).background(bg).padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            Icon(icon, contentDescription = null, tint = fg, modifier = Modifier.padding(top = 1.dp).size(22.dp))
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(title, fontSize = 17.sp, fontWeight = FontWeight.SemiBold)
                Text(body, fontSize = 14.sp, lineHeight = 21.sp, color = p.muted)
            }
        }
        extra?.invoke(this)
    }
}

@Composable
private fun BannerButton(text: String, onClick: () -> Unit) {
    val p = LocalPalette.current
    Button(
        onClick = onClick,
        modifier = Modifier.fillMaxWidth().height(48.dp),
        shape = RoundedCornerShape(14.dp),
        colors = ButtonDefaults.buttonColors(containerColor = p.surface, contentColor = p.text),
    ) { Text(text, fontSize = 15.sp, fontWeight = FontWeight.Medium) }
}

@Composable
private fun Details(rows: List<Triple<String, String, Boolean>>) {
    val p = LocalPalette.current
    Panel(padding = PaddingValues(horizontal = 18.dp, vertical = 4.dp), gap = 0.dp, radius = 20.dp) {
        rows.forEachIndexed { i, (label, value, mono) ->
            Row(
                Modifier.fillMaxWidth().height(46.dp),
                horizontalArrangement = Arrangement.spacedBy(16.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(label, fontSize = 14.sp, color = p.muted)
                Text(
                    value,
                    Modifier.weight(1f),
                    fontSize = 15.sp,
                    fontFamily = if (mono) FontFamily.Monospace else FontFamily.Default,
                    fontWeight = if (mono) FontWeight.Medium else FontWeight.SemiBold,
                    textAlign = TextAlign.End,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            if (i < rows.lastIndex) Box(Modifier.fillMaxWidth().height(1.dp).background(p.line))
        }
    }
}

@Composable
private fun InfoTile(label: String, value: String, modifier: Modifier) {
    val p = LocalPalette.current
    Column(
        modifier.clip(RoundedCornerShape(14.dp)).background(p.surface2).padding(horizontal = 14.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(4.dp),
    ) {
        Text(label, fontSize = 12.sp, color = p.muted)
        Text(value, fontSize = 15.sp, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Medium, maxLines = 1, overflow = TextOverflow.Ellipsis)
    }
}

@Composable
private fun IconTile(icon: ImageVector, size: Dp, radius: Dp, bg: Color, tint: Color, iconSize: Dp) {
    Box(Modifier.size(size).clip(RoundedCornerShape(radius)).background(bg), contentAlignment = Alignment.Center) {
        Icon(icon, contentDescription = null, tint = tint, modifier = Modifier.size(iconSize))
    }
}

@Composable
private fun Dot(color: Color, halo: Color) {
    Box(Modifier.size(16.dp), contentAlignment = Alignment.Center) {
        Box(Modifier.size(16.dp).clip(CircleShape).background(halo))
        Box(Modifier.size(8.dp).clip(CircleShape).background(color))
    }
}

@Composable
private fun Overline(text: String, modifier: Modifier = Modifier) {
    Text(
        text.uppercase(),
        modifier,
        fontSize = 12.sp,
        fontWeight = FontWeight.Medium,
        letterSpacing = 0.07.em,
        color = LocalPalette.current.muted,
    )
}

@Composable
private fun Title(text: String, size: Int = 26, center: Boolean = false) {
    Text(
        text,
        if (center) Modifier.fillMaxWidth() else Modifier,
        fontSize = size.sp,
        lineHeight = (size + 6).sp,
        fontWeight = FontWeight.SemiBold,
        letterSpacing = (-0.02).em,
        textAlign = if (center) TextAlign.Center else TextAlign.Start,
    )
}

@Composable
private fun Body(text: String, center: Boolean = false) = Body(AnnotatedString(text), center)

@Composable
private fun Body(text: AnnotatedString, center: Boolean = false) {
    Text(
        text,
        if (center) Modifier.fillMaxWidth() else Modifier,
        fontSize = 15.sp,
        lineHeight = 22.sp,
        color = LocalPalette.current.muted,
        textAlign = if (center) TextAlign.Center else TextAlign.Start,
    )
}

@Composable
private fun Footnote(text: String) {
    val p = LocalPalette.current
    Row(
        Modifier.fillMaxWidth().padding(top = 4.dp),
        horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.CenterHorizontally),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Icon(Icons.Info, contentDescription = null, tint = p.muted, modifier = Modifier.size(16.dp))
        Text(text, fontSize = 13.sp, color = p.muted)
    }
}

@Composable
private fun PrimaryButton(
    text: String,
    onClick: () -> Unit,
    icon: ImageVector? = null,
    enabled: Boolean = true,
    container: Color? = null,
    content: Color? = null,
) {
    val p = LocalPalette.current
    Button(
        onClick = onClick,
        modifier = Modifier.fillMaxWidth().height(58.dp),
        enabled = enabled,
        shape = RoundedCornerShape(18.dp),
        colors = ButtonDefaults.buttonColors(
            containerColor = container ?: p.accent,
            contentColor = content ?: p.onAccent,
            disabledContainerColor = p.surface2,
            disabledContentColor = p.muted,
        ),
    ) {
        if (icon != null) {
            Icon(icon, contentDescription = null, modifier = Modifier.size(21.dp))
            Spacer(Modifier.width(10.dp))
        }
        Text(text, fontSize = 17.sp, fontWeight = FontWeight.SemiBold)
    }
}

@Composable
private fun SecondaryButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier.fillMaxWidth(),
    icon: ImageVector? = null,
    container: Color? = null,
) {
    val p = LocalPalette.current
    OutlinedButton(
        onClick = onClick,
        modifier = modifier.height(52.dp),
        shape = RoundedCornerShape(16.dp),
        border = BorderStroke(1.dp, p.line),
        colors = ButtonDefaults.outlinedButtonColors(containerColor = container ?: p.surface, contentColor = p.text),
        contentPadding = PaddingValues(horizontal = 12.dp),
    ) {
        if (icon != null) {
            Icon(icon, contentDescription = null, modifier = Modifier.size(18.dp))
            Spacer(Modifier.width(8.dp))
        }
        Text(text, fontSize = 16.sp, fontWeight = FontWeight.Medium, maxLines = 1)
    }
}

@Composable
private fun TonalButton(text: String, onClick: () -> Unit, icon: ImageVector) {
    val p = LocalPalette.current
    Button(
        onClick = onClick,
        modifier = Modifier.fillMaxWidth().height(52.dp),
        shape = RoundedCornerShape(16.dp),
        colors = ButtonDefaults.buttonColors(containerColor = p.accentSoft, contentColor = p.accent),
    ) {
        Icon(icon, contentDescription = null, modifier = Modifier.size(20.dp))
        Spacer(Modifier.width(10.dp))
        Text(text, fontSize = 16.sp, fontWeight = FontWeight.SemiBold)
    }
}
