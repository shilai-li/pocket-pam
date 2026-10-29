package dev.pocketpam.app

import android.Manifest
import android.bluetooth.BluetoothAdapter
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.net.Uri
import android.os.Bundle
import android.provider.Settings
import android.view.MotionEvent
import android.view.WindowManager
import android.widget.Toast
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG
import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.Surface
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.core.content.ContextCompat
import androidx.core.content.edit
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import dev.pocketpam.core.Carrier
import dev.pocketpam.core.PhoneAction

class MainActivity : FragmentActivity() {
    private val app get() = application as PocketPamApp
    private val runtime get() = app.runtime
    private var scanning by mutableStateOf(false)

    /** Settings: Appearance (display only) and the pause after a Deny (ADR 0013). */
    private val uiPrefs by lazy { getSharedPreferences("ui", MODE_PRIVATE) }
    private var themeMode by mutableStateOf(ThemeMode.Automatic)
    private var pauseAfterDeny by mutableStateOf(PAUSE_DEFAULT)
    private var pauseAfterPassword by mutableStateOf(PASSWORD_PAUSE_DEFAULT)

    /** The carrier chosen for the next pairing, and what the welcome screen is asking first. */
    private var pairVia by mutableStateOf(if (Runtime.BLUETOOTH_DEFAULT) Carrier.BLUETOOTH else Carrier.WIFI)
    private var pairPrompt by mutableStateOf(PairPrompt.NONE)
    private var afterBluetoothPermission: (() -> Unit)? = null
    private var afterBluetoothEnable: (() -> Unit)? = null

    /** What to do after the next successful fingerprint. */
    private var afterFingerprint: (() -> Unit)? = null

    private val cameraPermission = registerForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        if (granted) scanning = true else toast("PocketPAM needs the camera to scan the pairing code.")
    }
    private val notificationPermission = registerForActivityResult(ActivityResultContracts.RequestPermission()) { }

    /** "Nearby devices" (Bluetooth connect and advertise): asked after the app has said why (§9.3). */
    private val bluetoothPermission = registerForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { _ ->
        runtime.bluetoothChanged()
        afterBluetoothPermission?.also { afterBluetoothPermission = null }?.invoke()
    }

    /** The system's own "turn on Bluetooth" question. */
    private val bluetoothEnable = registerForActivityResult(ActivityResultContracts.StartActivityForResult()) { _ ->
        runtime.bluetoothChanged()
        afterBluetoothEnable?.also { afterBluetoothEnable = null }?.invoke()
    }

    private lateinit var biometric: BiometricPrompt

    private val actions = UiActions(
        approve = ::approve,
        deny = { runtime.deny(it, pauseAfterDeny) },
        usePassword = { runtime.usePassword(it, pauseAfterPassword) },
        unlock = { fingerprint("Unlock PocketPAM", "Opens a 5-minute approval session") { runtime.unlocked() } },
        lock = { runtime.lock() },
        startPairing = ::startPairing,
        stopScan = { scanning = false },
        scanned = ::onScanned,
        pairingFingerprint = {
            fingerprint("Pair this phone", "Confirm with your fingerprint") { runtime.pairingAuthenticated() }
        },
        cancelPairing = { runtime.cancelPairing() },
        confirmCode = { runtime.confirmCode() },
        dismissPairing = { runtime.dismissPairing() },
        tryAgain = { runtime.tryAgain() },
        removePairing = {
            runtime.removePairing { ok -> if (!ok) runOnUiThread { toast("Could not remove everything; try again.") } }
        },
        openAppSettings = {
            startActivity(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.fromParts("package", packageName, null)))
        },
        setThemeMode = { mode ->
            themeMode = mode
            uiPrefs.edit { putString(THEME_KEY, mode.key) }
        },
        pickCarrier = { pairVia = it; pairPrompt = PairPrompt.NONE },
        pairPromptContinue = ::continuePairPrompt,
        pairPromptNotNow = { pairPrompt = PairPrompt.NONE },
        setBluetooth = { runtime.setBluetoothEnabled(it) },
        requestBluetoothPermission = { bluetoothPermission.launch(BluetoothTransport.PERMISSIONS) },
        enableBluetoothAdapter = { bluetoothEnable.launch(Intent(BluetoothAdapter.ACTION_REQUEST_ENABLE)) },
        setWifi = { runtime.setWifiEnabled(it) },
        approveNetwork = { runtime.approveCurrentNetwork() },
        removeNetwork = { runtime.removeNetwork(it) },
        setTailnet = { runtime.setTailnetEnabled(it) },
        setPauseAfterDeny = { on ->
            pauseAfterDeny = on
            uiPrefs.edit { putBoolean(PAUSE_KEY, on) }
        },
        setPauseAfterPassword = { on ->
            pauseAfterPassword = on
            uiPrefs.edit { putBoolean(PASSWORD_PAUSE_KEY, on) }
        },
    )

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Prevent screen capture/recents leaks and overlay tapjacking over approval and pairing UI.
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        window.setHideOverlayWindows(true)
        window.decorView.filterTouchesWhenObscured = true
        enableEdgeToEdge()
        biometric = BiometricPrompt(
            this,
            ContextCompat.getMainExecutor(this),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    val next = afterFingerprint
                    afterFingerprint = null
                    next?.invoke()
                }

                override fun onAuthenticationError(code: Int, message: CharSequence) {
                    afterFingerprint = null
                }
            },
        )
        if (ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
            notificationPermission.launch(Manifest.permission.POST_NOTIFICATIONS)
        }
        handleIntent(intent)
        themeMode = ThemeMode.fromKey(uiPrefs.getString(THEME_KEY, null))
        pauseAfterDeny = uiPrefs.getBoolean(PAUSE_KEY, PAUSE_DEFAULT)
        pauseAfterPassword = uiPrefs.getBoolean(PASSWORD_PAUSE_KEY, PASSWORD_PAUSE_DEFAULT)
        setContent {
            val dark = themeMode.isDark()
            // Status and navigation bar icons follow the app's theme, not only the phone's.
            DisposableEffect(dark) {
                enableEdgeToEdge(
                    statusBarStyle = SystemBarStyle.auto(Color.TRANSPARENT, Color.TRANSPARENT) { dark },
                    navigationBarStyle = SystemBarStyle.auto(Color.TRANSPARENT, Color.TRANSPARENT) { dark },
                )
                onDispose {}
            }
            PocketPamTheme(dark) {
                Surface(modifier = Modifier.fillMaxSize(), color = LocalPalette.current.bg, contentColor = LocalPalette.current.text) {
                    val s by runtime.state.collectAsStateWithLifecycle()
                    AppScreen(s, scanning, Prefs(themeMode, pauseAfterDeny, pauseAfterPassword), PairUi(pairVia, pairPrompt), actions)
                }
            }
        }
    }

    override fun dispatchTouchEvent(ev: MotionEvent): Boolean {
        val obscured = (ev.flags and (MotionEvent.FLAG_WINDOW_IS_OBSCURED or MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED)) != 0
        if (obscured) return true
        return super.dispatchTouchEvent(ev)
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleIntent(intent)
    }

    private fun handleIntent(intent: Intent?) {
        DebugHooks.invitation(intent)?.let { code ->
            DebugHooks.carrier(intent)?.let { pairVia = it }
            onScanned(code)
        }
    }

    private fun toast(text: String) = Toast.makeText(this, text, Toast.LENGTH_LONG).show()

    private fun fingerprint(title: String, subtitle: String, then: () -> Unit) {
        if (BiometricManager.from(this).canAuthenticate(BIOMETRIC_STRONG) != BiometricManager.BIOMETRIC_SUCCESS) {
            toast("A fingerprint (strong biometric) must be set up on this phone.")
            return
        }
        afterFingerprint = then
        biometric.authenticate(
            BiometricPrompt.PromptInfo.Builder()
                .setTitle(title)
                .setSubtitle(subtitle)
                .setAllowedAuthenticators(BIOMETRIC_STRONG)
                .setNegativeButtonText("Cancel")
                .build(),
        )
    }

    /** "Pair with a computer": over Bluetooth, the permission and the adapter first, asked inline (§9.3). */
    private fun startPairing() {
        if (pairVia == Carrier.WIFI) return startScan()
        when {
            !BluetoothTransport.supported(this) -> toast("This phone cannot use Bluetooth LE.")
            !BluetoothTransport.permitted(this) -> pairPrompt = PairPrompt.PERMISSION
            !BluetoothTransport.adapterOn(this) -> pairPrompt = PairPrompt.ADAPTER
            else -> startScan()
        }
    }

    private fun continuePairPrompt() {
        val prompt = pairPrompt
        pairPrompt = PairPrompt.NONE
        when (prompt) {
            PairPrompt.PERMISSION -> {
                afterBluetoothPermission = {
                    if (BluetoothTransport.permitted(this)) {
                        startPairing()
                    } else {
                        toast("Allow \u201cNearby devices\u201d for PocketPAM in the app's settings.")
                        actions.openAppSettings()
                    }
                }
                bluetoothPermission.launch(BluetoothTransport.PERMISSIONS)
            }
            PairPrompt.ADAPTER -> {
                afterBluetoothEnable = { startPairing() }
                bluetoothEnable.launch(Intent(BluetoothAdapter.ACTION_REQUEST_ENABLE))
            }
            PairPrompt.NONE -> {}
        }
    }

    private fun startScan() {
        if (ContextCompat.checkSelfPermission(this, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED) {
            scanning = true
        } else {
            cameraPermission.launch(Manifest.permission.CAMERA)
        }
    }

    private fun onScanned(text: String) {
        scanning = false
        runtime.scanned(text, pairVia) { error ->
            runOnUiThread {
                if (error != null) {
                    toast(error)
                } else {
                    fingerprint("Pair this phone", "Confirm with your fingerprint to create this phone's keys") {
                        runtime.pairingAuthenticated()
                    }
                }
            }
        }
    }

    /** Approve tapped on the prompt with [ticket]. If the fingerprint is
     *  needed first, the approval that follows it is for the same request
     *  only: if that request has gone meanwhile, nothing is signed. */
    private fun approve(ticket: Long) {
        runtime.approve(ticket) { action ->
            if (action == PhoneAction.NeedBiometric) {
                runOnUiThread {
                    fingerprint("Unlock PocketPAM", "Opens a 5-minute approval session") {
                        runtime.unlocked()
                        runtime.approve(ticket) { }
                    }
                }
            }
        }
    }

    private companion object {
        const val THEME_KEY = "theme"
        const val PAUSE_KEY = "pause_after_deny"
        const val PASSWORD_PAUSE_KEY = "pause_after_password"

        /** "Pause sudo after a Deny" starts off (ADR 0013): a Deny is sent as
         *  decision 5 unless the user switches the pause on. */
        const val PAUSE_DEFAULT = false

        /** "Pause sudo after Use password" starts off (ADR 0015): "Use password"
         *  is sent as decision 6 unless the user switches the pause on. */
        const val PASSWORD_PAUSE_DEFAULT = false
    }
}
