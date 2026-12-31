package org.emulebb.android

import android.Manifest
import android.app.Activity
import android.app.ActivityManager
import android.app.AlertDialog
import android.app.NotificationManager
import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.Uri
import android.os.Bundle
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.Message
import android.os.Messenger
import android.os.PersistableBundle
import android.os.PowerManager
import android.provider.Settings
import android.text.InputType
import android.text.method.PasswordTransformationMethod
import android.view.View
import android.view.WindowManager
import android.view.WindowInsets
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import java.util.UUID
import java.util.concurrent.Executors

/** Bootstrap and service control only. Client operations belong to the browser WebUI. */
class MainActivity : Activity() {
    private val handler = Handler(Looper.getMainLooper())
    private val setup = Executors.newSingleThreadExecutor()
    private var remote: Messenger? = null
    private var bound = false
    private var resumed = false
    private var busy = true
    private var phase = "Stopped"
    private var address: String? = null
    private var pendingLink: String? = null
    private var pendingLinkError = ""
    private var sharingDiagnostics = false
    private var serviceStatusKnown = false
    private var confirmedStopped = false
    private var pendingStop: String? = null
    private var exitAfterStop = false
    private lateinit var phoneAddresses: PhoneAddresses
    private lateinit var wanAddress: TextView
    private var tvWebuiAddresses: TextView? = null
    private lateinit var status: TextView
    private lateinit var error: TextView
    private lateinit var networkWait: TextView
    private lateinit var permissions: TextView
    private lateinit var storagePaths: TextView
    private var grantAllFiles: Button? = null
    private var chooseAppStorage: Button? = null
    private lateinit var pending: TextView
    private lateinit var linkError: TextView
    private lateinit var discardLink: Button
    private lateinit var bind: EditText
    private lateinit var key: EditText
    private lateinit var start: Button
    private lateinit var stop: Button
    private lateinit var stopAndExit: Button
    private lateinit var save: Button
    private lateinit var regenerate: Button
    private lateinit var open: Button
    private lateinit var shareDiagnostics: Button

    private val replies = Messenger(object : Handler(Looper.getMainLooper()) {
        override fun handleMessage(message: Message) {
            if (message.what != DaemonService.STATUS || remote == null) return
            serviceStatusKnown = true
            phase = message.data.getString("phase") ?: "Starting"
            confirmedStopped = message.data.getBoolean("confirmedStopped")
            val stopError = message.data.getString("error")
            val thisStop = pendingStop
            if (thisStop != null && message.data.getString("stopRequest") == thisStop) {
                if (confirmedStopped) {
                    pendingStop = null
                    if (exitAfterStop) {
                        exitAfterStop = false
                        finishAndRemoveTask()
                        return
                    }
                } else if (stopError != null) {
                    // Keep the requested exit pending while native shutdown is still progressing.
                    // A terminal error leaves the controls available again.
                    if (message.data.getBoolean("stopFailed")) {
                        pendingStop = null
                        exitAfterStop = false
                    }
                }
            }
            val publicIp = message.data.getString("publicIpv4").takeIf { phase == "Running" }
            wanAddress.show("WAN IPv4  " + (publicIp ?: "Unknown"))
            address = message.data.getString("address")
            status.show(if (pendingStop != null) "Stopping" else phase)
            networkWait.show(if (message.data.getBoolean("waitingForNetwork")) "Waiting for a usable default network" else "")
            error.show(stopError ?: "")
            updateControls()
        }
    })

    private val connection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName, service: IBinder) {
            remote = Messenger(service)
            pendingStop?.let(::sendStop)
            queryStatus()
        }
        override fun onServiceDisconnected(name: ComponentName) {
            remote = null
            serviceStatusKnown = false
            confirmedStopped = false
            wanAddress.show("WAN IPv4  Unknown")
            phase = "Starting"
            status.text = "Service connection interrupted"
            updateControls()
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val television = ShellFiles.isTelevision(this)
        pendingStop = savedInstanceState?.getString("pendingStop")
        exitAfterStop = savedInstanceState?.getBoolean("exitAfterStop") == true
        // The setup screen deliberately shows credentials; keep them out of
        // screenshots, recent-task previews, autofill and saved instance state.
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        val panel = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            val padding = (16 * resources.displayMetrics.density).toInt()
            setPadding(padding, padding, padding, padding)
        }
        fun label(text: String, id: Int = View.NO_ID) = TextView(this).apply {
            this.text = text; this.id = id; panel.addView(this)
        }
        fun edit(label: String, id: Int) = EditText(this).apply {
            this.id = id
            hint = label
            contentDescription = label
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            isSingleLine = true
            isSaveEnabled = false
            importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
            panel.addView(this)
        }
        fun button(text: String, id: Int = View.NO_ID, action: () -> Unit) = Button(this).apply {
            this.text = text; this.id = id; setOnClickListener { action() }; panel.addView(this)
        }
        label("eMuleBB ${BuildConfig.VERSION_NAME}", R.id.app_version)
        status = label("Stopped", R.id.service_status)
        error = label("")
        networkWait = label("", R.id.network_wait_status)
        val localAddresses = label("LAN and interface addresses\nNone", R.id.local_addresses)
        if (television) tvWebuiAddresses = label("")
        wanAddress = label("WAN IPv4  Unknown", R.id.wan_address)
        phoneAddresses = PhoneAddresses(requireNotNull(getSystemService(ConnectivityManager::class.java)), handler) {
            localAddresses.show(it)
            updateTelevisionWebui()
        }
        permissions = label("")
        pending = label("", R.id.pending_link)
        linkError = label("", R.id.pending_link_error)
        discardLink = button("Discard pending link") {
            pendingLink = null
            pendingLinkError = ""
            updatePendingLink()
        }
        if (ShellFiles.offersAllFilesAccess()) {
            grantAllFiles = button("Grant all-files access", R.id.grant_all_files_access) {
                selectStorage(appManaged = false)
            }
            chooseAppStorage = button("Use app storage", R.id.use_app_storage) {
                selectStorage(appManaged = true)
            }
        }
        button("Allow notifications", R.id.allow_notifications) {
            if (Build.VERSION.SDK_INT >= 33) {
                requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 1)
            } else {
                launchSettings(Intent(Settings.ACTION_APP_NOTIFICATION_SETTINGS).putExtra(Settings.EXTRA_APP_PACKAGE, packageName))
            }
        }
        button("Allow local network", R.id.allow_local_network) {
            if (Build.VERSION.SDK_INT >= 37) requestPermissions(arrayOf(DaemonService.LOCAL_NETWORK), 2)
        }.isEnabled = Build.VERSION.SDK_INT >= 37
        button("Allow continuous background operation", R.id.allow_continuous_background) {
            launchSettings(Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS, Uri.parse("package:$packageName")))
        }
        button("App battery settings", R.id.app_battery_settings) {
            launchSettings(Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:$packageName")))
        }
        label("REST bind address")
        bind = edit("REST bind address", R.id.bind_addr).apply { setText("0.0.0.0:20017") }
        label("API key")
        key = edit("API key", R.id.api_key)
        if (television) {
            key.transformationMethod = PasswordTransformationMethod.getInstance()
            button("Show API key") {
                if (!busy && key.text.isNotEmpty()) {
                    val dialog = AlertDialog.Builder(this).setTitle("API key")
                        .setMessage(key.text.toString()).setPositiveButton("Close", null).create()
                    dialog.window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
                    dialog.show()
                }
            }
        }
        button("Copy API key", R.id.copy_api_key) {
            val clip = ClipData.newPlainText("eMuleBB API key", key.text.toString())
            clip.description.extras = PersistableBundle().apply { putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true) }
            requireNotNull(getSystemService(ClipboardManager::class.java)).setPrimaryClip(clip)
            Toast.makeText(this, "API key copied", Toast.LENGTH_SHORT).show()
        }
        regenerate = button("Regenerate API key") { key.setText(ShellFiles.newKey()) }
        save = button("Save settings", R.id.save_settings) { saveSettings(false) }
        label("Starting enables eD2K and Kad. New profiles connect to known peers and share Incoming files automatically.")
        label("Import lists in Servers or Kad in the WebUI. Automatic list downloads are off by default. Public STUN address checks are also off by default.")
        label("Enable either in WebUI Settings and restart. Providers see your IP address and STUN servers see your UDP port. VPN Guard checks are separate.")
        storagePaths = label("", R.id.storage_paths)
        start = button("Start", R.id.start_service) { saveSettings(true) }
        stop = button("Stop daemon", R.id.stop_service) { requestStop(exit = false) }
        stopAndExit = button("Stop daemon & exit app", R.id.stop_service_and_exit) { requestStop(exit = true) }
        if (television) {
            panel.removeView(start)
            panel.removeView(stop)
            panel.addView(start, 2)
            panel.addView(stop, 3)
            grantAllFiles?.let {
                panel.removeView(it)
                panel.addView(it, 4)
            }
            chooseAppStorage?.let {
                panel.removeView(it)
                panel.addView(it, 5)
            }
        }
        open = button("Open WebUI", R.id.open_webui) {
            address?.let { endpoint ->
                try {
                    val uri = Uri.parse(ShellFiles.browserUrl(endpoint)).buildUpon().apply {
                        pendingLink?.let { link ->
                            path("/downloads")
                            encodedFragment("ed2k=" + Uri.encode(link))
                        }
                    }.build()
                    startActivity(Intent(Intent.ACTION_VIEW, uri))
                    pendingLink = null
                    updatePendingLink()
                }
                catch (_: android.content.ActivityNotFoundException) { error.text = "Install a browser to open the WebUI" }
            }
        }
        label("The ZIP includes the app version, service state, Android version, device make and model, and supported processor types. Recent app and daemon events can include slow delivery timings and deferred cleanup counts. Choose who receives it.")
        shareDiagnostics = button("Share diagnostics", R.id.share_diagnostics) { shareDiagnosticReport() }
        label(if (television) "Enter the API key when the WebUI asks you to sign in."
            else "Client settings, sharing, transfers and diagnostics are available in the WebUI. Copy the API key into its sign-in screen.")
        label("Continuous operation uses battery and network traffic. Notifications and battery exemption are recommended.")
        val scroll = ScrollView(this).apply { addView(panel) }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            window.setDecorFitsSystemWindows(false)
            scroll.setOnApplyWindowInsetsListener { view, insets ->
                val bars = insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout() or WindowInsets.Type.ime())
                view.setPadding(bars.left, bars.top, bars.right, bars.bottom)
                insets
            }
        }
        setContentView(scroll)
        scroll.requestApplyInsets()
        if (savedInstanceState != null) {
            pendingLink = savedInstanceState.getString("pending-link")
            pendingLinkError = savedInstanceState.getString("pending-link-error") ?: ""
            updatePendingLink()
        } else acceptLink(intent)
        updateControls()
        setup.execute {
            try {
                var settings = ShellFiles.readSettings(this)
                if (settings == null) {
                    ShellFiles.saveSettings(this, "0.0.0.0:20017", ShellFiles.newKey(), ShellFiles.prepareWebui(this))
                    settings = ShellFiles.readSettings(this)
                }
                val loaded = requireNotNull(settings)
                handler.post {
                    if (!isDestroyed) {
                        bind.setText(loaded.getString("bind_addr"))
                        key.setText(loaded.getString("api_key"))
                        busy = false
                        updateControls()
                    }
                }
            } catch (failure: Exception) {
                handler.post {
                    if (!isDestroyed) {
                        busy = false
                        error.text = failure.message ?: "Cannot load bootstrap settings"
                        updateControls()
                    }
                }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        acceptLink(intent)
    }

    override fun onSaveInstanceState(outState: Bundle) {
        outState.putString("pending-link", pendingLink)
        outState.putString("pending-link-error", pendingLinkError)
        outState.putString("pendingStop", pendingStop)
        outState.putBoolean("exitAfterStop", exitAfterStop)
        super.onSaveInstanceState(outState)
    }

    private fun acceptLink(intent: Intent?) {
        if (intent?.action == Intent.ACTION_VIEW) {
            pendingLink = null
            pendingLinkError = ""
            try {
                val raw = requireNotNull(intent.dataString)
                // JNI validates the scalar limit; bound UTF-16 transport size before encoding.
                require(raw.length <= 2 * 2048)
                pendingLink = NativeBridge.call("validateLink", "link" to raw) as String
            } catch (_: Exception) { pendingLinkError = "Unsupported or malformed eD2K file link" }
        }
        updatePendingLink()
    }

    private fun updatePendingLink() {
        pending.show(pendingLink?.let { "Pending link: $it\nStart the service, then Open WebUI to review and add this file." } ?: "")
        linkError.show(pendingLinkError)
        discardLink.visibility = if (pendingLink != null || pendingLinkError.isNotEmpty()) View.VISIBLE else View.GONE
    }

    private fun TextView.show(value: String) {
        // Avoid recurring accessibility changes while the service state is unchanged.
        if (text.toString() != value) text = value
    }

    private fun launchSettings(intent: Intent) {
        try { startActivity(intent) }
        catch (_: android.content.ActivityNotFoundException) { error.text = "This device does not expose the requested permission settings" }
    }

    private fun shareDiagnosticReport() {
        if (sharingDiagnostics) return
        sharingDiagnostics = true
        shareDiagnostics.isEnabled = false
        val phaseAtRequest = phase
        setup.execute {
            try {
                val uri = DiagnosticsSharing.prepare(this, phaseAtRequest)
                handler.post {
                    if (!isDestroyed) {
                        sharingDiagnostics = false
                        shareDiagnostics.isEnabled = true
                        if (resumed) {
                            val send = Intent(Intent.ACTION_SEND).apply {
                                type = "application/zip"
                                putExtra(Intent.EXTRA_STREAM, uri)
                                clipData = ClipData.newUri(contentResolver, "eMuleBB diagnostics", uri)
                                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                            }
                            try { startActivity(Intent.createChooser(send, "Share eMuleBB diagnostics")) }
                            catch (_: android.content.ActivityNotFoundException) { error.show("No application can receive this diagnostic report") }
                        } else error.show("Return to the app and share diagnostics again")
                    }
                }
            } catch (failure: Exception) {
                handler.post {
                    if (!isDestroyed) {
                        sharingDiagnostics = false
                        shareDiagnostics.isEnabled = true
                        error.show("Cannot prepare diagnostics (${failure.javaClass.simpleName})")
                    }
                }
            }
        }
    }

    private fun selectStorage(appManaged: Boolean) {
        try {
            if (!ShellFiles.hasProfileDatabase(this)) ShellFiles.chooseStorage(this, appManaged)
            if (!appManaged && !ShellFiles.hasRequiredStorageAccess(this)) {
                launchSettings(Intent(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION, Uri.parse("package:$packageName")))
            }
        } catch (_: Exception) {
            error.show("Cannot save storage choice")
        }
        updateControls()
    }

    private fun saveSettings(andStart: Boolean) {
        if (busy || !serviceStatusKnown || !confirmedStopped || pendingStop != null) return
        if (andStart && !ShellFiles.hasRequiredStorageAccess(this)) {
            error.text = if (ShellFiles.hasProfileDatabase(this)) "Restore all-files access before starting"
                else "Grant all-files access or choose Use app storage before starting"
            return
        }
        if (andStart && Build.VERSION.SDK_INT >= 37 && checkSelfPermission(DaemonService.LOCAL_NETWORK) != PackageManager.PERMISSION_GRANTED) {
            error.text = "Allow local-network access before starting"
            return
        }
        val bindValue = bind.text.toString().trim()
        val keyValue = key.text.toString()
        busy = true
        error.text = ""
        updateControls()
        setup.execute {
            try {
                ShellFiles.saveSettings(this, bindValue, keyValue, ShellFiles.prepareWebui(this))
                if (andStart && !ShellFiles.hasProfileDatabase(this)) {
                    ShellFiles.chooseStorage(this, ShellFiles.usesAppManagedStorage(this))
                }
                handler.post {
                    if (!isDestroyed) {
                        busy = false
                        if (andStart && resumed && pendingStop == null) {
                            try {
                                startForegroundService(Intent(this, DaemonService::class.java).setAction(DaemonService.START))
                                confirmedStopped = false
                                phase = "Starting"
                                status.text = phase
                            } catch (failure: Exception) { error.text = failure.message ?: "Cannot start service" }
                        } else if (andStart) error.text = "Return to the app and press Start"
                        updateControls()
                    }
                }
            } catch (failure: Exception) {
                handler.post { if (!isDestroyed) { busy = false; error.text = failure.message; updateControls() } }
            }
        }
    }

    private fun requestStop(exit: Boolean) {
        if (!serviceStatusKnown || pendingStop != null || (busy && confirmedStopped)) return
        val request = UUID.randomUUID().toString()
        pendingStop = request
        exitAfterStop = exit
        status.show("Stopping")
        updateControls()
        sendStop(request)
    }

    private fun sendStop(request: String) {
        try {
            checkNotNull(startService(Intent(this, DaemonService::class.java)
                .setAction(DaemonService.STOP).putExtra(DaemonService.STOP_REQUEST, request)))
        } catch (_: Exception) {
            pendingStop = null
            exitAfterStop = false
            status.show(phase)
            error.show("Cannot send the stop request")
            updateControls()
        }
    }

    private fun updateControls() {
        val stopped = serviceStatusKnown && confirmedStopped && pendingStop == null
        bind.isEnabled = !busy && stopped
        key.isEnabled = !busy && stopped
        regenerate.isEnabled = !busy && stopped
        save.isEnabled = !busy && stopped
        start.isEnabled = !busy && stopped
        stop.isEnabled = serviceStatusKnown && pendingStop == null && !confirmedStopped
        stopAndExit.isEnabled = serviceStatusKnown && pendingStop == null && (!busy || !confirmedStopped)
        open.isEnabled = pendingStop == null && phase == "Running" && address != null
        updateStorageControls(stopped)
        updateTelevisionWebui()
    }

    private fun updateStorageControls(stopped: Boolean) {
        val initialized = ShellFiles.hasProfileDatabase(this)
        val appManaged = ShellFiles.usesAppManagedStorage(this)
        grantAllFiles?.apply {
            visibility = if (!initialized || !appManaged) View.VISIBLE else View.GONE
            isEnabled = !busy && stopped && (appManaged || !ShellFiles.hasRequiredStorageAccess(this@MainActivity))
        }
        chooseAppStorage?.apply {
            visibility = if (initialized) View.GONE else View.VISIBLE
            isEnabled = !busy && stopped && !appManaged
        }
        val mode = if (appManaged) "App storage" else "Shared storage"
        storagePaths.show(if (initialized) "Storage: $mode. See current folders in WebUI Settings and Sharing."
            else "Storage: $mode\nNew-profile Incoming: ${ShellFiles.defaultIncoming(this)}\nAdditional sharing: ${ShellFiles.defaultShared(this)}\nIncomplete files stay in app storage.")
    }

    private fun updateTelevisionWebui() {
        val label = tvWebuiAddresses ?: return
        val endpoint = address.takeIf { pendingStop == null && phase == "Running" }
        if (endpoint == null) {
            label.show("")
            return
        }
        val host = endpoint.substringBeforeLast(':')
        val port = endpoint.substringAfterLast(':')
        val lan = phoneAddresses.localHosts()
        val hosts = when (host) {
            "0.0.0.0" -> lan
            in lan -> listOf(host)
            else -> emptyList()
        }
        label.show(if (hosts.isEmpty()) "WebUI is running. No LAN address is available for its current bind address."
            else hosts.joinToString("\n", prefix = "Open WebUI on another device\n") { "http://$it:$port/" })
    }

    private fun queryStatus() {
        try { remote?.send(Message.obtain(null, DaemonService.STATUS).apply { replyTo = replies }) }
        catch (_: android.os.RemoteException) { remote = null }
    }
    private val poll = object : Runnable {
        override fun run() {
            queryStatus()
            val notifications = requireNotNull(getSystemService(NotificationManager::class.java)).areNotificationsEnabled()
            val exemption = requireNotNull(getSystemService(PowerManager::class.java)).isIgnoringBatteryOptimizations(packageName)
            val local = Build.VERSION.SDK_INT < 37 || checkSelfPermission(DaemonService.LOCAL_NETWORK) == PackageManager.PERMISSION_GRANTED
            val restricted = requireNotNull(getSystemService(ActivityManager::class.java)).isBackgroundRestricted
            val files = when {
                ShellFiles.usesAppManagedStorage(this@MainActivity) -> "app-managed"
                ShellFiles.hasRequiredStorageAccess(this@MainActivity) -> "allowed"
                else -> "required"
            }
            permissions.show("Files: $files; local network: ${if (local) "allowed" else "required"}; notifications: ${if (notifications) "allowed" else "disabled"}; battery exemption: ${if (exemption) "allowed" else "disabled"}; background restriction: ${if (restricted) "enabled" else "disabled"}")
            handler.postDelayed(this, 1_000)
        }
    }

    override fun onStart() {
        super.onStart()
        bound = bindService(Intent(this, DaemonService::class.java), connection, Context.BIND_AUTO_CREATE)
    }
    override fun onResume() {
        super.onResume()
        resumed = true
        phoneAddresses.start()
        handler.post(poll)
    }

    override fun onPause() {
        resumed = false
        phoneAddresses.stop()
        handler.removeCallbacks(poll)
        super.onPause()
    }
    override fun onStop() {
        if (bound) { unbindService(connection); bound = false; remote = null }
        serviceStatusKnown = false
        confirmedStopped = false
        updateControls()
        super.onStop()
    }
    override fun onDestroy() { handler.removeCallbacksAndMessages(null); setup.shutdown(); super.onDestroy() }
}
