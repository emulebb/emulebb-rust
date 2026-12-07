package org.emulebb.android

import android.app.UiModeManager
import android.content.Context
import android.content.res.Configuration
import android.os.Build
import android.os.Environment
import android.system.Os
import org.json.JSONObject
import java.io.File
import java.io.FileNotFoundException
import java.io.RandomAccessFile
import java.security.SecureRandom

internal object ShellFiles {
    fun profile(context: Context) = File(context.filesDir, "profile")
    fun isTelevision(context: Context) =
        context.getSystemService(UiModeManager::class.java)?.currentModeType == Configuration.UI_MODE_TYPE_TELEVISION

    fun offersAllFilesAccess() = Build.VERSION.SDK_INT >= Build.VERSION_CODES.R

    fun hasProfileDatabase(context: Context) = File(profile(context), "emulebb-rust-metadata.db").isFile

    private fun storageChoice(context: Context) = File(context.filesDir, "storage-choice")

    fun usesAppManagedStorage(context: Context): Boolean {
        if (!offersAllFilesAccess()) return true
        return try {
            when (storageChoice(context).readText()) {
                "app" -> true
                "shared" -> false
                else -> error("Invalid storage choice")
            }
        } catch (_: FileNotFoundException) {
            isTelevision(context) && hasProfileDatabase(context)
        }
    }

    fun chooseStorage(context: Context, appManaged: Boolean) {
        check(!hasProfileDatabase(context)) { "Change existing profile folders in the WebUI" }
        // The service reads from another process. Publish only a complete choice.
        val staged = File.createTempFile("storage-choice-", ".tmp", context.filesDir)
        try {
            staged.writeText(if (appManaged) "app" else "shared")
            Os.rename(staged.absolutePath, storageChoice(context).absolutePath)
        } finally {
            staged.delete()
        }
    }

    fun hasRequiredStorageAccess(context: Context) =
        Build.VERSION.SDK_INT < Build.VERSION_CODES.R ||
            usesAppManagedStorage(context) || Environment.isExternalStorageManager()

    private fun payloadRoot(context: Context) = context.getExternalFilesDir(null) ?: context.filesDir

    private fun exchangeRoot(context: Context): File {
        if (usesAppManagedStorage(context)) return payloadRoot(context)
        return File(Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS), "eMuleBB")
    }

    fun defaultIncoming(context: Context) = File(exchangeRoot(context), "Incoming")
    fun defaultShared(context: Context) = File(exchangeRoot(context), "Shared")

    fun newKey(): String = ByteArray(32).also { SecureRandom().nextBytes(it) }
        .joinToString("") { "%02x".format(it.toInt() and 255) }

    /** Assets are immutable per APK version. Cross-process locking prevents partial reads. */
    fun prepareWebui(context: Context): File {
        val root = File(context.filesDir, "webui-${BuildConfig.VERSION_CODE}")
        RandomAccessFile(File(context.filesDir, "webui.lock"), "rw").use { lockFile ->
            lockFile.channel.lock().use {
                val ready = File(root, ".ready")
                if (!ready.isFile) {
                    check(root.mkdirs() || root.isDirectory) { "Cannot create WebUI directory" }
                    copyAssets(context, "webui", root)
                    check(File(root, "index.html").isFile) { "Packaged WebUI is incomplete" }
                    ready.outputStream().use { it.fd.sync() }
                }
            }
        }
        return root
    }

    private fun copyAssets(context: Context, source: String, target: File) {
        val children = context.assets.list(source) ?: error("Missing packaged WebUI")
        if (children.isEmpty()) {
            context.assets.open(source).use { input ->
                target.outputStream().use { output -> input.copyTo(output); output.fd.sync() }
            }
        } else {
            check(target.mkdirs() || target.isDirectory) { "Cannot create WebUI assets" }
            children.forEach { copyAssets(context, "$source/$it", File(target, it)) }
        }
    }

    fun readSettings(context: Context): JSONObject? = NativeBridge.call(
        "readSettings", "profile_dir" to profile(context).absolutePath
    ) as JSONObject?

    fun saveSettings(context: Context, bind: String, key: String, webui: File) {
        NativeBridge.call("writeSettings", "profile_dir" to profile(context).absolutePath,
            "bind_addr" to bind, "api_key" to key, "web_root_dir" to webui.absolutePath)
        NativeBridge.call("pruneAssets", "profile_dir" to profile(context).absolutePath,
            "current_web_root" to webui.absolutePath)
    }

    fun prepareStart(context: Context) {
        val settings = readSettings(context) ?: error("Open eMuleBB and complete setup before starting")
        val webui = prepareWebui(context)
        if (settings.optString("web_root_dir") != webui.absolutePath) {
            saveSettings(context, settings.getString("bind_addr"), settings.getString("api_key"), webui)
        }
    }

    fun start(context: Context) {
        val payload = payloadRoot(context)
        val exchange = exchangeRoot(context)
        NativeBridge.prepareStorageLookup(context)
        NativeBridge.call("start", "profile_dir" to profile(context).absolutePath,
            "transfer_root" to File(payload, "transfers").absolutePath,
            "incoming_dir" to File(exchange, "Incoming").absolutePath,
            "shared_dir" to File(exchange, "Shared").absolutePath)
    }

    fun browserUrl(address: String): String {
        val authority = when {
            address.startsWith("0.0.0.0:") -> "127.0.0.1:" + address.substringAfterLast(':')
            address.startsWith("[::]:") -> "[::1]:" + address.substringAfterLast(':')
            else -> address
        }
        return "http://$authority/"
    }
}
