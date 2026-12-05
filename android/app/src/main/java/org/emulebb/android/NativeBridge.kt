package org.emulebb.android

import android.content.Context
import android.os.Build
import android.os.Environment
import android.os.storage.StorageManager
import org.json.JSONObject
import java.io.File
import java.util.UUID

/** Private, in-process JNI protocol. Never expose it through an Android component. */
internal object NativeBridge {
    @Volatile private var appContext: Context? = null
    private val loadFailure = try {
        System.loadLibrary("emulebb_android")
        null
    } catch (_: LinkageError) { "Cannot load the packaged native daemon" }
    private external fun request(payload: String): String
    fun isAvailable(): Boolean = loadFailure == null

    fun prepareStorageLookup(context: Context) {
        appContext = context.applicationContext
    }

    // Called by the native filesystem worker via JNI.
    @Suppress("unused")
    private fun storagePool(path: String): String? = runCatching {
        val context = appContext ?: return@runCatching null
        val storage = context.getSystemService(StorageManager::class.java) ?: return@runCatching null
        val file = File(path).canonicalFile
        if (file.toPath().startsWith(context.filesDir.canonicalFile.toPath())) {
            return@runCatching storage.getUuidForPath(file).toString()
        }
        val volume = storage.getStorageVolume(file) ?: return@runCatching null
        if (!volume.isEmulated || volume.state != Environment.MEDIA_MOUNTED) return@runCatching null
        val internal = volume.isPrimary && !volume.isRemovable
        val identity = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            volume.storageUuid
        } else {
            volume.uuid?.let(UUID::fromString) ?: StorageManager.UUID_DEFAULT.takeIf { internal }
        }
        identity?.takeIf { it != StorageManager.UUID_DEFAULT || internal }?.toString()
    }.getOrNull()


    fun call(op: String, vararg fields: Pair<String, Any>): Any? {
        check(loadFailure == null) { requireNotNull(loadFailure) }
        val input = JSONObject().put("op", op)
        fields.forEach { input.put(it.first, it.second) }
        val output = JSONObject(request(input.toString()))
        check(output.getBoolean("ok")) { output.optString("error", "Native operation failed") }
        return output.opt("data").takeUnless { it === JSONObject.NULL }
    }
}
