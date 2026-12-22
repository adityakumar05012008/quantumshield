package app.quantumshield.desktop

import android.Manifest
import android.app.Activity
import android.app.NotificationManager
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.PowerManager
import android.provider.OpenableColumns
import android.webkit.WebView
import androidx.activity.result.ActivityResult
import app.tauri.annotation.ActivityCallback
import app.tauri.annotation.Command
import app.tauri.annotation.InvokeArg
import app.tauri.annotation.Permission
import app.tauri.annotation.PermissionCallback
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Channel
import app.tauri.plugin.Invoke
import app.tauri.plugin.JSArray
import app.tauri.plugin.JSObject
import app.tauri.plugin.Plugin
import java.io.File
import java.io.IOException
import java.util.UUID

@InvokeArg
class ListenArgs {
  lateinit var events: Channel
}

private const val NOTIFICATIONS = "notifications"

/**
 * Android services the Rust side calls (src-tauri/src/android.rs); the web view never calls this
 * plugin directly. These need the app's window; [Background] has the ones that work without it.
 *
 * - pickFiles: the system document picker. Android gives apps content links, not paths, so each
 *   chosen file is copied into the app's private storage (files/outgoing/<random>/) and the copies'
 *   paths are returned. Copies are kept for [KEEP_DAYS] days, so an interrupted transfer can resume,
 *   then removed when the app starts.
 * - listen: where [Background] sends its events.
 * - reach, askNotifications: what staying reachable in the background depends on, the second after
 *   asking for the notification permission.
 */
@TauriPlugin(permissions = [Permission(strings = [Manifest.permission.POST_NOTIFICATIONS], alias = NOTIFICATIONS)])
class QuantumShieldPlugin(private val activity: Activity) : Plugin(activity) {
  private val outgoing: File
    get() = File(activity.filesDir, "outgoing")

  override fun load(webView: WebView) {
    super.load(webView)
    Thread { removeOldCopies() }.start()
  }

  @Command
  fun listen(invoke: Invoke) {
    Background.listen(invoke.parseArgs(ListenArgs::class.java).events)
    invoke.resolve()
  }

  @Command
  fun reach(invoke: Invoke) {
    invoke.resolve(JSObject().apply {
      put("notifications", activity.getSystemService(NotificationManager::class.java).areNotificationsEnabled())
      put(
        "unrestricted",
        activity.getSystemService(PowerManager::class.java).isIgnoringBatteryOptimizations(activity.packageName),
      )
    })
  }

  @Command
  fun askNotifications(invoke: Invoke) {
    val on = activity.getSystemService(NotificationManager::class.java).areNotificationsEnabled()
    if (!on && Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
      requestPermissionForAlias(NOTIFICATIONS, invoke, "asked")
    } else {
      reach(invoke)
    }
  }

  @PermissionCallback
  fun asked(invoke: Invoke) {
    Background.showStatus()
    reach(invoke)
  }

  @Command
  fun pickFiles(invoke: Invoke) {
    val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
      addCategory(Intent.CATEGORY_OPENABLE)
      type = "*/*"
      putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true)
    }
    startActivityForResult(invoke, intent, "picked")
  }

  @ActivityCallback
  private fun picked(invoke: Invoke, result: ActivityResult) {
    val data = result.data
    val uris = mutableListOf<Uri>()
    if (result.resultCode == Activity.RESULT_OK && data != null) {
      val clip = data.clipData
      if (clip != null) {
        for (i in 0 until clip.itemCount) uris.add(clip.getItemAt(i).uri)
      } else {
        data.data?.let { uris.add(it) }
      }
    }
    if (uris.isEmpty()) {
      invoke.resolve(JSObject().apply { put("paths", JSArray()) })
      return
    }
    // Copying can take a while for large files: off the main thread.
    Thread {
      val dir = File(outgoing, UUID.randomUUID().toString())
      try {
        if (!dir.mkdirs()) throw IOException("could not create a folder for the copies")
        val paths = JSArray()
        val used = HashSet<String>()
        for (uri in uris) {
          val name = uniqueName(safeName(displayName(uri)), used)
          val target = File(dir, name)
          val input = activity.contentResolver.openInputStream(uri) ?: throw IOException("could not open $name")
          input.use { src -> target.outputStream().use { dst -> src.copyTo(dst, 1 shl 16) } }
          paths.put(target.absolutePath)
        }
        invoke.resolve(JSObject().apply { put("paths", paths) })
      } catch (e: Exception) {
        dir.deleteRecursively()
        invoke.reject("Could not read the chosen files: ${e.message}")
      }
    }.start()
  }

  /** The file's name as the provider reports it, or "file". */
  private fun displayName(uri: Uri): String {
    activity.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
      if (c.moveToFirst()) {
        val i = c.getColumnIndex(OpenableColumns.DISPLAY_NAME)
        if (i >= 0) c.getString(i)?.let { if (it.isNotBlank()) return it }
      }
    }
    return uri.lastPathSegment?.substringAfterLast('/')?.takeIf { it.isNotBlank() } ?: "file"
  }

  /** A plain file name: no folders, no control characters, not hidden, at most 200 characters. */
  private fun safeName(name: String): String {
    val cleaned = name.filter { it >= ' ' && it != '/' && it != '\\' }.trim().trimStart('.')
    return cleaned.take(200).ifBlank { "file" }
  }

  /** "name.ext", then "name (2).ext", and so on, for files chosen with the same name. */
  private fun uniqueName(name: String, used: MutableSet<String>): String {
    var candidate = name
    var n = 2
    val dot = name.lastIndexOf('.').takeIf { it > 0 } ?: name.length
    while (!used.add(candidate.lowercase())) {
      candidate = name.substring(0, dot) + " ($n)" + name.substring(dot)
      n++
    }
    return candidate
  }

  private fun removeOldCopies() {
    val cutoff = System.currentTimeMillis() - KEEP_DAYS * 24L * 3600L * 1000L
    outgoing.listFiles()?.forEach { if (it.lastModified() < cutoff) it.deleteRecursively() }
  }

  companion object {
    const val KEEP_DAYS = 7
  }
}
