package app.quantumshield.desktop

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.media.MediaScannerConnection
import android.net.Uri
import android.net.wifi.WifiManager
import android.provider.OpenableColumns
import android.webkit.WebView
import androidx.activity.result.ActivityResult
import app.tauri.annotation.ActivityCallback
import app.tauri.annotation.Command
import app.tauri.annotation.InvokeArg
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Invoke
import app.tauri.plugin.JSArray
import app.tauri.plugin.JSObject
import app.tauri.plugin.Plugin
import java.io.File
import java.io.IOException
import java.util.UUID

@InvokeArg
class MulticastArgs {
  var on: Boolean = false
}

@InvokeArg
class ScanArgs {
  var paths: Array<String> = arrayOf()
}

/**
 * Android services the Rust side calls (src-tauri/src/android.rs); the web view never calls this
 * plugin directly.
 *
 * - pickFiles: the system document picker. Android gives apps content links, not paths, so each
 *   chosen file is copied into the app's private storage (files/outgoing/<random>/) and the copies'
 *   paths are returned. Copies are kept for [KEEP_DAYS] days, so an interrupted transfer can resume,
 *   then removed when the app starts.
 * - multicast: a Wi-Fi multicast lock, held while the service runs, so other devices'
 *   announcements arrive.
 * - scanFiles: adds received files to Android's media index. They are verified in a hidden
 *   folder and then moved into Download/QuantumShield, and Android does not index moved files on
 *   its own: without this, the file picker, Files' Downloads view and gallery apps do not list them.
 */
@TauriPlugin
class QuantumShieldPlugin(private val activity: Activity) : Plugin(activity) {
  private var lock: WifiManager.MulticastLock? = null

  private val outgoing: File
    get() = File(activity.filesDir, "outgoing")

  override fun load(webView: WebView) {
    super.load(webView)
    Thread { removeOldCopies() }.start()
  }

  @Command
  fun multicast(invoke: Invoke) {
    val args = invoke.parseArgs(MulticastArgs::class.java)
    try {
      if (args.on) {
        if (lock == null) {
          val wifi = activity.applicationContext.getSystemService(Context.WIFI_SERVICE) as WifiManager
          lock = wifi.createMulticastLock("QuantumShield discovery").apply {
            setReferenceCounted(false)
            acquire()
          }
        }
      } else {
        lock?.let { if (it.isHeld) it.release() }
        lock = null
      }
      invoke.resolve()
    } catch (e: Exception) {
      invoke.reject("The Wi-Fi multicast lock failed: ${e.message}")
    }
  }

  @Command
  fun scanFiles(invoke: Invoke) {
    val args = invoke.parseArgs(ScanArgs::class.java)
    if (args.paths.isNotEmpty()) {
      MediaScannerConnection.scanFile(activity.applicationContext, args.paths, null, null)
    }
    invoke.resolve()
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
