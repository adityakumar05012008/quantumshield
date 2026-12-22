package app.quantumshield.desktop

import android.content.Intent
import android.os.Bundle
import android.view.View
import android.view.ViewGroup
import android.webkit.WebView
import androidx.activity.enableEdgeToEdge
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import app.tauri.AppPlugin
import app.tauri.barcodescanner.BarcodeScannerPlugin
import app.tauri.plugin.PluginManager

class MainActivity : TauriActivity() {
  private var page: WebView? = null

  override fun onCreate(savedInstanceState: Bundle?) {
    enableEdgeToEdge()
    Background.attach(this)
    super.onCreate(savedInstanceState)
    if (windows++ > 0) newPlugins()
    Background.opened(intent)
    // Android 15+ draws apps behind the status bar, the navigation bar and the keyboard. Keep the
    // page clear of them by padding its container by their size, so nothing sits underneath and
    // a text field stays visible above the keyboard.
    val content = findViewById<View>(android.R.id.content)
    ViewCompat.setOnApplyWindowInsetsListener(content) { view, insets ->
      val bars = insets.getInsets(
        WindowInsetsCompat.Type.systemBars() or
          WindowInsetsCompat.Type.displayCutout() or
          WindowInsetsCompat.Type.ime()
      )
      view.setPadding(bars.left, bars.top, bars.right, bars.bottom)
      WindowInsetsCompat.CONSUMED
    }
  }

  override fun onWebViewCreate(webView: WebView) {
    super.onWebViewCreate(webView)
    page = webView
  }

  /** The app can outlive its window ([Background]). Unless destroyed, the page would too, unseen. */
  override fun onDestroy() {
    super.onDestroy()
    page?.let {
      (it.parent as? ViewGroup)?.removeView(it)
      it.destroy()
    }
    page = null
  }

  override fun onNewIntent(intent: Intent) {
    super.onNewIntent(intent)
    Background.opened(intent)
  }

  /**
   * Tauri makes its plugins once, for the app's first window, and they keep acting on that one. The
   * app can outlive it: a window swiped away while the app stays reachable is replaced by a new one
   * when the app is opened again. So a later window brings its own copies of the plugins that act on
   * a window (Back and quitting, the camera, the file picker). They load with its web view.
   */
  private fun newPlugins() {
    PluginManager.load(null, "app", AppPlugin(this), "null")
    PluginManager.load(null, "barcode-scanner", BarcodeScannerPlugin(this), "null")
    PluginManager.load(null, "qs-android", QuantumShieldPlugin(this), "null")
  }

  companion object {
    /** Windows made since the process started. */
    private var windows = 0
  }
}
