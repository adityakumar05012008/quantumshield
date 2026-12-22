package app.quantumshield.desktop

import android.app.AlarmManager
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.graphics.drawable.Icon
import android.media.MediaScannerConnection
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.wifi.WifiManager
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.PowerManager
import android.os.SystemClock
import android.util.Log
import androidx.lifecycle.DefaultLifecycleObserver
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.ProcessLifecycleOwner
import app.tauri.plugin.Channel
import app.tauri.plugin.JSObject
import org.json.JSONObject

/**
 * What the app needs from Android when its window is not in front, or gone: the user can swipe it
 * away from the recent apps while [BackgroundService] keeps the process, and so the Rust side,
 * running. Plugin commands need a window. Rust calls [command] instead (src-tauri/src/android.rs) and
 * hears back through [rust]. What to say, and when, is decided there (alerts.rs).
 *
 * Everything here runs on the main thread.
 */
object Background {
  private const val TAG = "QuantumShield"
  private const val STATUS = "status"
  private const val ALERTS = "alerts"
  private const val ALERT_ID = 2

  /** In the intent of an alert about files. */
  private const val FILES = "files"

  /** How long each call to stay awake lasts. Rust repeats it while something is moving. */
  private const val BUSY_MS = 30_000L

  /** A sleeping phone wakes this often to look for the user's other devices ... */
  private const val WAKE_EVERY_MS = 15 * 60_000L

  /** ... for this long, as when it joins a network. All of them announce themselves every 3 seconds. */
  private const val LOOK_MS = 15_000L

  /** Other devices' announcements still arrive this long after the user left the app. */
  private const val LINGER_MS = 60_000L

  private lateinit var app: Context
  private val main = Handler(Looper.getMainLooper())

  /** Told when the app is "shown" or "hidden", opened to see "files", and to "lock". */
  private var rust: Channel? = null

  /** The app is unlocked: devices can connect to it. */
  private var unlocked = false

  /** The user chose to stay reachable after leaving the app. */
  private var stay = false

  /** The app is on the screen. */
  private var visible = false

  /** [BackgroundService] runs, or has been asked to start. */
  var serving = false
    private set

  var service: BackgroundService? = null

  private val notifications by lazy { app.getSystemService(NotificationManager::class.java) }
  private val alarms by lazy { app.getSystemService(AlarmManager::class.java) }
  private val networks by lazy { app.getSystemService(ConnectivityManager::class.java) }
  private val multicast by lazy {
    app.getSystemService(WifiManager::class.java).createMulticastLock("QuantumShield discovery").apply {
      setReferenceCounted(false)
    }
  }
  private val cpu by lazy {
    app.getSystemService(PowerManager::class.java)
      .newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "QuantumShield:background")
      .apply { setReferenceCounted(false) }
  }

  /** Until when to hear other devices' announcements out of sight, in uptime. */
  private var listenUntil = 0L
  private val rested = Runnable { update() }

  /** The phone joined a network, or got another address there: the user's devices can find it now. */
  private val joined = object : ConnectivityManager.NetworkCallback() {
    override fun onLinkPropertiesChanged(network: Network, properties: LinkProperties) = stayAwake(LOOK_MS)
  }

  private val wakeUp by lazy {
    PendingIntent.getBroadcast(app, 0, Intent(app, WakeUp::class.java), PendingIntent.FLAG_IMMUTABLE)
  }

  /** Opens the app as its icon does; with [files], where the transfers are. */
  private fun open(files: Boolean): PendingIntent {
    val intent = app.packageManager.getLaunchIntentForPackage(app.packageName) ?: Intent(app, MainActivity::class.java)
    return PendingIntent.getActivity(
      app,
      if (files) 1 else 0,
      intent.putExtra(FILES, files),
      PendingIntent.FLAG_IMMUTABLE,
    )
  }

  /** The app was opened with [intent]. */
  fun opened(intent: Intent) {
    if (intent.getBooleanExtra(FILES, false)) tell("files")
  }

  /** Called when a window or the service starts. Only the first call in the process does anything. */
  fun attach(context: Context) {
    if (::app.isInitialized) return
    app = context.applicationContext
    notifications.createNotificationChannels(
      listOf(
        NotificationChannel(STATUS, "Running in the background", NotificationManager.IMPORTANCE_LOW).apply {
          description = "Shown while your devices can reach this phone."
          setShowBadge(false)
        },
        NotificationChannel(ALERTS, "Files and requests", NotificationManager.IMPORTANCE_DEFAULT).apply {
          description = "Files that arrived, and what needs your answer."
        },
      )
    )
    ProcessLifecycleOwner.get().lifecycle.addObserver(object : DefaultLifecycleObserver {
      override fun onStart(owner: LifecycleOwner) = show(true)

      override fun onStop(owner: LifecycleOwner) = show(false)
    })
  }

  fun listen(channel: Channel) {
    rust = channel
    tell(if (visible) "shown" else "hidden")
  }

  private fun tell(event: String) {
    rust?.send(JSObject().apply { put("event", event) })
  }

  private fun show(on: Boolean) {
    visible = on
    if (on) {
      // The app itself shows what the alerts were about.
      notifications.activeNotifications.filter { it.id == ALERT_ID }.forEach { notifications.cancel(it.tag, it.id) }
      showStatus()
    } else {
      listen(LINGER_MS)
    }
    tell(if (on) "shown" else "hidden")
    update()
  }

  /** From Rust: JSON with the name of what to do under "do". */
  @Suppress("unused")
  fun command(json: String) {
    try {
      val c = JSONObject(json)
      when (val what = c.getString("do")) {
        "run" -> {
          unlocked = c.getBoolean("unlocked")
          stay = c.getBoolean("stay")
          update()
        }
        "busy" -> stayAwake(BUSY_MS)
        "alert" ->
          alert(c.getString("tag"), c.getString("title"), c.getString("text"), c.getBoolean("again"), c.getBoolean("files"))
        "clear" -> notifications.cancel(c.getString("tag"), ALERT_ID)
        // Received files are verified in a hidden folder and then moved into Download/QuantumShield.
        // Android does not index moved files by itself: without this, the file picker, Files'
        // Downloads view and gallery apps do not list them.
        "scan" -> {
          val paths = c.getJSONArray("paths")
          MediaScannerConnection.scanFile(app, Array(paths.length()) { paths.getString(it) }, null, null)
        }
        else -> Log.w(TAG, "Unknown command: $what")
      }
    } catch (e: Exception) {
      Log.w(TAG, "Background command failed", e)
    }
  }

  /** Brings the service and the locks in line with the state above. */
  private fun update() {
    // Wi-Fi drops multicast, and with it other devices' announcements, unless an app holds this lock.
    // Each announcement then wakes the phone, so out of sight it is held only now and then. A device
    // that has something to send does not wait for that: it tries this phone's last address.
    if (unlocked && (visible || SystemClock.uptimeMillis() < listenUntil)) {
      multicast.acquire()
    } else if (multicast.isHeld) {
      multicast.release()
    }
    val serve = unlocked && stay
    if (serve == serving) return
    if (serve) {
      try {
        app.startForegroundService(Intent(app, BackgroundService::class.java))
        val internet = NetworkRequest.Builder().addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET).build()
        networks.registerNetworkCallback(internet, joined, main)
        serving = true
        nextWakeUp()
      } catch (e: Exception) {
        // Android allows this only while the app is on the screen: it is tried again when it is back.
        Log.w(TAG, "The background service could not start", e)
      }
    } else {
      serving = false
      alarms.cancel(wakeUp)
      networks.unregisterNetworkCallback(joined)
      if (cpu.isHeld) cpu.release()
      // Not stopService: before the service has shown its notification, that would crash the app.
      service?.finish()
    }
  }

  /** Keeps the phone from sleeping for [ms] from now, if the user chose to stay reachable. */
  private fun stayAwake(ms: Long) {
    if (!serving) return
    listen(ms)
    cpu.acquire(listenUntil - SystemClock.uptimeMillis())
    update()
  }

  private fun listen(ms: Long) {
    listenUntil = maxOf(listenUntil, SystemClock.uptimeMillis() + ms)
    main.removeCallbacks(rested)
    main.postAtTime(rested, listenUntil)
  }

  private fun nextWakeUp() {
    alarms.setAndAllowWhileIdle(
      AlarmManager.ELAPSED_REALTIME_WAKEUP,
      SystemClock.elapsedRealtime() + WAKE_EVERY_MS,
      wakeUp,
    )
  }

  /** The alarm. The Rust side's timers, which stood still while the phone slept, run on. */
  fun wokenUp() {
    if (serving) {
      stayAwake(LOOK_MS)
      nextWakeUp()
    } else {
      stopped()
    }
  }

  /** Lock, chosen in the notification. */
  fun lock() {
    if (rust != null) tell("lock") else service?.finish()
  }

  /** Android ended the process while it was reachable, and the unlocked keys with it: say so. */
  fun stopped() {
    alarms.cancel(wakeUp)
    alert(
      "stopped",
      "QuantumShield was stopped",
      "Android stopped it in the background. Open and unlock it to receive files again.",
      again = false,
      files = false,
    )
  }

  /** Shows the permanent notification again: the user may have allowed notifications since the
   * service started, or swiped it away. */
  fun showStatus() {
    if (serving) service?.show()
  }

  /** [again]: with a sound, also if an earlier alert with the same [tag] still shows. */
  private fun alert(tag: String, title: String, text: String, again: Boolean, files: Boolean) {
    if (visible) return
    val alert = Notification.Builder(app, ALERTS)
      .setSmallIcon(R.drawable.ic_notification)
      .setContentTitle(title)
      .setContentText(text)
      .setStyle(Notification.BigTextStyle().bigText(text))
      .setContentIntent(open(files))
      .setAutoCancel(true)
      .setOnlyAlertOnce(!again)
      .build()
    notifications.notify(tag, ALERT_ID, alert)
  }

  /** The permanent notification that goes with the service. */
  fun status(): Notification {
    val lock = PendingIntent.getService(
      app,
      0,
      Intent(app, BackgroundService::class.java).setAction(BackgroundService.LOCK),
      PendingIntent.FLAG_IMMUTABLE,
    )
    val status = Notification.Builder(app, STATUS)
      .setSmallIcon(R.drawable.ic_notification)
      .setContentTitle("QuantumShield is on")
      .setContentText("Your devices can reach this phone.")
      .setContentIntent(open(files = false))
      .setOngoing(true)
      .addAction(Notification.Action.Builder(null as Icon?, "Lock", lock).build())
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
      status.setForegroundServiceBehavior(Notification.FOREGROUND_SERVICE_IMMEDIATE)
    }
    return status.build()
  }
}

/**
 * Keeps the app running, unlocked, after the user leaves it: only if they chose so, and with a
 * permanent notification. Of the type for devices reached over the network, which is what it is for.
 */
class BackgroundService : Service() {
  override fun onBind(intent: Intent?): IBinder? = null

  override fun onCreate() {
    super.onCreate()
    Background.attach(this)
    Background.service = this
  }

  override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
    if (intent == null) {
      // Android ended the process and starts the service again, in a new one that has no keys.
      Background.stopped()
      stopSelf()
    } else if (intent.action == LOCK) {
      Background.lock()
    } else {
      show()
      // Locked again before the service had started.
      if (!Background.serving) finish()
    }
    return START_STICKY
  }

  /** Android requires this soon after each start. */
  fun show() =
    startForeground(STATUS_ID, Background.status(), ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE)

  override fun onDestroy() {
    Background.service = null
    super.onDestroy()
  }

  fun finish() {
    stopForeground(STOP_FOREGROUND_REMOVE)
    stopSelf()
  }

  companion object {
    const val LOCK = "app.quantumshield.desktop.LOCK"
    private const val STATUS_ID = 1
  }
}

/** The alarm that wakes a sleeping phone for a moment. */
class WakeUp : BroadcastReceiver() {
  override fun onReceive(context: Context, intent: Intent?) {
    Background.attach(context)
    Background.wokenUp()
  }
}
