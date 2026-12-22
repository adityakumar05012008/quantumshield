# Add project specific ProGuard rules here.
# You can control the set of applied configuration files using the
# proguardFiles setting in build.gradle.
#
# For more details, see
#   http://developer.android.com/guide/developing/tools/proguard.html

# If your project uses WebView with JS, uncomment the following
# and specify the fully qualified class name to the JavaScript interface
# class:
#-keepclassmembers class fqcn.of.javascript.interface.for.webview {
#   public *;
#}

# Uncomment this to preserve the line number information for
# debugging stack traces.
#-keepattributes SourceFile,LineNumberTable

# If you keep the line number information, uncomment this to
# hide the original source file name.
#-renamesourcefileattribute SourceFile

# Called by name from Rust (src-tauri/src/android.rs).
-keep class app.quantumshield.desktop.Background {
  public static app.quantumshield.desktop.Background INSTANCE;
  public void command(java.lang.String);
}

# The QR code reader (ML Kit) creates these from the names in its manifest. Its own rule keeps the
# classes, but since Android Gradle Plugin 9 not their constructors: without this one, a release
# build ends as soon as the camera looks for a code.
-keep class * implements com.google.firebase.components.ComponentRegistrar {
  <init>();
}
