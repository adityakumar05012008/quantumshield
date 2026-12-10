//! The web view shows only the app's own pages.
//!
//! Its content security policy already refuses remote scripts, frames and connections, and Tauri
//! gives commands only to the app's own pages (`capabilities/default.json` has no `remote`
//! entry). This also refuses navigating the window itself anywhere else, so even a bug that put a
//! link or a redirect into the page could not show a remote site in the app's window, where it
//! could imitate the app's screens, for example to ask for the passphrase (defence in depth,
//! QS-VR-021).
//!
//! The app's pages are `tauri://localhost` (macOS, Linux) or `http(s)://tauri.localhost` (Windows,
//! Android), plus the development server in debug builds.

use tauri::plugin::{Builder, TauriPlugin};
use tauri::{Manager, Runtime, Url};

/// The guard, as a plugin: Tauri asks every plugin before each navigation.
pub fn guard<R: Runtime>() -> TauriPlugin<R> {
    Builder::new("navigation-guard")
        .on_navigation(|webview, url| {
            let dev = if cfg!(debug_assertions) { webview.app_handle().config().build.dev_url.clone() } else { None };
            let ok = allowed(url, dev.as_ref());
            if !ok {
                // Scheme and host only: a path or query could carry data.
                eprintln!("QuantumShield: blocked navigation to {}://{}", url.scheme(), url.host_str().unwrap_or(""));
            }
            ok
        })
        .build()
}

/// Whether the window may show `url`: one of the app's own origins, or `dev_url`'s origin.
pub(crate) fn allowed(url: &Url, dev_url: Option<&Url>) -> bool {
    if dev_url.is_some_and(|d| d.origin() == url.origin()) {
        return true;
    }
    match url.scheme() {
        "tauri" => url.host_str() == Some("localhost") && url.port().is_none(),
        "http" | "https" => url.host_str() == Some("tauri.localhost") && url.port().is_none(),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn u(s: &str) -> Url {
        Url::parse(s).unwrap()
    }

    #[test]
    fn only_the_apps_own_pages_are_allowed() {
        for ok in [
            "tauri://localhost",
            "tauri://localhost/index.html",
            "http://tauri.localhost/",
            "https://tauri.localhost/x",
        ] {
            assert!(allowed(&u(ok), None), "{ok}");
        }
        for bad in [
            "https://example.com/",
            "http://localhost:1420/",
            "https://tauri.localhost.example.com/",
            "http://tauri.localhost:8080/",
            "tauri://evil",
            "file:///etc/passwd",
            "data:text/html,<script>1</script>",
            "javascript:alert(1)",
            "about:blank",
        ] {
            assert!(!allowed(&u(bad), None), "{bad}");
        }
    }

    #[test]
    fn the_development_server_only_when_configured() {
        let dev = u("http://localhost:1420");
        assert!(allowed(&u("http://localhost:1420/src/main.tsx"), Some(&dev)));
        assert!(!allowed(&u("http://localhost:1421/"), Some(&dev)));
        assert!(!allowed(&u("http://localhost:1420/"), None));
    }
}
