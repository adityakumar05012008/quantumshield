//! Process hardening at start-up (QS-DOC-02 T-20, QS-VR-009).

/// Stops the operating system from writing this process's memory to disk if it crashes. A core
/// dump of an unlocked app would hold its keys (CWE-528). Call it first thing in `main`.
///
/// - Unix: the core-file size limit is set to 0, soft and hard, so neither this process nor the
///   processes it starts (the web view's helpers, for example) can raise it again.
/// - Linux and Android: the process is also marked not dumpable, which also stops other processes
///   of the same user from attaching a debugger to it (where Yama does not already). Children
///   that `exec` start dumpable again, but keep the zero core-size limit.
/// - Windows: nothing is done here. Windows Error Reporting writes a dump only when it is
///   configured to (docs/known-limitations.md).
///
/// # Errors
/// What could not be applied. Callers report it and carry on: lowering a limit is always allowed,
/// so a failure means an unusual system, not an attack.
pub fn disable_core_dumps() -> Result<(), String> {
    #[cfg(unix)]
    {
        use rustix::process::{Resource, Rlimit, setrlimit};
        setrlimit(Resource::Core, Rlimit { current: Some(0), maximum: Some(0) })
            .map_err(|e| format!("core-file limit not set: {e}"))?;
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use rustix::process::{DumpableBehavior, set_dumpable_behavior};
        set_dumpable_behavior(DumpableBehavior::NotDumpable).map_err(|e| format!("not-dumpable flag not set: {e}"))?;
    }
    Ok(())
}

// Unix only: on Windows the function does nothing to check.
#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn core_dumps_are_off_and_cannot_be_turned_back_on() {
        use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};
        disable_core_dumps().unwrap();
        let limit = getrlimit(Resource::Core);
        assert_eq!((limit.current, limit.maximum), (Some(0), Some(0)));
        // The hard limit is 0: an unprivileged process cannot raise it again (root could).
        if !rustix::process::geteuid().is_root() {
            assert!(setrlimit(Resource::Core, Rlimit { current: Some(1 << 20), maximum: Some(1 << 20) }).is_err());
        }
        // Calling it again is harmless.
        disable_core_dumps().unwrap();
        #[cfg(any(target_os = "linux", target_os = "android"))]
        assert_eq!(rustix::process::dumpable_behavior().unwrap(), rustix::process::DumpableBehavior::NotDumpable);
    }
}
