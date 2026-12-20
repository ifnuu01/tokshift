//! Cross-platform process inspection without spawning subprocesses (`tasklist.exe`).

use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System};

/// Returns `true` if a process with OS identifier `pid` is currently alive.
pub fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }

    let mut system = System::new();
    let target = Pid::from_u32(pid);
    system.refresh_processes_specifics(
        ProcessesToUpdate::Some(&[target]),
        true,
        ProcessRefreshKind::nothing(),
    );
    system.process(target).is_some()
}

/// Returns sorted PIDs of all running processes whose executable name matches `name`
/// case-insensitively (ignoring a trailing `.exe` extension).
pub fn find_running_processes_by_name(name: &str) -> Vec<u32> {
    let target = normalize_proc_name(name);
    if target.is_empty() {
        return Vec::new();
    }

    let mut system = System::new();
    system.refresh_processes_specifics(ProcessesToUpdate::All, true, ProcessRefreshKind::nothing());

    let mut pids: Vec<u32> = system
        .processes()
        .iter()
        .filter_map(|(pid, proc_info)| {
            let proc_name = normalize_proc_name(&proc_info.name().to_string_lossy());
            (proc_name == target).then_some(pid.as_u32())
        })
        .collect();
    pids.sort_unstable();
    pids.dedup();
    pids
}

fn normalize_proc_name(raw: &str) -> String {
    let lowered = raw.trim().to_ascii_lowercase();
    if let Some(stem) = lowered.strip_suffix(".exe") {
        stem.to_owned()
    } else {
        lowered
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn current_process_pid_is_alive_and_zero_is_not() {
        assert!(is_pid_alive(std::process::id()));
        assert!(!is_pid_alive(0));
    }

    #[test]
    fn find_running_processes_handles_empty_name() {
        assert_eq!(find_running_processes_by_name(""), [] as [u32; 0]);
        assert_eq!(find_running_processes_by_name("   "), [] as [u32; 0]);
    }

    #[test]
    fn normalize_proc_name_strips_exe_case_insensitively() {
        assert_eq!(normalize_proc_name("AGY.EXE"), "agy");
        assert_eq!(normalize_proc_name(" agy "), "agy");
        assert_eq!(normalize_proc_name("claude"), "claude");
    }
}
