//! Cross-platform process inspection without spawning subprocesses (`tasklist.exe`).

use std::ffi::OsString;

use sysinfo::{Pid, Process, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};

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

/// Command-line arguments of the one `name` process started with `env_key=env_value`.
///
/// Helpers that process started are skipped. `None` when no process, or more than one, fits.
pub fn args_of_process_with_env(name: &str, env_key: &str, env_value: &str) -> Option<Vec<String>> {
    let mut system = System::new();
    let pids: Vec<Pid> = find_running_processes_by_name(name)
        .into_iter()
        .map(Pid::from_u32)
        .collect();
    system.refresh_processes_specifics(
        ProcessesToUpdate::Some(&pids),
        true,
        ProcessRefreshKind::nothing()
            .with_cmd(UpdateKind::Always)
            .with_environ(UpdateKind::Always),
    );

    let wanted = OsString::from(format!("{env_key}={env_value}"));
    let matching: Vec<&Process> = pids
        .iter()
        .filter_map(|pid| system.process(*pid))
        // Linux lists threads as well.
        .filter(|process| process.thread_kind().is_none())
        .filter(|process| process.environ().contains(&wanted))
        .collect();
    let mut outermost = matching.iter().filter(|process| {
        !matching
            .iter()
            .any(|other| process.parent() == Some(other.pid()))
    });
    let (Some(process), None) = (outermost.next(), outermost.next()) else {
        return None;
    };
    Some(
        process
            .cmd()
            .iter()
            .skip(1)
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect(),
    )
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
    fn finds_how_a_process_with_a_given_environment_was_started() {
        // This test binary, started again to sit in a test that only waits.
        let exe = std::env::current_exe().expect("own path");
        let me = Pid::from_u32(std::process::id());
        let mut system = System::new();
        system.refresh_processes(ProcessesToUpdate::Some(&[me]), true);
        let name = system.process(me).expect("self").name().to_string_lossy();
        let args = ["--exact", "infra::process::tests::waits_when_asked", "-q"];
        let mut child = std::process::Command::new(&exe)
            .args(args)
            .env("TOKSHIFT_TEST_PANE", "pane-1")
            .stdout(std::process::Stdio::null())
            .spawn()
            .expect("spawn");

        let started = std::time::Instant::now();
        let mut found = None;
        while found.is_none() && started.elapsed() < std::time::Duration::from_secs(5) {
            found = args_of_process_with_env(&name, "TOKSHIFT_TEST_PANE", "pane-1");
        }
        let other = args_of_process_with_env(&name, "TOKSHIFT_TEST_PANE", "pane-2");
        child.kill().expect("stop own child");
        child.wait().expect("wait");

        assert_eq!(found.expect("found"), args);
        assert_eq!(other, None);
    }

    #[test]
    fn waits_when_asked() {
        if std::env::var_os("TOKSHIFT_TEST_PANE").is_some() {
            std::thread::sleep(std::time::Duration::from_secs(20));
        }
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
