//! Keeps `ssh` children from outliving the process that started them.
//!
//! - Linux: `PR_SET_PDEATHSIG(SIGTERM)`.
//! - Windows: a Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`.
//! - macOS: a forked watchdog process per guarded child ([`guard_command`]); the hop-proxy's
//!   inner `ssh` is also covered by a thread in `conduit-worker` that watches the parent PID.
//!
//! Linux delivers the signal when the parent *thread* exits, so the thread that spawns a guarded
//! child must outlive it.

use std::io;
use std::process::Command;

/// Arranges for the spawned child to be stopped when its parent goes away: on Linux, `SIGTERM`
/// when this thread exits; on macOS, `SIGTERM` and then `SIGKILL` from a watchdog when this
/// process exits. Windows guards the child after spawning it, with [`JobGuard`].
pub fn guard_command(command: &mut Command) {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::process::CommandExt;
        // SAFETY: `getpid` has no preconditions.
        let parent = unsafe { libc::getpid() };
        // SAFETY: the closure only makes async-signal-safe calls and does not allocate.
        unsafe {
            command.pre_exec(move || set_parent_death_signal(parent));
        }
    }
    #[cfg(target_os = "macos")]
    watchdog::arm(command);
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let _ = command;
}

/// macOS has no parent-death signal. Between fork and exec, the child forks once more: the
/// grandchild becomes a watchdog and the child goes on to exec, so the guarded program stays
/// the direct child of this process. The watchdog waits on `kqueue` for either process to exit;
/// when the parent goes first it sends `SIGTERM`, then `SIGKILL` after the grace.
///
/// The watchdog is a forked copy of this program and has its name, so `pkill -9` by that name
/// kills it together with the parent and leaves the child running.
#[cfg(target_os = "macos")]
mod watchdog {
    use std::io;
    use std::os::unix::process::CommandExt;
    use std::process::Command;
    use std::ptr;

    const GRACE_SECS: libc::time_t = 3;

    pub(super) fn arm(command: &mut Command) {
        // SAFETY: `getpid` and `getdtablesize` have no preconditions.
        let (parent, fd_limit) = unsafe { (libc::getpid(), libc::getdtablesize()) };
        // SAFETY: the closure and the watchdog only make async-signal-safe system calls and
        // never allocate.
        unsafe {
            command.pre_exec(move || start(parent, fd_limit));
        }
    }

    fn start(expected_parent: libc::pid_t, fd_limit: libc::c_int) -> io::Result<()> {
        // SAFETY: `getppid` has no preconditions.
        if unsafe { libc::getppid() } != expected_parent {
            return Err(io::Error::from_raw_os_error(libc::ESRCH));
        }
        // SAFETY: the forked process runs only `run`, which makes async-signal-safe calls and
        // ends in `_exit`.
        match unsafe { libc::fork() } {
            -1 => Err(io::Error::last_os_error()),
            0 => run(expected_parent, fd_limit),
            _ => Ok(()),
        }
    }

    fn run(parent: libc::pid_t, fd_limit: libc::c_int) -> ! {
        // SAFETY: plain system calls on integers and on locals that outlive each call.
        unsafe {
            let child = libc::getppid();
            // First, because std's exec-status pipe is among these descriptors and `spawn`
            // blocks until every copy of its write end is closed. The child's stderr pipe is
            // replaced below for the same reason: its reader must see EOF when the child exits.
            for fd in 3..fd_limit {
                libc::close(fd);
            }
            libc::setsid();
            let null = libc::open(c"/dev/null".as_ptr(), libc::O_RDWR);
            if null >= 0 {
                for fd in 0..3 {
                    libc::dup2(null, fd);
                }
                if null > 2 {
                    libc::close(null);
                }
            }

            let kq = libc::kqueue();
            if kq < 0 || !watch_exit(kq, child) {
                libc::_exit(0);
            }
            if !watch_exit(kq, parent) {
                if *libc::__error() == libc::ESRCH {
                    stop(kq, child);
                }
                libc::_exit(1);
            }
            loop {
                match wait_exit(kq, ptr::null()) {
                    Some(pid) if pid == parent => stop(kq, child),
                    Some(_) => libc::_exit(0),
                    None => {}
                }
            }
        }
    }

    /// `false` when the process is already gone.
    unsafe fn watch_exit(kq: libc::c_int, pid: libc::pid_t) -> bool {
        // SAFETY: an all-zero `kevent` is valid; `kevent` reads only `change`.
        unsafe {
            let mut change: libc::kevent = std::mem::zeroed();
            change.ident = pid as libc::uintptr_t;
            change.filter = libc::EVFILT_PROC;
            change.flags = libc::EV_ADD;
            change.fflags = libc::NOTE_EXIT;
            libc::kevent(kq, &change, 1, ptr::null_mut(), 0, ptr::null()) == 0
        }
    }

    /// The PID that exited, or `None` on timeout or interruption.
    unsafe fn wait_exit(kq: libc::c_int, timeout: *const libc::timespec) -> Option<libc::pid_t> {
        // SAFETY: an all-zero `kevent` is valid; `kevent` writes at most one event into it.
        unsafe {
            let mut event: libc::kevent = std::mem::zeroed();
            match libc::kevent(kq, ptr::null(), 0, &mut event, 1, timeout) {
                1 => Some(event.ident as libc::pid_t),
                _ => None,
            }
        }
    }

    /// The parent is gone: `SIGTERM` the child, `SIGKILL` it after the grace, then exit.
    unsafe fn stop(kq: libc::c_int, child: libc::pid_t) -> ! {
        // SAFETY: plain system calls on integers and on a local `timespec`.
        unsafe {
            libc::kill(child, libc::SIGTERM);
            let grace = libc::timespec {
                tv_sec: GRACE_SECS,
                tv_nsec: 0,
            };
            if wait_exit(kq, &grace) != Some(child) {
                libc::kill(child, libc::SIGKILL);
            }
            libc::_exit(0)
        }
    }
}

/// Ties this process to its current parent (Linux only). Survives `exec`.
pub fn guard_current_process() -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: `getppid` has no preconditions.
        let parent = unsafe { libc::getppid() };
        set_parent_death_signal(parent)?;
    }
    Ok(())
}

/// The check after `prctl` closes the race where the parent died just before it.
#[cfg(target_os = "linux")]
fn set_parent_death_signal(expected_parent: libc::pid_t) -> io::Result<()> {
    // SAFETY: `PR_SET_PDEATHSIG` takes integer arguments and touches no memory.
    let signal = libc::SIGTERM as libc::c_ulong;
    if unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, signal, 0, 0, 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `getppid` has no preconditions.
    if unsafe { libc::getppid() } != expected_parent {
        return Err(io::Error::from_raw_os_error(libc::ESRCH));
    }
    Ok(())
}

/// Disables core dumps, and on Linux same-user `ptrace`, for this process.
pub fn disable_core_dumps() -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: `prctl(PR_SET_DUMPABLE, 0)` takes integer arguments and touches no memory.
        if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    #[cfg(unix)]
    {
        let limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `limit` is a valid `rlimit` that outlives the call.
        if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &limit) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// Polls the parent PID. When it changes, stops `child_pid` and exits this process.
#[cfg(target_os = "macos")]
pub fn watch_parent(child_pid: u32) {
    // SAFETY: `getppid` has no preconditions.
    let parent = unsafe { libc::getppid() };
    std::thread::spawn(move || loop {
        std::thread::sleep(std::time::Duration::from_millis(500));
        // SAFETY: `getppid` has no preconditions.
        if unsafe { libc::getppid() } != parent {
            // SAFETY: `kill` takes integer arguments and touches no memory.
            unsafe { libc::kill(child_pid as libc::pid_t, libc::SIGTERM) };
            std::process::exit(1);
        }
    });
}

#[cfg(windows)]
pub use job::JobGuard;

#[cfg(windows)]
mod job {
    use std::ffi::c_void;
    use std::io;
    use std::os::windows::io::RawHandle;

    const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x2000;
    const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION: i32 = 9;

    #[repr(C)]
    #[derive(Default)]
    struct BasicLimitInformation {
        per_process_user_time_limit: i64,
        per_job_user_time_limit: i64,
        limit_flags: u32,
        minimum_working_set_size: usize,
        maximum_working_set_size: usize,
        active_process_limit: u32,
        affinity: usize,
        priority_class: u32,
        scheduling_class: u32,
    }

    #[repr(C)]
    #[derive(Default)]
    struct IoCounters {
        read_operation_count: u64,
        write_operation_count: u64,
        other_operation_count: u64,
        read_transfer_count: u64,
        write_transfer_count: u64,
        other_transfer_count: u64,
    }

    #[repr(C)]
    #[derive(Default)]
    struct ExtendedLimitInformation {
        basic: BasicLimitInformation,
        io: IoCounters,
        process_memory_limit: usize,
        job_memory_limit: usize,
        peak_process_memory_used: usize,
        peak_job_memory_used: usize,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateJobObjectW(attributes: *mut c_void, name: *const u16) -> *mut c_void;
        fn SetInformationJobObject(
            job: *mut c_void,
            class: i32,
            information: *const c_void,
            length: u32,
        ) -> i32;
        fn AssignProcessToJobObject(job: *mut c_void, process: *mut c_void) -> i32;
        fn CloseHandle(handle: *mut c_void) -> i32;
    }

    /// Kills the assigned process when this value is dropped or this process dies.
    #[derive(Debug)]
    pub struct JobGuard(*mut c_void);

    // SAFETY: a job handle may be used and closed from any thread.
    unsafe impl Send for JobGuard {}
    // SAFETY: this type exposes no operation through a shared reference.
    unsafe impl Sync for JobGuard {}

    impl JobGuard {
        /// Creates a kill-on-close job and assigns `process` to it.
        pub fn assign(process: RawHandle) -> io::Result<Self> {
            // SAFETY: null attributes and a null name are documented as valid.
            let job = unsafe { CreateJobObjectW(std::ptr::null_mut(), std::ptr::null()) };
            if job.is_null() {
                return Err(io::Error::last_os_error());
            }
            let guard = Self(job);
            let mut limits = ExtendedLimitInformation::default();
            limits.basic.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            // SAFETY: `limits` is a valid structure of the stated size for this class.
            let set = unsafe {
                SetInformationJobObject(
                    guard.0,
                    JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
                    (&limits as *const ExtendedLimitInformation).cast(),
                    std::mem::size_of::<ExtendedLimitInformation>() as u32,
                )
            };
            if set == 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: both handles are valid for the duration of the call.
            if unsafe { AssignProcessToJobObject(guard.0, process.cast()) } == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(guard)
        }
    }

    impl Drop for JobGuard {
        fn drop(&mut self) {
            // SAFETY: this value owns the handle and closes it exactly once.
            unsafe { CloseHandle(self.0) };
        }
    }
}

/// The kill tests run this test binary again as a separate parent process (`helper_parent`),
/// which spawns one guarded child and prints its PID; the test then kills that parent hard.
#[cfg(all(test, any(unix, windows)))]
mod parent_kill_tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    const HELPER_ENV: &str = "CONDUIT_ORPHAN_HELPER";
    const WAIT: Duration = Duration::from_secs(10);

    #[test]
    #[ignore = "the parent process for the kill tests; does nothing when run directly"]
    fn helper_parent() {
        if std::env::var_os(HELPER_ENV).is_none() {
            return;
        }
        let (mut child, _guard) = spawn_guarded_child();
        println!("CHILD {}", child.id());
        std::io::stdout().flush().unwrap();
        // The kill test ends this process long before the child exits on its own.
        let _ = child.wait();
    }

    #[cfg(unix)]
    fn spawn_guarded_child() -> (std::process::Child, ()) {
        let mut command = Command::new("/bin/sleep");
        command
            .arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        guard_command(&mut command);
        (command.spawn().unwrap(), ())
    }

    /// The returned guard must stay alive: closing the job kills the child.
    #[cfg(windows)]
    fn spawn_guarded_child() -> (std::process::Child, JobGuard) {
        use std::os::windows::io::AsRawHandle;
        let mut command = Command::new("ping");
        command
            .args(["-n", "60", "127.0.0.1"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        guard_command(&mut command);
        let child = command.spawn().unwrap();
        let guard = JobGuard::assign(child.as_raw_handle()).unwrap();
        (child, guard)
    }

    #[cfg(unix)]
    fn is_running(pid: u32) -> bool {
        // SAFETY: signal 0 only checks that the process exists.
        unsafe { libc::kill(pid as libc::pid_t, 0) == 0 }
    }

    #[cfg(windows)]
    fn is_running(pid: u32) -> bool {
        let output = Command::new("tasklist")
            .args(["/FI", &format!("PID eq {pid}"), "/NH"])
            .output()
            .unwrap();
        String::from_utf8_lossy(&output.stdout).contains(&format!(" {pid} "))
    }

    #[cfg(unix)]
    fn force_stop(pid: u32) {
        // SAFETY: `kill` takes integer arguments and touches no memory.
        unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
    }

    #[cfg(windows)]
    fn force_stop(pid: u32) {
        let _ = Command::new("taskkill")
            .args(["/F", "/PID", &pid.to_string()])
            .output();
    }

    /// Starts the helper parent and returns it with its guarded child's PID.
    fn start_helper() -> (std::process::Child, u32) {
        let mut helper = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "orphan::parent_kill_tests::helper_parent",
                "--ignored",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(HELPER_ENV, "1")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let stdout = helper.stdout.take().unwrap();
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let pid = BufReader::new(stdout)
                .lines()
                .map_while(Result::ok)
                // libtest prints `test <name> ... ` without a newline before it.
                .find_map(|line| line.rsplit_once("CHILD ")?.1.trim().parse::<u32>().ok());
            let _ = sender.send(pid);
        });
        match receiver.recv_timeout(WAIT) {
            Ok(Some(pid)) => (helper, pid),
            _ => {
                let _ = helper.kill();
                let _ = helper.wait();
                panic!("the helper parent printed no CHILD line");
            }
        }
    }

    #[test]
    fn orphan_guard_stops_child_when_parent_process_is_killed() {
        let (mut helper, child) = start_helper();
        assert!(is_running(child));
        helper.kill().unwrap();
        helper.wait().unwrap();

        let deadline = Instant::now() + WAIT;
        while is_running(child) {
            if Instant::now() > deadline {
                force_stop(child);
                panic!("the guarded child outlived its killed parent");
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    fn is_running(pid: i32) -> bool {
        // A zombie still has a /proc entry, so read its state.
        std::fs::read_to_string(format!("/proc/{pid}/stat"))
            .ok()
            .and_then(|stat| {
                let (_, rest) = stat.rsplit_once(") ")?;
                rest.chars().next()
            })
            .is_some_and(|state| state != 'Z' && state != 'X')
    }

    #[test]
    fn orphan_guard_stops_child_when_spawning_thread_exits() {
        let (sender, receiver) = std::sync::mpsc::channel();
        // The child is reaped on this thread after its parent thread has gone.
        let spawner = std::thread::spawn(move || {
            let mut command = Command::new("/bin/sleep");
            command.arg("30").stdin(Stdio::null());
            guard_command(&mut command);
            sender.send(command.spawn().unwrap()).unwrap();
        });
        let mut child = receiver.recv().unwrap();
        spawner.join().unwrap();

        let deadline = Instant::now() + Duration::from_secs(5);
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break Some(status);
            }
            if Instant::now() > deadline {
                break None;
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        if status.is_none() {
            let _ = child.kill();
            let _ = child.wait();
        }
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(status.and_then(|s| s.signal()), Some(libc::SIGTERM));
        assert!(!is_running(child.id() as i32));
    }

    #[test]
    fn orphan_guard_keeps_child_while_spawning_thread_lives() {
        let mut command = Command::new("/bin/sleep");
        command.arg("30").stdin(Stdio::null());
        guard_command(&mut command);
        let mut child = command.spawn().unwrap();
        std::thread::sleep(Duration::from_millis(100));
        assert!(child.try_wait().unwrap().is_none());
        child.kill().unwrap();
        child.wait().unwrap();
    }

    #[test]
    fn orphan_guard_current_process_succeeds() {
        // Run in a child so the test process keeps its own settings.
        let mut command = Command::new("/bin/true");
        // SAFETY: the closure only makes async-signal-safe calls.
        unsafe {
            use std::os::unix::process::CommandExt;
            command.pre_exec(guard_current_process);
        }
        assert!(command.status().unwrap().success());
    }
}
