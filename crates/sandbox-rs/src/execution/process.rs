//! Process execution within sandbox namespace
//!
//! Key changes from the original implementation:
//! - Stack size: 128KB (was 8KB)
//! - Memory leak fix: clone config into closure instead of Box::into_raw
//! - Seccomp: NO root check (seccomp only needs PR_SET_NO_NEW_PRIVS)
//! -  User namespace: child self-writes UID/GID mapping (nested userns compatible)
//! - Resource limits: applies RlimitConfig in child before execve

use sandbox_cgroup::RlimitConfig;
use sandbox_core::{Result, SandboxError};
use sandbox_namespace::NamespaceConfig;
use sandbox_seccomp::{SeccompBpf, SeccompFilter};

// use log::warn;
use nix::sched::clone;
use nix::sys::signal::Signal;
use nix::unistd::{AccessFlags, Pid, access, chdir, chroot, execve};
use std::ffi::CString;
use std::mem;
use std::os::fd::IntoRawFd;
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::thread;

use crate::execution::stream::{ProcessStream, spawn_fd_reader};

/// Process execution configuration
#[derive(Debug, Clone)]
pub struct ProcessConfig {
    /// Program to execute
    pub program: String,
    /// Program arguments
    pub args: Vec<String>,
    /// Environment variables
    pub env: Vec<(String, String)>,
    /// Working directory (inside sandbox)
    pub cwd: Option<String>,
    /// Root directory for chroot
    pub chroot_dir: Option<String>,
    /// UID to run as
    pub uid: Option<u32>,
    /// GID to run as
    pub gid: Option<u32>,
    /// Seccomp filter
    pub seccomp: Option<SeccompFilter>,
    /// Resource limits (unprivileged fallback via setrlimit)
    pub rlimits: Option<RlimitConfig>,
    /// Whether to inherit the parent environment (with optional overrides)
    pub inherit_env: bool,
    /// Whether to set up user namespace UID/GID mapping
    pub use_user_namespace: bool,
    /// Host UID to map inside user namespace (None = use current process uid)
    pub host_uid: Option<u32>,
    /// Host GID to map inside user namespace (None = use current process gid)
    pub host_gid: Option<u32>,    
}

impl Default for ProcessConfig {
    fn default() -> Self {
        Self {
            program: String::new(),
            args: Vec::new(),
            env: Vec::new(),
            cwd: None,
            chroot_dir: None,
            uid: None,
            gid: None,
            seccomp: None,
            rlimits: None,
            inherit_env: true,
            use_user_namespace: false,
            host_uid: None,
            host_gid: None,
        }
    }
}

impl ProcessConfig {
    /// Ensure the environment vector reflects the inherited parent environment (plus overrides)
    fn prepare_environment(&mut self) {
        if !self.inherit_env {
            return;
        }

        let overrides = mem::take(&mut self.env);
        let mut combined: Vec<(String, String)> = std::env::vars().collect();

        if overrides.is_empty() {
            self.env = combined;
            return;
        }

        for (key, value) in overrides {
            if let Some((_, existing)) = combined.iter_mut().find(|(k, _)| k == &key) {
                *existing = value;
            } else {
                combined.push((key, value));
            }
        }

        self.env = combined;
    }
}

/// Resolve a program name to an absolute path using PATH semantics.
fn resolve_program_path(
    program: &str,
    env: &[(String, String)],
) -> std::result::Result<String, String> {
    if program.contains('/') {
        return Ok(program.to_string());
    }

    const DEFAULT_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
    let path_value = env
        .iter()
        .find(|(key, _)| key == "PATH")
        .map(|(_, value)| value.as_str())
        .unwrap_or(DEFAULT_PATH);

    for entry in path_value.split(':') {
        let dir = if entry.is_empty() { "." } else { entry };
        let candidate = Path::new(dir).join(program);

        if access(&candidate, AccessFlags::X_OK).is_ok() {
            return Ok(candidate.to_string_lossy().into_owned());
        }
    }

    Err(format!("execve failed: command not found: {}", program))
}

/// Result of process execution
///
/// NOTE on the streaming path: `execute_with_stream` returns a *placeholder*
/// result (`exit_status: 0`, `exec_time_ms: 0`) immediately, while the real
/// status arrives via the `ProcessStream`'s `StreamChunk::Exit` chunk.
/// Consumers must never read those placeholder values as final.
#[derive(Debug, Clone)]
pub struct ProcessResult {
    /// Process ID
    pub pid: Pid,
    /// Exit status
    pub exit_status: i32,
    /// Signal if killed
    pub signal: Option<i32>,
    /// Execution time in milliseconds
    pub exec_time_ms: u64,
    /// Peak resident memory of the child, in bytes (rusage.ru_maxrss, which
    /// Linux reports in KiB, times 1024). `None` when the wait could not
    /// report it.
    pub memory_peak: Option<u64>,
    /// CPU time the child consumed (user + system), in microseconds.
    pub cpu_time_us: Option<u64>,
}

/// Process executor
pub struct ProcessExecutor;

impl ProcessExecutor {
    /// Clone a child process with optional user namespace synchronization.
    ///
    /// When user namespace is enabled, creates a sync pipe so the parent can
    /// write uid_map/gid_map before the child proceeds with setup.
    fn clone_child(
        mut child_fn: Box<dyn FnMut() -> isize>,
        child_stack: &mut [u8],
        namespace_config: &NamespaceConfig,
        use_user_namespace: bool,
        host_uid: Option<u32>,
        host_gid: Option<u32>,        
    ) -> Result<Pid> {
        let flags = namespace_config.to_clone_flags();
        if use_user_namespace && namespace_config.user {
            // Compute uid/gid before the closure takes ownership
            let uid = host_uid.unwrap_or_else(|| sandbox_core::util::get_uid());
            let gid = host_gid.unwrap_or_else(|| sandbox_core::util::get_gid());
 
            // Create sync pipe for child→parent signaling
            let (sync_read, sync_write) =
                nix::unistd::pipe().map_err(|e| SandboxError::Syscall(format!("pipe: {}", e)))?;
            let sync_read_raw = sync_read.as_raw_fd();
            let sync_write_raw = sync_write.as_raw_fd();
 
            // Wrap the child function: child self-writes uid_map/gid_map,
            // then signals parent before proceeding with child_setup
            let wrapped = Box::new(move || -> isize {
                // SAFETY: raw FD operations in child process after clone
                unsafe {
                    // Close child's copy of the read end (not needed)
                    libc::close(sync_read_raw);
                }
 
                // Write setgroups(deny) ,  must happen before uid_map write
                if let Err(e) = std::fs::write("/proc/self/setgroups", "deny") {
                    eprintln!("child setgroups failed: {}", e);
                    unsafe { libc::close(sync_write_raw); }
                    return 1;
                }
 
                // Write uid_map: map host_uid → 0 inside this namespace
                let uid_map = format!("0 {} 1\n", uid);
                if let Err(e) = std::fs::write("/proc/self/uid_map", &uid_map) {
                    eprintln!("child uid_map write failed: {}", e);
                    unsafe { libc::close(sync_write_raw); }
                    return 1;
                }
 
                // Write gid_map: map host_gid → 0 inside this namespace
                let gid_map = format!("0 {} 1\n", gid);
                if let Err(e) = std::fs::write("/proc/self/gid_map", &gid_map) {
                    eprintln!("child gid_map write failed: {}", e);
                    unsafe { libc::close(sync_write_raw); }
                    return 1;
                }
 
                // Signal parent that mapping is complete
                unsafe {
                    let signal_byte: [u8; 1] = [1];
                    libc::write(
                        sync_write_raw,
                        signal_byte.as_ptr() as *const libc::c_void,
                        1,
                    );
                    libc::close(sync_write_raw);
                }
 
                child_fn()
            });
 
            let result =
                unsafe { clone(wrapped, child_stack, flags, Some(Signal::SIGCHLD as i32)) };
 
            // Parent: close our copy of the write end
            drop(sync_write);
 
            match result {
                Ok(child_pid) => {
                    // Parent waits for child to signal mapping is done
                    unsafe {
                        let mut buf = [0u8; 1];
                        libc::read(
                            sync_read.as_raw_fd(),
                            buf.as_mut_ptr() as *mut libc::c_void,
                            1,
                        );
                    }
                    drop(sync_read);
                    Ok(child_pid)
                }
                Err(e) => {
                    drop(sync_read);
                    Err(SandboxError::Syscall(format!("clone failed: {}", e)))
                }
            }
        

        // if use_user_namespace && namespace_config.user {
        //     // Create sync pipe for parent→child signaling
        //     let (sync_read, sync_write) =
        //         nix::unistd::pipe().map_err(|e| SandboxError::Syscall(format!("pipe: {}", e)))?;
        //     let sync_read_raw = sync_read.as_raw_fd();
        //     let sync_write_raw = sync_write.as_raw_fd();

        //     // Wrap the child function to wait for parent's user namespace setup
        //     let wrapped = Box::new(move || -> isize {
        //         // SAFETY: raw FD operations in child process after clone
        //         unsafe {
        //             // Close child's copy of the write end
        //             libc::close(sync_write_raw);
        //             // Wait for parent to signal (parent writes 1 byte after uid_map setup)
        //             let mut buf = [0u8; 1];
        //             libc::read(sync_read_raw, buf.as_mut_ptr() as *mut libc::c_void, 1);
        //             libc::close(sync_read_raw);
        //         }
        //         child_fn()
        //     });

        //     let result =
        //         unsafe { clone(wrapped, child_stack, flags, Some(Signal::SIGCHLD as i32)) };

        //     // Parent: close our copy of the read end
        //     drop(sync_read);

        //     match result {
        //         Ok(child_pid) => {
        //             // Write UID/GID mapping for the child's user namespace
        //             let uid = host_uid.unwrap_or_else(|| sandbox_core::util::get_uid());
        //             let gid = host_gid.unwrap_or_else(|| sandbox_core::util::get_gid());
        //             if let Err(e) =
        //                 sandbox_namespace::user_ns::setup_user_namespace(child_pid, uid, gid)
        //             {
        //                 warn!("User namespace setup failed: {}", e);
        //             }

        //             // Signal child to proceed
        //             // SAFETY: sync_write is a valid FD, writing 1 byte
        //             unsafe {
        //                 let signal_byte: [u8; 1] = [1];
        //                 libc::write(
        //                     sync_write.as_raw_fd(),
        //                     signal_byte.as_ptr() as *const libc::c_void,
        //                     1,
        //                 );
        //             }
        //             drop(sync_write);
        //             Ok(child_pid)
        //         }
        //         Err(e) => Err(SandboxError::Syscall(format!("clone failed: {}", e))),
        //     }
        } else {
            // No user namespace - clone directly
            let result =
                unsafe { clone(child_fn, child_stack, flags, Some(Signal::SIGCHLD as i32)) };
            result.map_err(|e| SandboxError::Syscall(format!("clone failed: {}", e)))
        }
    }

    /// Execute process with namespace isolation
    pub fn execute(
        mut config: ProcessConfig,
        namespace_config: NamespaceConfig,
    ) -> Result<ProcessResult> {
        let mut child_stack = vec![0u8; 131072]; // 128KB stack (was 8KB)

        config.prepare_environment();
        let use_user_ns = config.use_user_namespace;
        let host_uid = config.host_uid;
        let host_gid = config.host_gid;        

        // Move config into closure (fixes memory leak from Box::into_raw pattern)
        let mut child_config = Some(config);

        let child_pid = Self::clone_child(
            Box::new(move || Self::child_setup(child_config.take().unwrap())),
            &mut child_stack,
            &namespace_config,
            use_user_ns,
            host_uid,
            host_gid,            
        )?;

        let start = std::time::Instant::now();
        let (status, signal, memory_peak, cpu_time_us) =
            wait_for_child_with_rusage(child_pid)?;
        let exec_time_ms = start.elapsed().as_millis() as u64;

        Ok(ProcessResult {
            pid: child_pid,
            exit_status: status,
            signal,
            exec_time_ms,
            memory_peak,
            cpu_time_us,
        })
    }

    /// Execute process with streaming output
    pub fn execute_with_stream(
        mut config: ProcessConfig,
        namespace_config: NamespaceConfig,
        enable_streams: bool,
    ) -> Result<(ProcessResult, Option<ProcessStream>)> {
        if !enable_streams {
            let result = Self::execute(config, namespace_config)?;
            return Ok((result, None));
        }

        let (stdout_read, stdout_write) = nix::unistd::pipe()
            .map_err(|e| SandboxError::Io(std::io::Error::other(format!("pipe failed: {}", e))))?;
        let (stderr_read, stderr_write) = nix::unistd::pipe()
            .map_err(|e| SandboxError::Io(std::io::Error::other(format!("pipe failed: {}", e))))?;

        let mut child_stack = vec![0u8; 131072]; // 128KB stack

        config.prepare_environment();
        let use_user_ns = config.use_user_namespace;
        let host_uid = config.host_uid;
        let host_gid = config.host_gid;        
        let stdout_write_fd = stdout_write.as_raw_fd();
        let stderr_write_fd = stderr_write.as_raw_fd();

        let mut child_config = Some(config);

        let child_pid = Self::clone_child(
            Box::new(move || {
                Self::child_setup_with_pipes(
                    child_config.take().unwrap(),
                    stdout_write_fd,
                    stderr_write_fd,
                )
            }),
            &mut child_stack,
            &namespace_config,
            use_user_ns,
            host_uid,
            host_gid,
        )?;

        // Parent: close write ends (child has copies via clone)
        drop(stdout_write);
        drop(stderr_write);

        let (stream_writer, process_stream) = ProcessStream::new();

        let tx1 = stream_writer.tx.clone();
        let tx2 = stream_writer.tx.clone();

        spawn_fd_reader(stdout_read.into_raw_fd(), false, tx1).map_err(|e| {
            SandboxError::Io(std::io::Error::other(format!("spawn reader failed: {}", e)))
        })?;
        spawn_fd_reader(stderr_read.into_raw_fd(), true, tx2).map_err(|e| {
            SandboxError::Io(std::io::Error::other(format!("spawn reader failed: {}", e)))
        })?;

        thread::spawn(move || match wait_for_child_with_rusage(child_pid) {
            Ok((exit_code, signal, memory_peak, cpu_time_us)) => {
                let _ = stream_writer
                    .send_exit(exit_code, signal, memory_peak, cpu_time_us);
            }
            Err(e) => {
                // A wait failure is NOT "the command exited 1": it means the
                // runner could not determine the child's status at all (e.g.
                // waitpid failing after a crash or resource exhaustion).
                // Report the distinguished no-status sentinel (-1) and log
                // the cause instead of masking the failure as exit 1.
                eprintln!("[sandbox-rs] waitpid failed after exec: {}", e);
                let _ = stream_writer.send_exit(-1, None, None, None);
            }
        });

        let process_result = ProcessResult {
            pid: child_pid,
            exit_status: 0,
            signal: None,
            exec_time_ms: 0,
            memory_peak: None,
            cpu_time_us: None,
        };

        Ok((process_result, Some(process_stream)))
    }

    /// Setup child process environment.
    ///
    /// Order of operations:
    /// 1. Apply resource limits (before seccomp locks things down)
    /// 2. Chroot (if specified)
    /// 3. Chdir
    /// 4. Drop privileges (setgid/setuid)
    /// 5. Apply seccomp filter (last - irreversible lockdown before execve)
    /// 6. Execve
    fn child_setup(config: ProcessConfig) -> isize {
        let ProcessConfig {
            program,
            args,
            env,
            cwd,
            chroot_dir,
            uid,
            gid,
            seccomp,
            rlimits,
            inherit_env: _,
            use_user_namespace: _,
            host_uid: _,
            host_gid: _,
        } = config;

        // 1. Apply resource limits (before seccomp, which may restrict setrlimit)
        if let Some(ref rlimits) = rlimits
            && let Err(e) = rlimits.apply()
        {
            eprintln!("Failed to apply rlimits: {}", e);
            return 1;
        }

        // 2. Change root if specified
        //    Bind-mount system paths into the chroot dir first, then chroot.
        //    The child has CAP_SYS_ADMIN in the user namespace + mount namespace,
        //    so bind mounts only affect this namespace (not the host).
        if let Some(chroot_path) = &chroot_dir {
            let system_paths = [
                "/usr", "/lib", "/lib64", "/bin", "/sbin",
                "/etc", "/dev", "/proc", "/sys", "/tmp",
            ];
            for sys_path in system_paths {
                let dest = format!("{}{}", chroot_path, sys_path);
                let _ = std::fs::create_dir_all(&dest);
                let src = CString::new(sys_path).unwrap();
                let dst = CString::new(dest.as_str()).unwrap();
                let ret = unsafe {
                    libc::mount(
                        src.as_ptr(),
                        dst.as_ptr(),
                        std::ptr::null(),
                        libc::MS_BIND | libc::MS_REC,
                        std::ptr::null(),
                    )
                };
                if ret != 0 {
                    // eprintln!("bind mount {} -> {} failed", sys_path, dest);
                    let err = std::io::Error::last_os_error();
                    eprintln!("bind mount {} -> {} failed: {} (errno {})", sys_path, dest, err, err.raw_os_error().unwrap_or(0));
                }
            }
 
            if let Err(e) = chroot(chroot_path.as_str()) {
                eprintln!("chroot failed: {}", e);
                return 1;
            }
        }

        // 3. Change directory
        let cwd = cwd.as_deref().unwrap_or("/");
        if let Err(e) = chdir(cwd) {
            eprintln!("chdir failed: {}", e);
            return 1;
        }

        // 4. Drop privileges if specified (no root check - fails explicitly if needed)
        if let Some(gid) = gid
            && unsafe { libc::setgid(gid) } != 0
        {
            eprintln!("setgid failed");
            return 1;
        }

        if let Some(uid) = uid
            && unsafe { libc::setuid(uid) } != 0
        {
            eprintln!("setuid failed");
            return 1;
        }

        // 5. Apply seccomp filter - NO root check!
        // Seccomp only needs PR_SET_NO_NEW_PRIVS, which works for any process.
        if let Some(filter) = &seccomp
            && let Err(e) = SeccompBpf::load(filter)
        {
            eprintln!("Failed to load seccomp: {}", e);
            return 1;
        }

        // 6. Prepare environment and execute
        let env_vars: Vec<CString> = env
            .iter()
            .map(|(k, v)| CString::new(format!("{}={}", k, v)).unwrap())
            .collect();

        let env_refs: Vec<&CString> = env_vars.iter().collect();

        let resolved_program = match resolve_program_path(&program, &env) {
            Ok(path) => path,
            Err(err) => {
                eprintln!("{}", err);
                return 1;
            }
        };

        let program_cstring = match CString::new(resolved_program) {
            Ok(s) => s,
            Err(_) => {
                eprintln!("program name contains nul byte");
                return 1;
            }
        };

        let args_cstrings: Vec<CString> = args
            .iter()
            .map(|s| CString::new(s.clone()).unwrap_or_else(|_| CString::new("").unwrap()))
            .collect();

        let mut args_refs: Vec<&CString> = vec![&program_cstring];
        args_refs.extend(args_cstrings.iter());

        match execve(&program_cstring, &args_refs, &env_refs) {
            Ok(_) => 0,
            Err(e) => {
                eprintln!("execve failed: {}", e);
                1
            }
        }
    }

    /// Setup child process with pipe redirection
    fn child_setup_with_pipes(config: ProcessConfig, stdout_fd: i32, stderr_fd: i32) -> isize {
        // SAFETY: FDs are valid from parent and we're in a child process about to exec
        unsafe {
            if libc::dup2(stdout_fd, 1) < 0 {
                eprintln!("dup2 stdout failed");
                return 1;
            }
            if libc::dup2(stderr_fd, 2) < 0 {
                eprintln!("dup2 stderr failed");
                return 1;
            }
            _ = libc::close(stdout_fd);
            _ = libc::close(stderr_fd);
        }

        Self::child_setup(config)
    }
}

/// Wait for child process and get the detailed exit status.
///
/// Returns `(exit_code, signal)`. Deaths by signal are reported both ways:
/// `exit_code` uses the POSIX convention (128 + signal, so an OOM kill
/// reads 137) and `signal` carries the raw signal number (e.g. `Some(9)`).
fn wait_for_child_detailed(pid: Pid) -> Result<(i32, Option<i32>)> {
    use nix::sys::wait::{WaitStatus, waitpid};

    loop {
        match waitpid(pid, None) {
            Ok(WaitStatus::Exited(_, status)) => return Ok((status, None)),
            Ok(WaitStatus::Signaled(_, signal, _)) => {
                let sig = signal as i32;
                return Ok((128 + sig, Some(sig)));
            }
            Ok(_) => continue,
            Err(e) => return Err(SandboxError::Syscall(format!("waitpid failed: {}", e))),
        }
    }
}

/// Wait for child process and get exit status
fn wait_for_child(pid: Pid) -> Result<i32> {
    wait_for_child_detailed(pid).map(|(code, _signal)| code)
}

/// Turn wait4's rusage into (memory_peak_bytes, cpu_time_us).
///
/// Linux reports ru_maxrss in kilobytes; ru_utime / ru_stime are timevals.
/// This is the only measurement available without a cgroup: production
/// mounts /sys/fs/cgroup read-only, so sandbox-rs never gets one and
/// `Sandbox::get_resource_usage` returns None there.
fn rusage_metrics(ru: &libc::rusage) -> (Option<u64>, Option<u64>) {
    let memory_peak = if ru.ru_maxrss > 0 {
        Some((ru.ru_maxrss as u64).saturating_mul(1024))
    } else {
        None
    };
    let to_us = |tv: &libc::timeval| -> u64 {
        (tv.tv_sec.max(0) as u64)
            .saturating_mul(1_000_000)
            .saturating_add(tv.tv_usec.max(0) as u64)
    };
    let cpu = to_us(&ru.ru_utime).saturating_add(to_us(&ru.ru_stime));
    let cpu_time_us = if cpu > 0 { Some(cpu) } else { None };
    (memory_peak, cpu_time_us)
}

/// Wait for the child and collect its rusage.
///
/// wait4 is the only syscall that hands back rusage: after the child is
/// reaped there is no /proc entry left to read, and with the cgroup
/// filesystem read-only this is the one source of memory/CPU numbers.
/// Same semantics as wait_for_child_detailed otherwise (128+signal for a
/// signalled child, Err only when the status is genuinely unknown).
fn wait_for_child_with_rusage(
    pid: Pid,
) -> Result<(i32, Option<i32>, Option<u64>, Option<u64>)> {
    loop {
        let mut status: libc::c_int = 0;
        // SAFETY: `ru` is a plain out-parameter filled by the kernel on success.
        let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
        // SAFETY: pid is a live child of this process; both out-pointers are
        // valid for the duration of the call.
        let rc = unsafe { libc::wait4(pid.as_raw(), &mut status, 0, &mut ru) };
        if rc < 0 {
            let err = nix::errno::Errno::last();
            if err == nix::errno::Errno::EINTR {
                continue;
            }
            return Err(SandboxError::Syscall(format!("waitpid failed: {}", err)));
        }
        if libc::WIFEXITED(status) {
            let (mem, cpu) = rusage_metrics(&ru);
            return Ok((libc::WEXITSTATUS(status), None, mem, cpu));
        }
        if libc::WIFSIGNALED(status) {
            let sig = libc::WTERMSIG(status);
            let (mem, cpu) = rusage_metrics(&ru);
            return Ok((128 + sig, Some(sig), mem, cpu));
        }
        // stopped / continued — keep waiting
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nix::unistd::{ForkResult, fork};

    #[test]
    fn test_process_config_default() {
        let config = ProcessConfig::default();
        assert!(config.program.is_empty());
        assert!(config.args.is_empty());
        assert!(config.rlimits.is_none());
        assert!(!config.use_user_namespace);
    }

    #[test]
    fn test_process_config_with_args() {
        let config = ProcessConfig {
            program: "echo".to_string(),
            args: vec!["hello".to_string(), "world".to_string()],
            ..Default::default()
        };

        assert_eq!(config.program, "echo");
        assert_eq!(config.args.len(), 2);
    }

    #[test]
    fn test_process_config_with_env() {
        let config = ProcessConfig {
            env: vec![("MY_VAR".to_string(), "my_value".to_string())],
            ..Default::default()
        };

        assert_eq!(config.env.len(), 1);
        assert_eq!(config.env[0].0, "MY_VAR");
    }

    #[test]
    fn test_process_result() {
        let result = ProcessResult {
            pid: Pid::from_raw(123),
            exit_status: 0,
            signal: None,
            exec_time_ms: 100,
            memory_peak: None,
            cpu_time_us: None,
        };

        assert_eq!(result.pid, Pid::from_raw(123));
        assert_eq!(result.exit_status, 0);
        assert!(result.signal.is_none());
        assert_eq!(result.exec_time_ms, 100);
    }

    #[test]
    fn test_process_result_with_signal() {
        let result = ProcessResult {
            pid: Pid::from_raw(456),
            exit_status: 0,
            signal: Some(9),
            exec_time_ms: 50,
            memory_peak: None,
            cpu_time_us: None,
        };

        assert!(result.signal.is_some());
        assert_eq!(result.signal.unwrap(), 9);
    }

    #[test]
    fn wait_for_child_returns_exit_status() {
        match unsafe { fork() } {
            Ok(ForkResult::Child) => {
                std::process::exit(42);
            }
            Ok(ForkResult::Parent { child }) => {
                let status = wait_for_child(child).unwrap();
                assert_eq!(status, 42);
            }
            Err(e) => panic!("fork failed: {}", e),
        }
    }

    #[test]
    fn process_executor_runs_program_without_namespaces() {
        let config = ProcessConfig {
            program: "/bin/echo".to_string(),
            args: vec!["sandbox".to_string()],
            env: vec![("TEST_EXEC".to_string(), "1".to_string())],
            ..Default::default()
        };

        let namespace = NamespaceConfig {
            pid: false,
            ipc: false,
            net: false,
            mount: false,
            uts: false,
            user: false,
        };

        let result = ProcessExecutor::execute(config, namespace).unwrap();
        assert_eq!(result.exit_status, 0);
    }

    #[test]
    fn execute_with_stream_disabled() {
        let config = ProcessConfig {
            program: "/bin/echo".to_string(),
            args: vec!["test_output".to_string()],
            ..Default::default()
        };

        let namespace = NamespaceConfig {
            pid: false,
            ipc: false,
            net: false,
            mount: false,
            uts: false,
            user: false,
        };

        let (result, stream) =
            ProcessExecutor::execute_with_stream(config, namespace, false).unwrap();
        assert_eq!(result.exit_status, 0);
        assert!(stream.is_none());
    }

    #[test]
    fn execute_with_stream_enabled() {
        let config = ProcessConfig {
            program: "/bin/echo".to_string(),
            args: vec!["streamed_output".to_string()],
            ..Default::default()
        };

        let namespace = NamespaceConfig {
            pid: false,
            ipc: false,
            net: false,
            mount: false,
            uts: false,
            user: false,
        };

        let (result, stream) =
            ProcessExecutor::execute_with_stream(config, namespace, true).unwrap();
        assert_eq!(result.exit_status, 0);
        assert!(stream.is_some());
    }

    #[test]
    fn resolve_program_path_uses_env_path() {
        let env = vec![("PATH".to_string(), "/bin:/usr/bin".to_string())];
        let resolved = resolve_program_path("ls", &env).unwrap();
        assert!(
            resolved.ends_with("/ls"),
            "expected ls in path, got {}",
            resolved
        );
    }

    #[test]
    fn resolve_program_path_reports_missing_binary() {
        let env = vec![("PATH".to_string(), "/nonexistent".to_string())];
        let err = resolve_program_path("definitely_missing_cmd", &env).unwrap_err();
        assert!(err.contains("command not found"));
    }

    #[test]
    fn wait_for_child_with_signal() {
        match unsafe { fork() } {
            Ok(ForkResult::Child) => {
                unsafe { libc::raise(libc::SIGTERM) };
                std::process::exit(1);
            }
            Ok(ForkResult::Parent { child }) => {
                let status = wait_for_child(child).unwrap();
                assert!(status > 0);
            }
            Err(e) => panic!("fork failed: {}", e),
        }
    }

    #[test]
    fn wait_for_child_detailed_reports_signal_and_code() {
        match unsafe { fork() } {
            Ok(ForkResult::Child) => {
                unsafe { libc::raise(libc::SIGTERM) };
                std::process::exit(1);
            }
            Ok(ForkResult::Parent { child }) => {
                let (code, signal) = wait_for_child_detailed(child).unwrap();
                assert_eq!(code, 128 + libc::SIGTERM);
                assert_eq!(signal, Some(libc::SIGTERM as i32));
            }
            Err(e) => panic!("fork failed: {}", e),
        }
    }
}
