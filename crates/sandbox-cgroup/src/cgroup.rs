//! Cgroup v2 management for resource limits

use nix::unistd::Pid;
use sandbox_core::{Result, SandboxError};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

const CGROUP_V2_ROOT: &str = "/sys/fs/cgroup";

/// Cgroup v2 resource limits configuration
#[derive(Debug, Clone, Default)]
pub struct CgroupConfig {
    pub memory_limit: Option<u64>,
    /// Swap-only ceiling (memory.swap.max). With a swapfile in the image, a
    /// memory.max without this lets the tree spill into swap and thrash the
    /// whole VM instead of OOM-killing itself. None leaves the kernel
    /// default ("max").
    pub swap_max: Option<u64>,
    pub cpu_weight: Option<u32>,
    pub cpu_quota: Option<u64>,
    pub cpu_period: Option<u64>,
    pub max_pids: Option<u32>,
    /// memory.oom.group: kill every task in the cgroup together when it
    /// OOMs. Set on per-exec LEAVES only — without it the kernel picks one
    /// victim and the survivors keep allocating, so a memory bomb leaves a
    /// half-dead tree that still answers. Never set on the shared pool: one
    /// exec's bomb must not kill every other exec in the pool.
    pub oom_group: Option<bool>,
}

impl CgroupConfig {
    pub fn with_memory(limit: u64) -> Self {
        Self {
            memory_limit: Some(limit),
            ..Default::default()
        }
    }

    pub fn with_cpu_quota(quota: u64, period: u64) -> Self {
        Self {
            cpu_quota: Some(quota),
            cpu_period: Some(period),
            ..Default::default()
        }
    }

    pub fn validate(&self) -> Result<()> {
        if let Some(limit) = self.memory_limit
            && limit == 0
        {
            return Err(SandboxError::InvalidConfig(
                "Memory limit must be greater than 0".to_string(),
            ));
        }
        if let Some(weight) = self.cpu_weight
            && (!(100..=10000).contains(&weight))
        {
            return Err(SandboxError::InvalidConfig(
                "CPU weight must be between 100-10000".to_string(),
            ));
        }
        Ok(())
    }
}

/// Cgroup v2 interface
pub struct Cgroup {
    path: PathBuf,
    pid: Pid,
}

fn cgroup_root_path() -> PathBuf {
    std::env::var("SANDBOX_CGROUP_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(CGROUP_V2_ROOT))
}

/// Write one cgroup control file. The file must already exist: the kernel
/// exposes control files when the owning controller is enabled, and a
/// missing file is a deployment fact, not something to create.
fn write_control(path: &Path, content: &str) -> Result<()> {
    let mut file = fs::OpenOptions::new().write(true).open(path).map_err(|e| {
        SandboxError::Cgroup(format!("Failed to open {}: {}", path.display(), e))
    })?;
    write!(file, "{}", content).map_err(|e| {
        SandboxError::Cgroup(format!("Failed to write to {}: {}", path.display(), e))
    })?;
    Ok(())
}

/// Apply a limit set to an existing cgroup directory. Shared by leaf groups
/// and the shared pool parent.
fn apply_config_at(path: &Path, config: &CgroupConfig) -> Result<()> {
    config.validate()?;
    if let Some(memory) = config.memory_limit {
        write_control(&path.join("memory.max"), &memory.to_string())?;
    }
    if let Some(swap) = config.swap_max {
        // Swap-only ceiling. The file is absent on kernels without swap
        // accounting; the memory bound still holds there, so skip instead
        // of failing the whole limit set.
        let file = path.join("memory.swap.max");
        if file.exists() {
            write_control(&file, &swap.to_string())?;
        }
    }
    if let Some(group) = config.oom_group {
        // Older kernels without OOM group support simply lack the file.
        let file = path.join("memory.oom.group");
        if file.exists() {
            write_control(&file, if group { "1" } else { "0" })?;
        }
    }
    if let Some(weight) = config.cpu_weight {
        write_control(&path.join("cpu.weight"), &weight.to_string())?;
    }
    if let Some(quota) = config.cpu_quota {
        let period = config.cpu_period.unwrap_or(100_000);
        let value = if quota == u64::MAX {
            "max".to_string()
        } else {
            format!("{} {}", quota, period)
        };
        write_control(&path.join("cpu.max"), &value)?;
    }
    if let Some(max_pids) = config.max_pids {
        write_control(&path.join("pids.max"), &max_pids.to_string())?;
    }
    Ok(())
}

/// A shared parent cgroup that aggregates every per-exec limit group.
///
/// Leaf groups created directly under the cgroup root are siblings of the
/// service's own container cgroup, so nothing bounds their SUM: two runs at
/// 60 % of RAM each (or background jobs) can exhaust guest RAM and invite
/// the kernel OOM killer to pick its own victim. The pool carries the
/// aggregate memory/pids ceiling; each exec leaf is created inside it. The
/// kernel requires the pool to hold no processes for it to enable
/// controllers for its children — it is created empty and only ever gains
/// leaf groups. Never deleted: it is a stable kernel object for the service
/// lifetime, like the cgroup root itself.
pub struct SharedCgroup {
    path: PathBuf,
}

impl SharedCgroup {
    /// Ensure the shared pool exists under the cgroup root and enforce
    /// `config` on the whole subtree.
    pub fn ensure(name: &str, config: &CgroupConfig) -> Result<Self> {
        Self::ensure_at(&cgroup_root_path(), name, config)
    }

    /// Testable form with an explicit root.
    pub fn ensure_at(root: &Path, name: &str, config: &CgroupConfig) -> Result<Self> {
        let path = root.join(name);
        fs::create_dir_all(&path).map_err(|e| {
            SandboxError::Cgroup(format!(
                "Failed to create cgroup directory {}: {}",
                path.display(),
                e
            ))
        })?;
        apply_config_at(&path, config)?;
        // Enable the controllers leaf groups need. The root delegates them
        // (vminitd writes "+cpu +cpuset +io +memory +pids" to the root
        // subtree_control); a pool with member processes could not do this,
        // and this one is freshly created and empty.
        let control = path.join("cgroup.subtree_control");
        if control.exists() {
            write_control(&control, "+memory +pids")?;
        }
        Ok(Self { path })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Create a leaf limit group. The leaf's `Drop` deletes only the leaf.
    pub fn create_child(&self, name: &str, pid: Pid) -> Result<Cgroup> {
        Cgroup::new_in(&self.path, name, pid)
    }
}

/// Try to find a delegated cgroup for the current unprivileged user
pub fn find_delegated_cgroup() -> Option<PathBuf> {
    let uid = unsafe { libc::geteuid() };
    if uid == 0 {
        return Some(PathBuf::from(CGROUP_V2_ROOT));
    }

    let user_slice = format!("/sys/fs/cgroup/user.slice/user-{}.slice", uid);
    let path = PathBuf::from(&user_slice);

    if !path.exists() {
        return None;
    }

    // Check if we can write to the cgroup directory
    let test_path = path.join("sandbox-cgroup-probe");
    match std::fs::create_dir(&test_path) {
        Ok(()) => {
            let _ = std::fs::remove_dir(&test_path);
            Some(path)
        }
        Err(_) => None,
    }
}

impl Cgroup {
    pub fn new(name: &str, pid: Pid) -> Result<Self> {
        Self::new_in(&cgroup_root_path(), name, pid)
    }

    /// Create a leaf cgroup directory under an explicit parent. Used for
    /// per-exec groups under the shared pool; `Drop` deletes only the leaf.
    pub fn new_in(parent: &Path, name: &str, pid: Pid) -> Result<Self> {
        let cgroup_path = parent.join(name);
        fs::create_dir_all(&cgroup_path).map_err(|e| {
            SandboxError::Cgroup(format!(
                "Failed to create cgroup directory {}: {}",
                cgroup_path.display(),
                e
            ))
        })?;
        Ok(Self {
            path: cgroup_path,
            pid,
        })
    }

    pub fn apply_config(&self, config: &CgroupConfig) -> Result<()> {
        apply_config_at(&self.path, config)
    }

    pub fn add_process(&self, pid: Pid) -> Result<()> {
        let procs_file = self.path.join("cgroup.procs");
        self.write_file(&procs_file, &pid.as_raw().to_string())
    }

    pub fn get_memory_usage(&self) -> Result<u64> {
        self.read_file_u64(&self.path.join("memory.current"))
    }

    pub fn get_memory_limit(&self) -> Result<u64> {
        self.read_file_u64(&self.path.join("memory.max"))
    }

    pub fn get_cpu_usage(&self) -> Result<u64> {
        let cpu_file = self.path.join("cpu.stat");
        let content = fs::read_to_string(&cpu_file).map_err(|e| {
            SandboxError::Cgroup(format!("Failed to read {}: {}", cpu_file.display(), e))
        })?;
        for line in content.lines() {
            if line.starts_with("usage_usec") {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 2 {
                    return parts[1].parse::<u64>().map_err(|e| {
                        SandboxError::Cgroup(format!("Failed to parse CPU usage: {}", e))
                    });
                }
            }
        }
        Ok(0)
    }

    /// Read the cgroup v2 `oom_kill` counter from `memory.events`.
    ///
    /// The counter is cumulative for the lifetime of the cgroup, so callers
    /// that want "did an OOM kill happen during THIS run" should take a
    /// baseline before exec and compare after. An error means the file could
    /// not be read (kernel too old, cgroup already removed) — callers should
    /// treat that as "unknown", not as zero.
    pub fn get_oom_kills(&self) -> Result<u64> {
        let events_file = self.path.join("memory.events");
        let content = fs::read_to_string(&events_file).map_err(|e| {
            SandboxError::Cgroup(format!(
                "Failed to read {}: {}",
                events_file.display(),
                e
            ))
        })?;
        for line in content.lines() {
            if line.starts_with("oom_kill") {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 2 {
                    return parts[1].parse::<u64>().map_err(|e| {
                        SandboxError::Cgroup(format!(
                            "Failed to parse oom_kill counter: {}",
                            e
                        ))
                    });
                }
            }
        }
        Ok(0)
    }

    pub fn exists(&self) -> bool {
        self.path.exists()
    }
    /// Directory this cgroup owns. Callers hand it to a spawned process so
    /// the process can join it early (see ProcessConfig::cgroup_path).
    pub fn path(&self) -> &Path {
        &self.path
    }
    pub fn pid(&self) -> Pid {
        self.pid
    }

    pub fn delete(&self) -> Result<()> {
        match fs::remove_dir(&self.path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(SandboxError::Cgroup(format!(
                "Failed to delete cgroup {}: {}",
                self.path.display(),
                e
            ))),
        }
    }

    fn write_file(&self, path: &Path, content: &str) -> Result<()> {
        let mut file = fs::OpenOptions::new().write(true).open(path).map_err(|e| {
            SandboxError::Cgroup(format!("Failed to open {}: {}", path.display(), e))
        })?;
        write!(file, "{}", content).map_err(|e| {
            SandboxError::Cgroup(format!("Failed to write to {}: {}", path.display(), e))
        })?;
        Ok(())
    }

    fn read_file_u64(&self, path: &Path) -> Result<u64> {
        let content = fs::read_to_string(path).map_err(|e| {
            SandboxError::Cgroup(format!("Failed to read {}: {}", path.display(), e))
        })?;
        content
            .trim()
            .parse::<u64>()
            .map_err(|e| SandboxError::Cgroup(format!("Failed to parse value: {}", e)))
    }

    /// Create a Cgroup backed by an arbitrary directory path (for testing)
    #[doc(hidden)]
    pub fn for_testing(path: PathBuf) -> Self {
        Self {
            path,
            pid: Pid::from_raw(0),
        }
    }
}

impl Drop for Cgroup {
    fn drop(&mut self) {
        let _ = self.delete();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn prepare_cgroup_dir() -> (tempfile::TempDir, PathBuf) {
        let tmp = tempdir().unwrap();
        let path = tmp.path().join("cgroup-test");
        fs::create_dir_all(&path).unwrap();
        for file in &[
            "memory.max",
            "memory.current",
            "memory.swap.max",
            "memory.oom.group",
            "cpu.weight",
            "cpu.max",
            "cpu.stat",
            "pids.max",
            "cgroup.procs",
        ] {
            fs::write(path.join(file), "0").unwrap();
        }
        fs::write(path.join("cpu.stat"), "usage_usec 0\n").unwrap();
        fs::write(path.join("memory.current"), "0\n").unwrap();
        (tmp, path)
    }

    #[test]
    fn test_cgroup_config_default() {
        let config = CgroupConfig::default();
        assert!(config.memory_limit.is_none());
    }

    #[test]
    fn test_cgroup_config_validate() {
        assert!(CgroupConfig::default().validate().is_ok());
        assert!(
            CgroupConfig {
                memory_limit: Some(0),
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            CgroupConfig {
                cpu_weight: Some(50),
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            CgroupConfig {
                cpu_weight: Some(100),
                ..Default::default()
            }
            .validate()
            .is_ok()
        );
    }

    #[test]
    fn test_cgroup_apply_config_writes_files() {
        let (_tmp, path) = prepare_cgroup_dir();
        let cgroup = Cgroup::for_testing(path.clone());
        let config = CgroupConfig {
            memory_limit: Some(2048),
            swap_max: Some(0),
            cpu_weight: Some(500),
            cpu_quota: Some(50_000),
            cpu_period: Some(100_000),
            max_pids: Some(32),
            oom_group: Some(true),
        };
        cgroup.apply_config(&config).unwrap();
        assert_eq!(
            fs::read_to_string(path.join("memory.max")).unwrap().trim(),
            "2048"
        );
        // An OOM in a leaf kills the whole exec tree, not one survivor.
        assert_eq!(
            fs::read_to_string(path.join("memory.oom.group"))
                .unwrap()
                .trim(),
            "1"
        );
        // Swap-only ceiling: keeps the memory bound from degrading into a
        // swap-thrash livelock once the image ships a swapfile.
        assert_eq!(
            fs::read_to_string(path.join("memory.swap.max"))
                .unwrap()
                .trim(),
            "0"
        );
        assert_eq!(
            fs::read_to_string(path.join("cpu.weight")).unwrap().trim(),
            "500"
        );
        assert_eq!(
            fs::read_to_string(path.join("cpu.max")).unwrap().trim(),
            "50000 100000"
        );
        assert_eq!(
            fs::read_to_string(path.join("pids.max")).unwrap().trim(),
            "32"
        );
    }

    #[test]
    fn test_shared_group_enforces_pool_and_enables_children() {
        // A shared pool bounds the SUM of every exec tree: leaves living
        // directly under the cgroup root had no aggregate ceiling at all.
        let (_tmp, path) = prepare_cgroup_dir();
        fs::write(path.join("cgroup.subtree_control"), "").unwrap();
        let root = path.parent().unwrap();
        let shared = SharedCgroup::ensure_at(
            root,
            "cgroup-test",
            &CgroupConfig {
                memory_limit: Some(1024),
                swap_max: Some(0),
                max_pids: Some(4096),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(shared.path(), path.as_path());
        assert_eq!(
            fs::read_to_string(path.join("memory.max")).unwrap().trim(),
            "1024"
        );
        assert_eq!(
            fs::read_to_string(path.join("memory.swap.max"))
                .unwrap()
                .trim(),
            "0"
        );
        assert_eq!(
            fs::read_to_string(path.join("pids.max")).unwrap().trim(),
            "4096"
        );
        // Children inherit the aggregate bound only when the pool delegates
        // the controllers to them.
        assert_eq!(
            fs::read_to_string(path.join("cgroup.subtree_control"))
                .unwrap()
                .trim(),
            "+memory +pids"
        );
        let child = shared.create_child("leaf", Pid::from_raw(1)).unwrap();
        assert_eq!(child.path(), path.join("leaf"));
        assert!(path.join("leaf").is_dir());
    }

    #[test]
    fn test_swap_limit_missing_file_is_ignored() {
        // Kernels without swap accounting have no memory.swap.max; the
        // memory bound still holds, so this must not fail the exec.
        let (_tmp, path) = prepare_cgroup_dir();
        fs::remove_file(path.join("memory.swap.max")).unwrap();
        let cgroup = Cgroup::for_testing(path);
        cgroup
            .apply_config(&CgroupConfig {
                memory_limit: Some(2048),
                swap_max: Some(0),
                ..Default::default()
            })
            .unwrap();
    }

    #[test]
    fn test_cgroup_resource_readers() {
        let (_tmp, path) = prepare_cgroup_dir();
        fs::write(path.join("memory.current"), "4096").unwrap();
        fs::write(path.join("cpu.stat"), "usage_usec 900\n").unwrap();
        let cgroup = Cgroup::for_testing(path);
        assert_eq!(cgroup.get_memory_usage().unwrap(), 4096);
        assert_eq!(cgroup.get_cpu_usage().unwrap(), 900);
    }

    #[test]
    fn test_cgroup_oom_kill_reader_parses_counter() {
        let (_tmp, path) = prepare_cgroup_dir();
        fs::write(
            path.join("memory.events"),
            "anon 0\nfile 0\nom 2\noom_kill 3\n",
        )
        .unwrap();
        let cgroup = Cgroup::for_testing(path);
        assert_eq!(cgroup.get_oom_kills().unwrap(), 3);
    }

    #[test]
    fn test_cgroup_oom_kill_reader_zero_when_no_kills() {
        let (_tmp, path) = prepare_cgroup_dir();
        fs::write(path.join("memory.events"), "anon 0\nfile 0\nom 0\noom_kill 0\n").unwrap();
        let cgroup = Cgroup::for_testing(path);
        assert_eq!(cgroup.get_oom_kills().unwrap(), 0);
    }

    #[test]
    fn test_cgroup_oom_kill_reader_errors_when_file_missing() {
        let (_tmp, path) = prepare_cgroup_dir();
        let cgroup = Cgroup::for_testing(path);
        assert!(cgroup.get_oom_kills().is_err());
    }
}
