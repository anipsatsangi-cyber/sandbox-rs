//! sandbox-seccomp: Seccomp BPF syscall filtering (no root required)
//!
//! This crate provides seccomp-based syscall filtering using BPF programs.
//! Seccomp does NOT require root - it only needs `PR_SET_NO_NEW_PRIVS`.

pub mod bpf;
pub mod profile;

#[cfg(target_arch = "x86_64")]
pub mod syscall_table;

#[cfg(target_arch = "aarch64")]
#[path = "syscall_table_aarch64.rs"]
pub mod syscall_table;

pub use bpf::SeccompBpf;
pub use profile::{SeccompFilter, SeccompProfile};
