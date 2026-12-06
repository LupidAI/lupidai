//! Shared types for the P.2a uprobe pipeline — BPF kernel side + userspace
//! consumer in `agentum-shield`. Mirrors the split that `agentum-ebpf-common`
//! uses for the TC + cgroup/connect4 pipeline.
//!
//! Must stay `no_std`-compatible — this crate is depended on by
//! `agentum-ebpf-uprobe` (target `bpfel-unknown-none`) and by
//! `agentum-shield` (userspace consumer on Linux).
//!
//! **Endpoint-only.** No cloud-gateway code may import this crate.
//! See memory `feedback_endpoint_gateway_zero_overlap`.

#![no_std]

/// Max plaintext bytes carried in one [`TlsPlaintextEvent`]. Matches
/// OpenSSL's default TLS record size (16 KiB). Larger `SSL_write` /
/// `SSL_read` buffers are split across multiple ringbuf events (the
/// userspace reassembler stitches them back together per `(pid, ssl_ptr)`
/// in P.2a.3).
///
/// Sized so one event fits in a single ringbuf allocation without
/// requiring an `__aligned_u64` fragment split. The BPF verifier only
/// tolerates a constant bound here — don't make it runtime-variable.
pub const MAX_CHUNK_BYTES: usize = 16 * 1024;

/// Direction flag on a [`TlsPlaintextEvent`].
///
/// `Write` = plaintext the **agent is sending TO** the LLM (captured at
/// `SSL_write` entry; buffer holds the cleartext before encryption).
/// `Read`  = plaintext the **LLM is returning TO** the agent (captured at
/// `SSL_read` exit; buffer holds the decrypted cleartext after the read).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Direction {
    Write = 0,
    Read = 1,
}

impl Direction {
    /// Convert from raw u8 wire value. Unknown values default to `Write`
    /// so a corrupted event doesn't cause undefined behavior — the
    /// reassembler just sees a possibly misclassified fragment and will
    /// discard it downstream.
    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => Direction::Read,
            _ => Direction::Write,
        }
    }
}

/// One unit of plaintext the BPF program captured at an `SSL_write` /
/// `SSL_read` hook. Emitted through a ringbuf map to the userspace
/// consumer in `agentum-shield::uprobe_consumer`.
///
/// **Memory layout:** `repr(C)` is mandatory — the BPF verifier and the
/// userspace `bytes_of` cast both require a stable layout. The struct is
/// deliberately ordered by descending alignment so there's no implicit
/// padding between fields; an explicit trailing padding region before
/// `data` keeps `data` 8-byte aligned.
///
/// **On-wire size:** `size_of::<TlsPlaintextEvent>()` is ~16.4 KiB. A
/// 4 MiB ringbuf holds ~250 events — plenty of headroom for bursty
/// `curl`-style clients. Overflow policy is "drop oldest + emit
/// AuditGap" (userspace consumer's job).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct TlsPlaintextEvent {
    /// Process ID that made the SSL_* call.
    pub pid: u32,
    /// Thread ID — sometimes useful when a single multithreaded agent
    /// has multiple concurrent SSL sessions.
    pub tid: u32,
    /// Kernel cgroup id from `bpf_get_current_cgroup_id()`. Userspace
    /// uses this to double-check cgroup scope even though the attach
    /// was already cgroup-filtered.
    pub cgroup_id: u64,
    /// Nanosecond timestamp from `bpf_ktime_get_ns()` (CLOCK_MONOTONIC).
    /// The stream reassembler orders fragments by this.
    pub timestamp_ns: u64,
    /// `SSL*` pointer from the caller's arg 1. Stable for the lifetime
    /// of the TLS connection — used by userspace to pair write/read
    /// fragments on the same session.
    pub ssl_ptr: u64,
    /// Bytes actually stored in `data` (≤ [`MAX_CHUNK_BYTES`]).
    pub data_len: u32,
    /// Direction (Write or Read) — see [`Direction`].
    pub direction: u8,
    /// Padding so `data` starts 8-byte aligned.
    pub _pad: [u8; 3],
    /// Plaintext payload. Only the first `data_len` bytes are valid;
    /// the rest are stale / uninitialized and must not be read by the
    /// userspace consumer.
    pub data: [u8; MAX_CHUNK_BYTES],
}

impl TlsPlaintextEvent {
    /// Userspace-only helper: returns the valid prefix as a slice.
    /// BPF code never calls this — it writes into `data` directly.
    #[cfg(feature = "userspace")]
    pub fn payload(&self) -> &[u8] {
        let len = (self.data_len as usize).min(MAX_CHUNK_BYTES);
        &self.data[..len]
    }

    /// Userspace-only helper: direction as typed enum.
    #[cfg(feature = "userspace")]
    pub fn dir(&self) -> Direction {
        Direction::from_u8(self.direction)
    }
}

// ─── V.2a — sched_process_exec tracepoint event ─────────────────────────────

/// Max bytes we capture from a process's argv. Most shell invocations
/// fit well under this. Oversized argvs get truncated + the event
/// carries `argv_truncated: true` so audit consumers know the raw
/// bytes are partial.
pub const MAX_ARGV_BYTES: usize = 1024;
/// Max bytes we capture from `bprm->filename` (the exe path).
pub const MAX_EXE_BYTES: usize = 256;

/// One event emitted by the BPF `sched_process_exec` tracepoint.
/// Delivered through a dedicated ringbuf (separate from the TLS
/// plaintext ringbuf in P.2a) so the userspace consumer can dispatch
/// each ringbuf to its own reassembler / auditor without a discriminator
/// byte.
///
/// **Not sensitive by default** — process argv is already visible to
/// anyone with `ps auxww` access to the host. The audit pipeline ships
/// the raw bytes (no blake3 hash) so operators can read what command
/// ran without needing a separate data store. Operators who treat
/// argv as sensitive can set `AGENTUM_EXEC_AUDIT_HASH_ARGV=1` to force
/// hashing in userspace before audit emit.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ProcessExecEvent {
    /// Pid of the newly-execed process (same as `getpid()` post-exec).
    pub pid: u32,
    /// Parent pid — who spawned this. Useful for correlating agent
    /// orchestrators (e.g. claude-code → bash).
    pub ppid: u32,
    /// UID of the real user.
    pub uid: u32,
    /// GID of the real user.
    pub gid: u32,
    /// Cgroup id from `bpf_get_current_cgroup_id()`. Userspace
    /// double-checks governed-cgroup membership as usual.
    pub cgroup_id: u64,
    /// Nanosecond timestamp from `bpf_ktime_get_ns()`.
    pub timestamp_ns: u64,
    /// Bytes actually populated in `exe_path` (≤ [`MAX_EXE_BYTES`]).
    pub exe_len: u32,
    /// Bytes actually populated in `argv` (≤ [`MAX_ARGV_BYTES`]).
    pub argv_len: u32,
    /// `true` if argv was longer than MAX_ARGV_BYTES (truncated).
    pub argv_truncated: u8,
    pub _pad: [u8; 3],
    /// `bprm->filename` — the exe path the kernel resolved. Raw bytes,
    /// UTF-8-ish but not validated. Userspace consumer lossy-decodes.
    pub exe_path: [u8; MAX_EXE_BYTES],
    /// Flattened argv with NUL separators between args. Matches the
    /// layout in `/proc/<pid>/cmdline`. Oversized argvs are truncated
    /// at an arg boundary where possible; if not possible, mid-arg.
    pub argv: [u8; MAX_ARGV_BYTES],
}

impl ProcessExecEvent {
    /// Userspace-only: return the exe path as a byte slice of exactly
    /// `exe_len` bytes (lossy decodes in the caller).
    #[cfg(feature = "userspace")]
    pub fn exe_bytes(&self) -> &[u8] {
        let len = (self.exe_len as usize).min(MAX_EXE_BYTES);
        &self.exe_path[..len]
    }

    /// Userspace-only: iterate over argv tokens split on NUL. The
    /// final token may or may not have a trailing NUL; we accept both.
    #[cfg(feature = "userspace")]
    pub fn argv_bytes(&self) -> &[u8] {
        let len = (self.argv_len as usize).min(MAX_ARGV_BYTES);
        &self.argv[..len]
    }

    /// Userspace-only: lossy-decode exe_path as UTF-8.
    #[cfg(feature = "userspace")]
    pub fn exe_str(&self) -> alloc::string::String {
        alloc::string::String::from_utf8_lossy(self.exe_bytes()).into_owned()
    }

    /// Userspace-only: split argv into Vec<String>. Truncates at
    /// `argv_len`; each token is NUL-separated in the raw buffer.
    #[cfg(feature = "userspace")]
    pub fn argv_strings(&self) -> alloc::vec::Vec<alloc::string::String> {
        self.argv_bytes()
            .split(|&b| b == 0)
            .filter(|t| !t.is_empty())
            .map(|t| alloc::string::String::from_utf8_lossy(t).into_owned())
            .collect()
    }
}

// We need alloc for userspace-only String helpers even though the crate
// is no_std. Gate it under the `userspace` feature so BPF builds stay
// alloc-free.
#[cfg(feature = "userspace")]
extern crate alloc;

#[cfg(all(test, feature = "userspace"))]
mod tests {
    use super::*;
    extern crate alloc;
    use alloc::vec;

    #[test]
    fn struct_size_is_bounded() {
        // Pin the ABI — any accidental change to the struct should
        // fail this test so we don't silently break the BPF↔userspace
        // wire format. Fixed-field region is 40 bytes (4+4+8+8+8+4+1+3
        // = pid+tid+cgroup+ts+ssl_ptr+len+dir+pad), plus the 16 KiB
        // chunk = 16424 bytes total.
        let sz = core::mem::size_of::<TlsPlaintextEvent>();
        assert_eq!(sz, 16 * 1024 + 40, "unexpected event size {sz}");
    }

    #[test]
    fn direction_from_u8_defaults_to_write() {
        assert_eq!(Direction::from_u8(0), Direction::Write);
        assert_eq!(Direction::from_u8(1), Direction::Read);
        assert_eq!(Direction::from_u8(42), Direction::Write);
    }

    #[test]
    fn payload_honors_data_len() {
        let mut ev = TlsPlaintextEvent {
            pid: 1,
            tid: 1,
            cgroup_id: 0,
            timestamp_ns: 0,
            ssl_ptr: 0,
            data_len: 5,
            direction: Direction::Write as u8,
            _pad: [0; 3],
            data: [0; MAX_CHUNK_BYTES],
        };
        ev.data[..5].copy_from_slice(b"hello");
        ev.data[5] = 0xFF; // stale byte that must not appear in payload
        assert_eq!(ev.payload(), b"hello");
    }

    #[test]
    fn process_exec_event_size_is_bounded() {
        // Pin the wire format size. Fixed fields + MAX_EXE + MAX_ARGV,
        // rounded up to 8-byte alignment because the struct contains
        // u64 members (cgroup_id + timestamp_ns). Nominal fixed region
        // is 44 bytes; u64 alignment rule pads the struct tail to 48.
        let sz = core::mem::size_of::<ProcessExecEvent>();
        // 4*u32 + 2*u64 + 2*u32 + u8 + 3-byte pad = 44 → aligned to 48
        // + exe_path 256 + argv 1024 = 1328
        assert_eq!(sz, 48 + MAX_EXE_BYTES + MAX_ARGV_BYTES);
    }

    #[test]
    fn process_exec_event_exe_and_argv_truncate() {
        let mut ev = ProcessExecEvent {
            pid: 1,
            ppid: 0,
            uid: 1000,
            gid: 1000,
            cgroup_id: 42,
            timestamp_ns: 1,
            exe_len: 7,
            argv_len: 12,
            argv_truncated: 0,
            _pad: [0; 3],
            exe_path: [0; MAX_EXE_BYTES],
            argv: [0; MAX_ARGV_BYTES],
        };
        ev.exe_path[..7].copy_from_slice(b"/bin/ls");
        // argv = "ls\0-la\0/tmp\0" — 12 bytes
        ev.argv[..12].copy_from_slice(b"ls\0-la\0/tmp\0");

        assert_eq!(ev.exe_bytes(), b"/bin/ls");
        assert_eq!(ev.argv_strings(), vec!["ls", "-la", "/tmp"]);
    }

    #[test]
    fn payload_truncates_to_max_chunk_when_len_lies() {
        let ev = TlsPlaintextEvent {
            pid: 0,
            tid: 0,
            cgroup_id: 0,
            timestamp_ns: 0,
            ssl_ptr: 0,
            // Corrupted event with a bogus data_len — defense in depth.
            data_len: (MAX_CHUNK_BYTES as u32) + 9999,
            direction: 0,
            _pad: [0; 3],
            data: [0xAA; MAX_CHUNK_BYTES],
        };
        assert_eq!(ev.payload().len(), MAX_CHUNK_BYTES);
    }
}
