//! Agentum eBPF uprobe — OpenSSL `SSL_write` / `SSL_read` plaintext capture.
//!
//! # What this does (P.2a.2)
//!
//! Four BPF programs attached via userspace to a libssl.so in a target
//! process. On every `SSL_write` and `SSL_read` call we read the plaintext
//! buffer out of user memory with `bpf_probe_read_user`, build a
//! [`TlsPlaintextEvent`], and push it through a RingBuf map to the
//! userspace consumer in `agentum-shield::uprobe_consumer`.
//!
//! ## The write side is simpler than the read side
//!
//! `SSL_write(ssl, buf, num)` — plaintext lives at `buf` on entry. We
//! read it there (uprobe) and submit the event. No pairing needed.
//!
//! `SSL_read(ssl, buf, num)` — on entry `buf` is the caller's *empty*
//! output buffer; plaintext only appears in it AFTER the call returns,
//! and the actual byte count is `SSL_read`'s return value (not `num`,
//! which is the caller's *capacity*). So we:
//!
//! 1. On **entry**, stash `(ssl_ptr, buf_ptr)` in `SSL_READ_SCRATCH`
//!    keyed by `(pid << 32) | tid` — unique per in-flight read call.
//! 2. On **exit** (uretprobe), look up the stash, read `retval` bytes
//!    from `buf_ptr`, submit the event, drop the stash entry.
//!
//! ## Per-CPU scratch for stack-size escape
//!
//! The BPF verifier caps stack frames at 512 bytes. [`TlsPlaintextEvent`]
//! is ~16 KiB. We can't allocate one on the stack. Instead we ask the
//! ringbuf for a reservation (the data sits in the ring buffer, not on
//! our stack), then write fields directly into the reservation via
//! pointer indirection.
//!
//! ## Cgroup scope
//!
//! Attach is cgroup-filtered at the userspace layer — the BPF code
//! doesn't filter; it trusts that only agent pids have been attached.
//! Event still carries `cgroup_id` so the userspace consumer can
//! double-check.
//!
//! ## Safety
//!
//! - Every pointer dereference goes through `bpf_probe_read_user_*`;
//!   raw `&*ptr` reads would be rejected by the verifier.
//! - `data_len` is clamped to `MAX_CHUNK_BYTES` before the read so the
//!   verifier has a constant bound.
//! - On any error (ringbuf full, probe_read failure, scratch miss)
//!   the program returns 0 (no action) — we NEVER block an SSL call.

#![no_std]
#![no_main]

use aya_ebpf::{
    helpers::{
        bpf_get_current_pid_tgid, bpf_get_current_uid_gid, bpf_ktime_get_ns,
        bpf_probe_read_kernel_str_bytes, bpf_probe_read_user_buf,
    },
    macros::{map, tracepoint, uprobe, uretprobe},
    maps::{PerCpuHashMap, RingBuf},
    programs::{ProbeContext, RetProbeContext, TracePointContext},
    EbpfContext,
};
use aya_log_ebpf::debug;

use agentum_ebpf_uprobe_common::{
    Direction, ProcessExecEvent, TlsPlaintextEvent, MAX_CHUNK_BYTES, MAX_EXE_BYTES,
};

// ─── Maps ─────────────────────────────────────────────────────────────────────

/// Ringbuf used to ship [`TlsPlaintextEvent`]s from the kernel to the
/// userspace consumer. Size chosen to hold ~250 events (16424 bytes each)
/// before requiring the consumer to drain. Bursty workloads (file-upload
/// sized `SSL_write` on fast local LLMs) are the dominant sizing pressure
/// — the consumer drops oldest + emits `AuditGap` on overflow rather
/// than back-pressuring the target.
#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(4 * 1024 * 1024, 0);

/// V.2a — dedicated ringbuf for `sched_process_exec` events.
///
/// Sized at 1 MiB — one [`ProcessExecEvent`] is 1328 bytes, so this
/// holds ~780 events before backpressure. Exec events are far rarer
/// than TLS plaintext chunks (one per `execve(2)` syscall on the host,
/// vs. many per HTTP body), so a smaller ring is fine. Keeping it
/// separate from `EVENTS` means the userspace consumer can dispatch
/// each ringbuf to its own drain task without a discriminator byte.
#[map]
static PROCESS_EXEC_EVENTS: RingBuf = RingBuf::with_byte_size(1 * 1024 * 1024, 0);

/// Per-CPU scratch map pairing `SSL_read` entry with its uretprobe.
/// Keyed by `(pid_tgid = (pid << 32) | tid)`; value stores the user-
/// space buffer pointer we'll read on exit. Per-CPU because a single
/// pid+tid is pinned to one CPU for the duration of a syscall — no
/// cross-CPU migration within the entry/exit window.
#[map]
static SSL_READ_SCRATCH: PerCpuHashMap<u64, ReadScratch> =
    PerCpuHashMap::with_max_entries(10_240, 0);

/// One entry in [`SSL_READ_SCRATCH`]. Kept minimal — BPF stack budget
/// on each entry/exit run is tight.
///
/// Used for BOTH `SSL_read` and `SSL_read_ex`. They differ in how we
/// get the "bytes actually read" count on exit:
///
/// - `SSL_read`: return value (retval) is the count.
/// - `SSL_read_ex`: return value is success/failure; the count lives
///   at `*readbytes_ptr`. `SSL_read_ex`'s 4th arg is `size_t *readbytes`
///   passed in rcx. We stash that pointer here and dereference it on
///   exit via `bpf_probe_read_user`.
///
/// `readbytes_ptr == 0` signals the non-`_ex` path on exit.
#[repr(C)]
#[derive(Clone, Copy)]
struct ReadScratch {
    /// `SSL*` arg to `SSL_read(_ex)`. Stable for the connection's
    /// lifetime — userspace uses it to correlate write/read streams
    /// on the same TLS session.
    ssl_ptr: u64,
    /// Caller's output buffer pointer (`rsi`). On exit we read from
    /// this address.
    buf_ptr: u64,
    /// For `SSL_read_ex`: pointer to `size_t *readbytes` (arg 4, `rcx`).
    /// For `SSL_read`: zero — fall through to retval-based count.
    readbytes_ptr: u64,
}

// ─── SSL_write ────────────────────────────────────────────────────────────────
//
// Plaintext direction: agent → LLM. Entry probe is the hook — the buffer
// passed in `rsi` holds cleartext before rustls/OpenSSL encrypts it.
//
// ABI (System V x86_64):
//   rdi = SSL *ssl
//   rsi = const void *buf
//   rdx = int num

/// Entry probe for `SSL_write`. Captures plaintext from the caller's
/// buffer and ships it via the ringbuf.
#[uprobe]
pub fn ssl_write_enter(ctx: ProbeContext) -> u32 {
    let _ = try_emit_write(&ctx);
    0
}

fn try_emit_write(ctx: &ProbeContext) -> Result<(), i64> {
    let ssl_ptr: u64 = ctx.arg(0).ok_or(1_i64)?;
    let buf_ptr: u64 = ctx.arg(1).ok_or(2_i64)?;
    let num: i64 = ctx.arg(2).ok_or(3_i64)?;
    emit(ssl_ptr, buf_ptr, num, Direction::Write)
}

/// Exit probe for `SSL_write` — kept for symmetry with the read pair
/// and because userspace counts attach success by 4 programs landing,
/// but the body is intentionally a no-op today. Future sprints can
/// enrich with retcode-based drop policy.
#[uretprobe]
pub fn ssl_write_exit(ctx: RetProbeContext) -> u32 {
    debug!(&ctx, "agentum_ebpf_uprobe: ssl_write_exit (no-op)");
    0
}

// ─── SSL_read ─────────────────────────────────────────────────────────────────
//
// Plaintext direction: LLM → agent. On entry the caller's buf is empty;
// after the function returns the buf holds decrypted plaintext with
// length == return value. We need both probes.

/// Entry probe for `SSL_read` — stash the (ssl, buf) pair for the exit
/// probe.
#[uprobe]
pub fn ssl_read_enter(ctx: ProbeContext) -> u32 {
    let _ = try_stash_read(&ctx);
    0
}

fn try_stash_read(ctx: &ProbeContext) -> Result<(), i64> {
    let ssl_ptr: u64 = ctx.arg(0).ok_or(1_i64)?;
    let buf_ptr: u64 = ctx.arg(1).ok_or(2_i64)?;
    let pid_tgid = bpf_get_current_pid_tgid();
    let scratch = ReadScratch {
        ssl_ptr,
        buf_ptr,
        readbytes_ptr: 0, // non-_ex; exit reads retval
    };
    SSL_READ_SCRATCH
        .insert(&pid_tgid, &scratch, 0)
        .map_err(|_| 3_i64)
}

/// Exit probe for `SSL_read`. Reads the plaintext out of the stashed
/// buffer and ships it via the ringbuf.
#[uretprobe]
pub fn ssl_read_exit(ctx: RetProbeContext) -> u32 {
    let _ = try_emit_read(&ctx);
    0
}

fn try_emit_read(ctx: &RetProbeContext) -> Result<(), i64> {
    let pid_tgid = bpf_get_current_pid_tgid();
    let scratch = unsafe {
        let p = SSL_READ_SCRATCH.get(&pid_tgid).ok_or(1_i64)?;
        *p
    };
    // Drop the scratch entry first so we don't leak on any downstream
    // error path. `remove` on a per-cpu map is cheap.
    let _ = SSL_READ_SCRATCH.remove(&pid_tgid);

    let retval: i64 = ctx.ret().ok_or(2_i64)?;

    // Bytes-read count depends on which syscall ran:
    // - SSL_read: retval is the count directly; ≤0 = error/EOF
    // - SSL_read_ex: retval is 1 on success / 0 on failure; count
    //   lives at *readbytes_ptr (u64 size_t)
    let len: i64 = if scratch.readbytes_ptr == 0 {
        // Non-_ex path.
        if retval <= 0 {
            return Ok(());
        }
        retval
    } else {
        // _ex path. retval == 1 means success; 0 means error/EOF.
        if retval != 1 {
            return Ok(());
        }
        let count: u64 = unsafe {
            match aya_ebpf::helpers::bpf_probe_read_user::<u64>(
                scratch.readbytes_ptr as *const u64,
            ) {
                Ok(v) => v,
                Err(_) => return Ok(()),
            }
        };
        if count == 0 {
            return Ok(());
        }
        // Cap at i64::MAX to avoid sign issues before the emit()
        // clamp to MAX_CHUNK_BYTES.
        core::cmp::min(count, i64::MAX as u64) as i64
    };

    emit(scratch.ssl_ptr, scratch.buf_ptr, len, Direction::Read)
}

// ─── SSL_write_ex (OpenSSL 1.1.1+, 3.0 canonical) ─────────────────────────────
//
// ABI (System V x86_64):
//   rdi = SSL *ssl
//   rsi = const void *buf       ← plaintext at entry (same as SSL_write)
//   rdx = size_t num             ← caller's content length
//   rcx = size_t *written        ← out-param — bytes actually written
//
// At ENTRY the plaintext is already in buf just like `SSL_write`, so
// we can emit immediately using `num` as the length. We don't need
// the exit probe to know the actual-bytes-written count for the
// purpose of capturing plaintext.

/// Entry probe for `SSL_write_ex`. Plaintext direction: agent → LLM.
#[uprobe]
pub fn ssl_write_ex_enter(ctx: ProbeContext) -> u32 {
    let _ = try_emit_write_ex(&ctx);
    0
}

fn try_emit_write_ex(ctx: &ProbeContext) -> Result<(), i64> {
    let ssl_ptr: u64 = ctx.arg(0).ok_or(1_i64)?;
    let buf_ptr: u64 = ctx.arg(1).ok_or(2_i64)?;
    let num: u64 = ctx.arg(2).ok_or(3_i64)?;
    emit(
        ssl_ptr,
        buf_ptr,
        core::cmp::min(num, i64::MAX as u64) as i64,
        Direction::Write,
    )
}

/// Exit probe for `SSL_write_ex`. No-op for now — kept so aya's
/// attach loop always sees 4+4 programs and the userspace attach
/// count semantics stay consistent.
#[uretprobe]
pub fn ssl_write_ex_exit(ctx: RetProbeContext) -> u32 {
    debug!(&ctx, "agentum_ebpf_uprobe: ssl_write_ex_exit (no-op)");
    0
}

// ─── SSL_read_ex (OpenSSL 1.1.1+, 3.0 canonical) ──────────────────────────────
//
// ABI (System V x86_64):
//   rdi = SSL *ssl
//   rsi = void *buf              ← filled on exit
//   rdx = size_t num              ← capacity
//   rcx = size_t *readbytes       ← out-param — bytes actually read
//
// At ENTRY: stash (ssl_ptr, buf_ptr, readbytes_ptr).
// At EXIT:  retval == 1 = success; read *readbytes_ptr to get count,
//           then read `count` bytes from buf. Reuses SSL_READ_SCRATCH
//           + the `try_emit_read` exit path via the readbytes_ptr
//           discriminator on `ReadScratch`.

/// Entry probe for `SSL_read_ex`.
#[uprobe]
pub fn ssl_read_ex_enter(ctx: ProbeContext) -> u32 {
    let _ = try_stash_read_ex(&ctx);
    0
}

fn try_stash_read_ex(ctx: &ProbeContext) -> Result<(), i64> {
    let ssl_ptr: u64 = ctx.arg(0).ok_or(1_i64)?;
    let buf_ptr: u64 = ctx.arg(1).ok_or(2_i64)?;
    // readbytes is arg 3 (rcx) — the *writeback* pointer for the
    // actual-bytes-read count. We dereference it on exit.
    let readbytes_ptr: u64 = ctx.arg(3).ok_or(4_i64)?;
    let pid_tgid = bpf_get_current_pid_tgid();
    let scratch = ReadScratch {
        ssl_ptr,
        buf_ptr,
        readbytes_ptr,
    };
    SSL_READ_SCRATCH
        .insert(&pid_tgid, &scratch, 0)
        .map_err(|_| 5_i64)
}

/// Exit probe for `SSL_read_ex`. Shares `try_emit_read` — the
/// `readbytes_ptr` discriminator on `ReadScratch` tells us which
/// count-path to take.
#[uretprobe]
pub fn ssl_read_ex_exit(ctx: RetProbeContext) -> u32 {
    let _ = try_emit_read(&ctx);
    0
}

// ─── Emission ─────────────────────────────────────────────────────────────────

/// Shared emission path for write + read.
#[inline(always)]
fn emit(ssl_ptr: u64, buf_ptr: u64, reported_len: i64, direction: Direction) -> Result<(), i64> {
    // Clamp length to our chunk cap. Negative / zero = nothing to emit.
    if reported_len <= 0 {
        return Ok(());
    }
    let len = core::cmp::min(reported_len as usize, MAX_CHUNK_BYTES);

    let mut entry = match EVENTS.reserve::<TlsPlaintextEvent>(0) {
        Some(e) => e,
        None => return Err(10_i64),
    };

    let pid_tgid = bpf_get_current_pid_tgid();
    let pid = (pid_tgid >> 32) as u32;
    let tid = pid_tgid as u32;
    let cgroup_id = unsafe { aya_ebpf::helpers::bpf_get_current_cgroup_id() };
    let timestamp_ns = unsafe { bpf_ktime_get_ns() };

    // Safety: `entry.as_mut_ptr()` points into the ringbuf reservation.
    // We write every field before commit; the trailing `data` tail
    // past `data_len` stays uninitialized but the userspace consumer
    // uses `payload()` which truncates to `data_len`.
    unsafe {
        let ptr = entry.as_mut_ptr();
        (*ptr).pid = pid;
        (*ptr).tid = tid;
        (*ptr).cgroup_id = cgroup_id;
        (*ptr).timestamp_ns = timestamp_ns;
        (*ptr).ssl_ptr = ssl_ptr;
        (*ptr).data_len = len as u32;
        (*ptr).direction = direction as u8;
        (*ptr)._pad = [0; 3];

        // bpf_probe_read_user_buf copies up to dst.len() bytes from
        // the user pointer. We bound dst by constant-indexing into
        // the reservation's `data` field for a verifier-friendly slice.
        let data_slice = core::slice::from_raw_parts_mut((*ptr).data.as_mut_ptr(), len);
        if bpf_probe_read_user_buf(buf_ptr as *const u8, data_slice).is_err() {
            // Discard the reservation — can't call submit without the
            // data, can't zero the length cleanly in a way the
            // verifier likes, so drop the allocation.
            entry.discard(0);
            return Err(11_i64);
        }
    }

    entry.submit(0);
    Ok(())
}

// ─── P.2b.3 — rustls `CommonState::buffer_plaintext` uprobe ─────────────────
//
// Hook target: the function that every `conn.writer().write()` call in a
// rustls-linked Rust binary funnels through, BEFORE the plaintext is
// encrypted. Resolved by `agentum-tls-probe-resolver::rustls` (symtab or
// pattern-fingerprint path) — see docs/sprints/P.2b.{1,2}.md.
//
// ## ABI (x86_64 SysV)
//
//   rdi = &mut CommonState                                 ← self
//   rsi = *const OutboundChunks  (32-byte struct on caller stack)
//   rdx = &mut ChunkVecBuffer                              ← sendable_plaintext
//
// ## `OutboundChunks` layout (per research doc §4.3)
//
//   Single(&[u8]) — word[0] = 0:
//     word[1] = <ptr to [u8] buffer>
//     word[2] = <byte length>
//
//   Multiple { chunks: &[&[u8]], start, end } — word[0] ≠ 0 (niche-packed):
//     word[0] = <ptr to array of &[u8]>       (first chunk's fat-ptr lives here)
//     word[1] = <slice length>
//     word[2] = <start offset>
//     word[3] = <end offset>
//
// For Multiple we emit the FIRST chunk only — covers Single +
// hyper-h2's vectored writes (typically 1 chunk in practice) without
// needing an unbounded BPF loop. Multi-chunk follow-up deferred to
// P.2b.4.
//
// ## Emission
//
// Reuses the shared `EVENTS` ringbuf + `TlsPlaintextEvent` shape:
//   ssl_ptr = CommonState pointer (rdi) — stable connection identifier
//             that the userspace reassembler keys on.
//   direction = Write — buffer_plaintext is ALWAYS plaintext outbound.
//   data = bytes read from the resolved (ptr, len) via bpf_probe_read_user_buf.
//
// No per-cpu scratch needed (unlike SSL_read) — plaintext is already
// in the buffer at function ENTRY, just like SSL_write. No exit probe.

/// Entry probe for `rustls::common_state::CommonState::buffer_plaintext`
/// (rustls 0.23) / `send_some_plaintext` (rustls 0.21/0.22 — identical
/// ABI + identical `OutboundChunks` layout per research doc §4).
#[uprobe]
pub fn rustls_buffer_plaintext(ctx: ProbeContext) -> u32 {
    let _ = try_emit_rustls_plaintext(&ctx);
    0
}

fn try_emit_rustls_plaintext(ctx: &ProbeContext) -> Result<(), i64> {
    let self_ptr: u64 = ctx.arg(0).ok_or(30_i64)?;
    let chunks_ptr: u64 = ctx.arg(1).ok_or(31_i64)?;

    // Read the first 3 words of the 32-byte OutboundChunks struct.
    // word[3] is only meaningful for Multiple's `end` bound which we
    // don't use; skipping the extra read saves a bpf_probe_read_user
    // call.
    let w0: u64 = unsafe {
        aya_ebpf::helpers::bpf_probe_read_user::<u64>(chunks_ptr as *const u64)
            .map_err(|_| 32_i64)?
    };
    let w1: u64 = unsafe {
        aya_ebpf::helpers::bpf_probe_read_user::<u64>((chunks_ptr + 8) as *const u64)
            .map_err(|_| 33_i64)?
    };
    let w2: u64 = unsafe {
        aya_ebpf::helpers::bpf_probe_read_user::<u64>((chunks_ptr + 16) as *const u64)
            .map_err(|_| 34_i64)?
    };

    let (buf_ptr, buf_len) = if w0 == 0 {
        // Single(&[u8]) variant.
        (w1, w2)
    } else {
        // Multiple variant. Dereference chunks[0] = (&[u8]) which is
        // (ptr, len) stored at chunks_base + {0, 8}.
        let first_ptr: u64 = unsafe {
            aya_ebpf::helpers::bpf_probe_read_user::<u64>(w0 as *const u64)
                .map_err(|_| 35_i64)?
        };
        let first_len: u64 = unsafe {
            aya_ebpf::helpers::bpf_probe_read_user::<u64>((w0 + 8) as *const u64)
                .map_err(|_| 36_i64)?
        };
        (first_ptr, first_len)
    };

    // Sanity: skip obviously-invalid buffers. 0 pointer / 0 length are
    // silent no-ops; ring buffer slot isn't reserved.
    if buf_ptr == 0 || buf_len == 0 {
        return Ok(());
    }

    // Clamp length to i64::MAX before passing to emit() which expects
    // a signed length (<=0 is treated as "nothing to emit").
    let len = core::cmp::min(buf_len, i64::MAX as u64) as i64;
    emit(self_ptr, buf_ptr, len, Direction::Write)
}

// ─── V.2a — sched_process_exec tracepoint ──────────────────────────────────────
//
// Fires once per successful `execve(2)` (and friends). Captures
// pid / uid / gid / cgroup_id / ts / exe_path and ships a
// [`ProcessExecEvent`] through [`PROCESS_EXEC_EVENTS`] to userspace.
//
// ## Why a tracepoint, not a kprobe
//
// `sched:sched_process_exec` is a stable ABI across kernel ≥ 5.10 —
// its event-format file (`/sys/kernel/debug/tracing/events/sched/
// sched_process_exec/format`) is documented and hasn't shifted in
// years. A kprobe on `__x64_sys_execve` would work but the arg layout
// and per-arch symbol name vary; the tracepoint is portable by design.
//
// ## Tracepoint record layout (format file, abridged):
//
//   field:unsigned short common_type;       offset:0;  size:2;
//   field:unsigned char  common_flags;      offset:2;  size:1;
//   field:unsigned char  common_preempt_count; offset:3; size:1;
//   field:int            common_pid;        offset:4;  size:4;
//
//   field:__data_loc char[] filename;        offset:8;  size:4;
//   field:pid_t          pid;                offset:12; size:4;
//   field:pid_t          old_pid;            offset:16; size:4;
//
// The `__data_loc` field at offset 8 is a packed u32: the low 16 bits
// are the byte offset (from the ctx base) to the inline string, and
// the high 16 bits are the length. We decode it below, then
// `bpf_probe_read_kernel_str` into our `exe_path` buffer.
//
// ## Why argv is filled in userspace, not here
//
// The kernel's in-BPF view of `current->mm->arg_start..arg_end`
// requires chasing pointers through `task_struct` + `mm_struct`.
// Those struct layouts shift across kernel versions; portable access
// needs CO-RE + BTF relocations, which aya-ebpf 0.1.1 does not expose
// stably. We refuse to hardcode struct offsets (memory
// `feedback_no_distro_specific_branches`) — instead the userspace
// consumer reads `/proc/<pid>/cmdline` on event receipt. That file
// stays valid until the process exits, and `ExecConsumer` reads it
// with microsecond-latency post-event, so the common case sees the
// full argv.
//
// Short-lived processes (exec → immediate exit in < 10 µs) lose argv
// but keep pid/ppid/exe — sufficient for the observation mission.
// V.2b (kill-the-process block path) will pin the task earlier.

#[tracepoint(category = "sched", name = "sched_process_exec")]
pub fn sched_process_exec(ctx: TracePointContext) -> u32 {
    let _ = try_sched_process_exec(&ctx);
    0
}

/// Offset of the `__data_loc filename` field in the tracepoint format.
/// Stable since kernel 5.10 — the four "common_*" fields at offsets
/// 0/2/3/4 are invariant tracing-framework fields that predate eBPF.
const TP_FILENAME_DATA_LOC_OFFSET: usize = 8;

fn try_sched_process_exec(ctx: &TracePointContext) -> Result<(), i64> {
    // Reserve a slot in the dedicated ringbuf. We write fields
    // through the reservation's `as_mut_ptr()` because
    // ProcessExecEvent is 1328 bytes — well over the 512-byte BPF
    // stack cap.
    let mut entry = match PROCESS_EXEC_EVENTS.reserve::<ProcessExecEvent>(0) {
        Some(e) => e,
        None => return Err(20_i64),
    };

    let pid_tgid = bpf_get_current_pid_tgid();
    let pid = (pid_tgid >> 32) as u32;
    let uid_gid = bpf_get_current_uid_gid();
    let uid = uid_gid as u32;
    let gid = (uid_gid >> 32) as u32;
    let cgroup_id = unsafe { aya_ebpf::helpers::bpf_get_current_cgroup_id() };
    let timestamp_ns = unsafe { bpf_ktime_get_ns() };

    // Decode the __data_loc filename field. It's a u32 at offset 8;
    // low 16 bits = byte offset from ctx base, high 16 bits = length.
    let data_loc: u32 = match unsafe { ctx.read_at::<u32>(TP_FILENAME_DATA_LOC_OFFSET) } {
        Ok(v) => v,
        Err(_) => {
            entry.discard(0);
            return Err(21_i64);
        }
    };
    let filename_offset = (data_loc & 0xFFFF) as usize;
    // filename_length from the format includes the trailing NUL;
    // `bpf_probe_read_kernel_str_bytes` handles NUL termination itself
    // so we don't need the raw length.

    // Safety: `entry.as_mut_ptr()` points into the ringbuf reservation;
    // it's 8-byte aligned + 1328 bytes long. We write every field
    // before submit.
    let exe_len: u32 = unsafe {
        let ptr = entry.as_mut_ptr();
        (*ptr).pid = pid;
        // ppid filled in userspace from /proc/<pid>/status to avoid
        // BTF-less task_struct chasing; set to 0 here.
        (*ptr).ppid = 0;
        (*ptr).uid = uid;
        (*ptr).gid = gid;
        (*ptr).cgroup_id = cgroup_id;
        (*ptr).timestamp_ns = timestamp_ns;
        // argv filled in userspace from /proc/<pid>/cmdline.
        (*ptr).argv_len = 0;
        (*ptr).argv_truncated = 0;
        (*ptr)._pad = [0; 3];

        // Read the exe path from the tracepoint-inlined filename blob.
        // `bpf_probe_read_kernel_str_bytes` stops at the first NUL,
        // writes up to dst.len() bytes, returns the slice written.
        let ctx_base = ctx.as_ptr() as *const u8;
        let src = ctx_base.add(filename_offset);
        let dst = core::slice::from_raw_parts_mut(
            (*ptr).exe_path.as_mut_ptr(),
            MAX_EXE_BYTES,
        );
        match bpf_probe_read_kernel_str_bytes(src, dst) {
            Ok(s) => s.len() as u32,
            Err(_) => 0, // keep the event with zero-length exe
        }
    };

    unsafe {
        let ptr = entry.as_mut_ptr();
        (*ptr).exe_len = exe_len;
    }

    entry.submit(0);
    Ok(())
}

// ─── Panic handler — required for no_std ──────────────────────────────────────
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}
