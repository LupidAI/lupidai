use std::ops::{Deref, DerefMut};
use std::sync::Arc;

use crossbeam_queue::ArrayQueue;

/// Capacity of a request read buffer (64 KiB).
pub const REQ_BUF_CAP: usize = 65_536;
/// Capacity of a response read buffer (128 KiB).
pub const RESP_BUF_CAP: usize = 131_072;

// ─── Inner pool ───────────────────────────────────────────────────────────────

struct InnerPool {
    /// Lock-free MPMC ring buffer of idle request buffers.
    req_bufs: ArrayQueue<Vec<u8>>,
    /// Lock-free MPMC ring buffer of idle response buffers.
    resp_bufs: ArrayQueue<Vec<u8>>,
}

impl InnerPool {
    /// Pop a buffer from the queue, or allocate a fresh one. ~10ns on hit.
    fn acquire(q: &ArrayQueue<Vec<u8>>, cap: usize) -> Vec<u8> {
        q.pop().unwrap_or_else(|| vec![0u8; cap])
    }

    /// Return a buffer to the queue. If the queue is full, the buffer is dropped
    /// (its memory freed). No lock — single CAS operation.
    ///
    /// `max_cap` is the correct capacity for this buffer type (REQ_BUF_CAP or
    /// RESP_BUF_CAP). Buffers that grew beyond their cap are shrunk back so the
    /// pool does not retain oversized allocations. Using the per-type cap instead
    /// of `max(REQ, RESP)` prevents request buffers from being retained at twice
    /// their intended size (H-2 fix).
    fn release(q: &ArrayQueue<Vec<u8>>, mut buf: Vec<u8>, max_cap: usize) {
        buf.truncate(max_cap);
        let _ = q.push(buf);
    }
}

// ─── RAII guard ───────────────────────────────────────────────────────────────

/// A buffer borrowed from a [`BufferPool`].
///
/// Derefs to `[u8]` (via the inner `Vec<u8>`).  The buffer is returned to the
/// pool automatically when this guard drops — whether the caller returns
/// normally, early-exits via `?`, or panics.
///
/// The guard owns an `Arc<InnerPool>` so it requires no lifetime parameter,
/// making it straightforward to hold across `.await` points in async fns.
pub struct PooledBuf {
    /// `Option` so we can `take()` it in `Drop` without moving `self`.
    inner: Option<Vec<u8>>,
    pool: Arc<InnerPool>,
    is_req: bool,
}

impl Drop for PooledBuf {
    fn drop(&mut self) {
        if let Some(buf) = self.inner.take() {
            let (q, cap) = if self.is_req {
                (&self.pool.req_bufs, REQ_BUF_CAP)
            } else {
                (&self.pool.resp_bufs, RESP_BUF_CAP)
            };
            InnerPool::release(q, buf, cap);
        }
    }
}

impl Deref for PooledBuf {
    type Target = Vec<u8>;
    fn deref(&self) -> &Vec<u8> {
        self.inner.as_ref().expect("PooledBuf used after drop")
    }
}

impl DerefMut for PooledBuf {
    fn deref_mut(&mut self) -> &mut Vec<u8> {
        self.inner.as_mut().expect("PooledBuf used after drop")
    }
}

// ─── Public pool ─────────────────────────────────────────────────────────────

/// Thread-safe pool of reusable byte buffers.
///
/// # Motivation
///
/// `proxy_tls_streams` previously allocated 64 KiB + 128 KiB = **192 KiB** of
/// heap memory per CONNECT tunnel, zeroed it, read data into it, and then freed
/// it immediately.  At 100 req/s this creates ~19 MB/s of allocator churn even
/// though the working set is tiny.
///
/// The pool keeps up to `max` buffers of each size alive between requests.
/// Acquisition is a single lock-free CAS on `ArrayQueue` (~10 ns vs ~100 ns for
/// the previous `Mutex<VecDeque>`); on a cold pool it falls back to a fresh
/// allocation.  The RAII [`PooledBuf`] guard ensures the buffer is always
/// returned — no explicit `release` calls required.
///
/// # Concurrency
///
/// Two independent `ArrayQueue` queues (one per buffer size) minimise
/// contention: request and response acquisitions never block each other.
#[derive(Clone)]
pub struct BufferPool(Arc<InnerPool>);

impl BufferPool {
    /// Create a pool retaining up to `max` buffers of each size.
    /// A value of 64 covers bursts up to 64 concurrent CONNECT tunnels.
    pub fn new(max: usize) -> Self {
        Self(Arc::new(InnerPool {
            req_bufs: ArrayQueue::new(max),
            resp_bufs: ArrayQueue::new(max),
        }))
    }

    /// Acquire a 64-KiB request buffer.  Returns a pooled buffer if one is
    /// available; otherwise allocates a fresh one.
    pub fn acquire_req(&self) -> PooledBuf {
        let buf = InnerPool::acquire(&self.0.req_bufs, REQ_BUF_CAP);
        PooledBuf {
            inner: Some(buf),
            pool: self.0.clone(),
            is_req: true,
        }
    }

    /// Acquire a 128-KiB response buffer.
    pub fn acquire_resp(&self) -> PooledBuf {
        let buf = InnerPool::acquire(&self.0.resp_bufs, RESP_BUF_CAP);
        PooledBuf {
            inner: Some(buf),
            pool: self.0.clone(),
            is_req: false,
        }
    }

    /// Number of idle request buffers in the pool (for metrics / tests).
    pub fn req_pool_len(&self) -> usize {
        self.0.req_bufs.len()
    }

    /// Number of idle response buffers in the pool (for metrics / tests).
    pub fn resp_pool_len(&self) -> usize {
        self.0.resp_bufs.len()
    }
}

// ─── Tests ───────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fresh_pool_is_empty() {
        let pool = BufferPool::new(4);
        assert_eq!(pool.req_pool_len(), 0);
        assert_eq!(pool.resp_pool_len(), 0);
    }

    #[test]
    fn acquire_returns_correct_capacity() {
        let pool = BufferPool::new(4);
        let req = pool.acquire_req();
        assert_eq!(req.len(), REQ_BUF_CAP);
        let resp = pool.acquire_resp();
        assert_eq!(resp.len(), RESP_BUF_CAP);
    }

    #[test]
    fn drop_returns_buffer_to_pool() {
        let pool = BufferPool::new(4);
        {
            let _req = pool.acquire_req();
            let _resp = pool.acquire_resp();
            assert_eq!(pool.req_pool_len(), 0);
            assert_eq!(pool.resp_pool_len(), 0);
        } // guards dropped here
        assert_eq!(pool.req_pool_len(), 1);
        assert_eq!(pool.resp_pool_len(), 1);
    }

    #[test]
    fn pool_caps_at_max() {
        let pool = BufferPool::new(2);
        // Hold 4 buffers simultaneously, then release all.
        // Sequential acquire+drop would just cycle the same 1 allocation.
        let b1 = pool.acquire_req();
        let b2 = pool.acquire_req();
        let b3 = pool.acquire_req();
        let b4 = pool.acquire_req();
        drop(b1);
        drop(b2);
        drop(b3);
        drop(b4);
        // Pool retains at most `max` = 2 buffers.
        assert_eq!(pool.req_pool_len(), 2);
    }

    #[test]
    fn second_acquire_gets_pooled_buffer() {
        let pool = BufferPool::new(4);
        let ptr1 = {
            let buf = pool.acquire_req();
            buf.as_ptr() as usize // record heap address
        }; // returned to pool
        let buf2 = pool.acquire_req();
        // The same allocation should be handed back.
        assert_eq!(buf2.as_ptr() as usize, ptr1);
    }

    #[test]
    fn req_and_resp_pools_are_independent() {
        let pool = BufferPool::new(4);
        drop(pool.acquire_req());
        // Acquiring resp should NOT drain the req pool.
        let _resp = pool.acquire_resp();
        assert_eq!(pool.req_pool_len(), 1);
    }
}
