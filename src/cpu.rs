//! Public-key work off the async workers.
//!
//! Post-quantum signatures, KEMs and certificate checks take from a fraction
//! of a millisecond to several milliseconds each. Run inline they hold an
//! async worker the whole time, so a burst of handshakes or signed records
//! stalls unrelated links and timers. [`offload`] runs them on the blocking
//! pool instead, at most one job per core at a time: excess work waits its
//! turn rather than piling up threads.

use std::sync::{Arc, OnceLock};

use tokio::sync::Semaphore;

fn permits() -> &'static Arc<Semaphore> {
    static PERMITS: OnceLock<Arc<Semaphore>> = OnceLock::new();
    PERMITS.get_or_init(|| {
        let cores = std::thread::available_parallelism().map_or(2, |n| n.get());
        Arc::new(Semaphore::new(cores.max(2)))
    })
}

/// Cores this machine has (at least 1): the CPU-seconds per second that
/// public-key work can use.
pub(crate) fn cores() -> usize {
    std::thread::available_parallelism().map_or(1, |n| n.get())
}

/// Run `f` on the blocking pool, bounded to one job per core. Outside a
/// runtime it runs inline. A panic in `f` resumes in the caller.
pub(crate) async fn offload<T, F>(f: F) -> T
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    if tokio::runtime::Handle::try_current().is_err() {
        return f();
    }
    // The permit moves into the job: if the caller gives up waiting, the job
    // still runs to the end and keeps its core until then.
    let permit = permits().clone().acquire_owned().await.expect("cpu permits are never closed");
    match tokio::task::spawn_blocking(move || {
        let _permit = permit;
        f()
    })
    .await
    {
        Ok(v) => v,
        Err(e) => std::panic::resume_unwind(e.into_panic()),
    }
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn offload_returns_the_result_and_resumes_panics() {
        assert_eq!(super::offload(|| 6 * 7).await, 42);
        let caught = tokio::spawn(super::offload(|| -> () { panic!("boom") })).await;
        assert!(caught.unwrap_err().is_panic());
    }
}
