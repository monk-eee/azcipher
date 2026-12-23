//! The runtime the HTTP edge runs on ([ADR-0006], [ADR-0009]): the family's shared `arty`
//! startup code from `azuniverse-runtime`, with Azcipher's thread limit.
//!
//! Requests run on one `arty` worker per core. Key generation, certificate signing and file
//! work run on up to [`BLOCKING_THREADS`] other threads, and never wait for each other below
//! that limit. Off that runtime, the spawn functions use the current Tokio runtime and panic
//! without one.
//!
//! [ADR-0006]: https://github.com/monk-eee/azcipher/blob/main/docs/adr.d/0006-adopt-microsoft-oxidizer-and-arty-platform.md
//! [ADR-0009]: https://github.com/monk-eee/azcipher/blob/main/docs/adr.d/0009-server-routing-auth-and-replay-harness.md

use anyspawn::Spawner;
use arty::runtime::policy::MonitorPolicy;
use arty::runtime::{Runtime, ThreadPool};
use arty::task::Scheduler;
use azuniverse_runtime::boot::{self, BootOptions};
use ohno::{AppError, IntoAppError as _};
use std::future::Future;
use std::pin::pin;
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};

pub use azuniverse_runtime::exec::{JoinError, JoinHandle, spawn, spawn_balanced, spawn_blocking};

/// Upper bound on threads for blocking work; the data edge also caps queued offloads.
pub const BLOCKING_THREADS: usize = 64;

/// Runtime settings chosen by `azcipher serve`.
#[derive(Clone, Copy, Debug)]
pub struct RuntimeOptions {
    /// Thread-name prefix: workers are `<name>-async-*`, blocking threads `<name>-blocking-*`.
    pub name: &'static str,
    /// Opens the Seismograph monitor socket. Off unless `--monitor` asks for it.
    pub monitor: bool,
}

impl Default for RuntimeOptions {
    fn default() -> Self {
        Self {
            name: "azcipher",
            monitor: false,
        }
    }
}

/// Runs the future `factory` builds on an `arty` worker until it completes. Then pending tasks
/// are cancelled, and this returns once blocking work that has started is finished.
pub fn block_on<FF, F, R>(options: RuntimeOptions, factory: FF) -> Result<R, AppError>
where
    FF: FnOnce() -> F + Send,
    F: Future<Output = R>,
    R: Send + 'static,
{
    if !options.monitor {
        boot::disable_seismograph_recording();
    }
    let boot = BootOptions::new(options.name)
        .with_blocking_threads(BLOCKING_THREADS)
        .with_seismograph_monitor(options.monitor);
    boot::block_on_with(&boot, |_| factory())
}

/// A second, small `arty` runtime whose blocking pool runs only SQLite store work.
///
/// Offloaded requests, seeding and maintenance wait for store reads from the serving runtime's
/// blocking pool. `arty` forbids a blocking thread from waiting on its own pool (it would
/// deadlock once the pool is full), so the store schedules its reads here instead.
pub struct StorePool {
    scheduler: Scheduler,
    runtime: Runtime,
}

impl StorePool {
    /// One async worker and at most `threads` blocking threads named `<name>-blocking-*`.
    /// Call off any `arty` worker.
    pub fn start(name: &'static str, threads: usize) -> Result<Self, AppError> {
        let runtime = Runtime::builder()
            .name(name)
            .thread_pool(
                ThreadPool::new()
                    .async_workers(1)
                    .max_blocking_threads(threads.max(1)),
            )
            .monitor(MonitorPolicy::disabled())
            .build()
            .into_app_err("could not start the store runtime")?;
        let scheduler = runtime
            .scheduler()
            .block_on(|cx| async move { cx.scheduler().clone() })
            .into_app_err("could not reach the store runtime")?;
        Ok(Self { scheduler, runtime })
    }

    /// Schedules blocking work on this pool from any thread.
    pub fn spawner(&self) -> Spawner {
        Spawner::new_arty(self.scheduler.clone())
    }

    /// Lets started store work finish and joins the pool. Call off any `arty` worker.
    pub fn stop(self) -> Result<(), AppError> {
        drop(self.scheduler);
        self.runtime
            .stop()
            .into_app_err("the store runtime stopped abnormally")
    }
}

/// Drives `future` to completion on the current (blocking-pool) thread, parking between polls.
/// Use only inside [`spawn_blocking`], never on an async worker.
pub fn wait<F: Future>(future: F) -> F::Output {
    struct Unpark(std::thread::Thread);
    impl Wake for Unpark {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
    }
    let waker = Waker::from(Arc::new(Unpark(std::thread::current())));
    let mut context = Context::from_waker(&waker);
    let mut future = pin!(future);
    loop {
        if let Poll::Ready(output) = future.as_mut().poll(&mut context) {
            return output;
        }
        std::thread::park();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocking_work_can_wait_for_a_future() {
        let waited = block_on(RuntimeOptions::default(), || async {
            spawn_blocking(|| wait(async { 6 * 7 })).await.unwrap()
        });
        assert_eq!(waited.unwrap(), 42);
    }
}
