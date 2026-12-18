//! The `arty` runtime the HTTP edge runs on ([ADR-0006], [ADR-0009]).
//!
//! `arty` owns execution: one async worker per core in production, and a bounded `arty`
//! blocking pool for key generation, certificate signing and file work. A one-thread Tokio
//! runtime is only the passive socket and timer reactor that `arty_tokio` enters on each worker,
//! until Microsoft Oxidizer ships native `arty` network drivers. Every task goes through
//! `anyspawn`'s `arty` backend; there is no Tokio spawning fallback.
//!
//! [ADR-0006]: https://github.com/monk-eee/azcipher/blob/main/docs/adr.d/0006-adopt-microsoft-oxidizer-and-arty-platform.md
//! [ADR-0009]: https://github.com/monk-eee/azcipher/blob/main/docs/adr.d/0009-server-routing-auth-and-replay-harness.md

use anyspawn::Spawner;
use arty::core::ThreadAware as _;
use arty::runtime::policy::MonitorPolicy;
use arty::runtime::{Runtime, ThreadPool};
use arty::task::{Context as TaskContext, Scheduler};
use arty_tokio::TokioCompatExt as _;
use ohno::{AppError, IntoAppError as _, app_err};
use std::cell::RefCell;
use std::future::Future;
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, Wake, Waker};

pub use anyspawn::{JoinError, JoinHandle};

/// Upper bound on `arty` blocking-pool threads; the data edge also caps queued offloads.
pub const BLOCKING_THREADS: usize = 64;

/// How many async workers to start.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Workers {
    /// One per available core (production).
    AllCores,
    /// A fixed count, for tests that need several workers on a small machine.
    Exactly(usize),
}

/// Runtime settings chosen by `azcipher serve`.
#[derive(Clone, Copy, Debug)]
pub struct RuntimeOptions {
    /// Thread-name prefix: workers are `<name>-async-*`, blocking threads `<name>-blocking-*`.
    pub name: &'static str,
    pub workers: Workers,
    /// Opens the Seismograph monitor socket. Off unless `--monitor` asks for it.
    pub monitor: bool,
}

impl Default for RuntimeOptions {
    fn default() -> Self {
        Self {
            name: "azcipher",
            workers: Workers::AllCores,
            monitor: false,
        }
    }
}

/// Runs the future `factory` builds on an `arty` worker until it completes. The workers are
/// bound to this module's spawn functions first. When it completes, pending tasks are cancelled
/// and started blocking work finishes before the reactor is dropped.
pub fn block_on<FF, F, R>(options: RuntimeOptions, factory: FF) -> Result<R, AppError>
where
    FF: FnOnce() -> F + Send,
    F: Future<Output = R>,
    R: Send + 'static,
{
    if !options.monitor {
        azuniverse_runtime::boot::disable_seismograph_recording();
    }
    let reactor = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .thread_name(format!("{}-reactor", options.name))
        .enable_all()
        .build()
        .into_app_err("could not start the I/O reactor")?;
    let thread_pool = match options.workers {
        Workers::AllCores => ThreadPool::per_processor().max_blocking_threads(BLOCKING_THREADS),
        Workers::Exactly(count) => ThreadPool::new()
            .async_workers(count.max(1))
            .max_blocking_threads(BLOCKING_THREADS),
    };
    let monitor = if options.monitor {
        MonitorPolicy::enabled()
    } else {
        MonitorPolicy::disabled()
    };
    let runtime = Runtime::builder()
        .name(options.name)
        .thread_pool(thread_pool)
        .monitor(monitor)
        .tokio_compat_with(reactor.handle())
        .build()
        .into_app_err("could not start the arty runtime")?;
    let result = runtime.scheduler().block_on(move |cx| async move {
        install(&cx).await?;
        Ok::<_, arty::task::JoinError>(factory().await)
    });
    // The workers stop before the reactor their tasks registered with is dropped.
    let _ = runtime.stop();
    drop(reactor);
    result
        .into_app_err("the runtime stopped before the server finished")?
        .into_app_err("could not register the runtime workers")
}

/// The `arty` scheduler bound to this thread and every worker of its runtime.
#[derive(Clone)]
struct Ambient {
    scheduler: Scheduler,
    workers: Arc<WorkerSet>,
}

struct WorkerSet {
    schedulers: Vec<Scheduler>,
    next: AtomicUsize,
}

thread_local! {
    static AMBIENT: RefCell<Option<Ambient>> = const { RefCell::new(None) };
}

fn ambient() -> Result<Ambient, AppError> {
    AMBIENT
        .with_borrow(Clone::clone)
        .ok_or_else(|| app_err!("not running on an azcipher arty worker"))
}

/// Binds every async worker of the runtime `cx` runs on, so work spawned on any of them stays
/// on `arty`.
async fn install(cx: &TaskContext) -> Result<(), arty::task::JoinError> {
    let schedulers: Vec<Scheduler> = cx
        .control()
        .workers()
        .map(|worker| {
            let mut scheduler = cx.scheduler().clone();
            scheduler.relocate(None, &worker);
            scheduler
        })
        .collect();
    let workers = Arc::new(WorkerSet {
        schedulers: schedulers.clone(),
        next: AtomicUsize::new(0),
    });
    let installs: Vec<_> = schedulers
        .iter()
        .map(|scheduler| {
            let workers = Arc::clone(&workers);
            scheduler.spawn(move |cx| {
                let ambient = Ambient {
                    scheduler: cx.scheduler().clone(),
                    workers,
                };
                AMBIENT.with_borrow_mut(|current| *current = Some(ambient));
                async {}
            })
        })
        .collect();
    for install in installs {
        install.await?;
    }
    Ok(())
}

/// Runs `work` as a task on the calling `arty` worker.
pub fn spawn<T: Send + 'static>(
    work: impl Future<Output = T> + Send + 'static,
) -> Result<JoinHandle<T>, AppError> {
    Ok(Spawner::new_arty(ambient()?.scheduler).spawn(work))
}

/// Runs `work` on the next `arty` worker in turn, so independent connections spread across
/// cores.
pub fn spawn_balanced<T: Send + 'static>(
    work: impl Future<Output = T> + Send + 'static,
) -> Result<JoinHandle<T>, AppError> {
    let ambient = ambient()?;
    let turn = ambient.workers.next.fetch_add(1, Ordering::Relaxed);
    let count = ambient.workers.schedulers.len().max(1);
    let scheduler = ambient
        .workers
        .schedulers
        .get(turn % count)
        .cloned()
        .unwrap_or(ambient.scheduler);
    Ok(Spawner::new_arty(scheduler).spawn(work))
}

/// Runs blocking `work` (key generation, certificate signing, file I/O) on `arty`'s blocking
/// pool with the caller's reactor and scheduler in scope.
pub fn spawn_blocking<T, F>(work: F) -> Result<JoinHandle<T>, AppError>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    let ambient = ambient()?;
    let reactor = tokio::runtime::Handle::try_current().ok();
    let scheduler = ambient.scheduler.clone();
    Ok(Spawner::new_arty(scheduler).spawn_blocking(move || {
        let _reactor = reactor.as_ref().map(tokio::runtime::Handle::enter);
        let previous = AMBIENT.with_borrow_mut(|current| current.replace(ambient));
        let output = work();
        AMBIENT.with_borrow_mut(|current| *current = previous);
        output
    }))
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
    use std::collections::BTreeSet;

    fn thread_name() -> String {
        std::thread::current().name().unwrap_or_default().to_owned()
    }

    #[test]
    fn tasks_run_on_arty_workers_and_blocking_work_on_the_arty_pool() {
        let options = RuntimeOptions {
            name: "rt-test",
            workers: Workers::Exactly(2),
            monitor: false,
        };
        let (root, spawned, balanced, blocking, reactor, waited) = block_on(options, || async {
            tokio::time::sleep(std::time::Duration::from_millis(2)).await;
            let spawned = spawn(async { thread_name() }).unwrap().await.unwrap();
            let mut balanced = BTreeSet::new();
            for _ in 0..4 {
                balanced.insert(
                    spawn_balanced(async { thread_name() })
                        .unwrap()
                        .await
                        .unwrap(),
                );
            }
            let (blocking, reactor) =
                spawn_blocking(|| (thread_name(), tokio::runtime::Handle::try_current().is_ok()))
                    .unwrap()
                    .await
                    .unwrap();
            let waited = spawn_blocking(|| wait(async { 6 * 7 }))
                .unwrap()
                .await
                .unwrap();
            (thread_name(), spawned, balanced, blocking, reactor, waited)
        })
        .unwrap();
        assert!(root.starts_with("rt-test-async-"), "{root}");
        assert!(spawned.starts_with("rt-test-async-"), "{spawned}");
        assert_eq!(balanced.len(), 2, "{balanced:?}");
        assert!(blocking.starts_with("rt-test-blocking-"), "{blocking}");
        assert!(reactor);
        assert_eq!(waited, 42);
    }

    #[test]
    fn spawning_off_the_runtime_is_an_error_not_a_tokio_fallback() {
        assert!(spawn(async {}).is_err());
        assert!(spawn_blocking(|| ()).is_err());
    }
}
