//! Pure-`std` async subprocess runner and non-blocking timer utilities for `koi-backends`.
//!
//! Spawns subprocesses directly via argv (`std::process::Command`, NEVER a host shell) on
//! background OS threads bridged by [`std::task::Waker`] so async callers (e.g. Tokio workers)
//! are never blocked.

use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use koi_core::{KoiError, KoiResult};

/// Heap-allocated `Send` future matching `async-trait` desugaring.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Captured output of a completed subprocess invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    pub status_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

impl CommandOutput {
    /// Returns `true` when the subprocess exited with status code `0`.
    pub const fn success(&self) -> bool {
        matches!(self.status_code, Some(0))
    }
}

/// Handle to a long-running spawned child process (e.g. Android Emulator).
pub trait ChildProcess: Send {
    fn id(&self) -> Option<u32>;
    fn try_wait(&mut self) -> KoiResult<Option<i32>>;
    fn kill(&mut self) -> KoiResult<()>;
}

/// Wrapper around [`std::process::Child`] implementing [`ChildProcess`].
pub struct StdChildProcess {
    child: Child,
}

impl ChildProcess for StdChildProcess {
    fn id(&self) -> Option<u32> {
        Some(self.child.id())
    }

    fn try_wait(&mut self) -> KoiResult<Option<i32>> {
        match self.child.try_wait() {
            Ok(Some(status)) => Ok(Some(status.code().unwrap_or(-1))),
            Ok(None) => Ok(None),
            Err(e) => Err(KoiError::BackendError(format!(
                "failed polling child process status: {e}"
            ))),
        }
    }

    fn kill(&mut self) -> KoiResult<()> {
        let _ = self.child.kill();
        let _ = self.child.wait();
        Ok(())
    }
}

/// Abstraction for executing and spawning argv-only host commands (enabling cross-OS unit tests).
pub trait CommandRunner: Send + Sync {
    fn run<'a>(
        &'a self,
        program: &'a Path,
        args: &'a [String],
    ) -> BoxFuture<'a, KoiResult<CommandOutput>>;

    fn spawn<'a>(
        &'a self,
        program: &'a Path,
        args: &'a [String],
    ) -> BoxFuture<'a, KoiResult<Box<dyn ChildProcess>>>;
}

/// Production [`CommandRunner`] backed by direct argv-only [`std::process::Command`].
#[derive(Debug, Default, Clone, Copy)]
pub struct StdCommandRunner;

impl CommandRunner for StdCommandRunner {
    fn run<'a>(
        &'a self,
        program: &'a Path,
        args: &'a [String],
    ) -> BoxFuture<'a, KoiResult<CommandOutput>> {
        let program_owned = program.to_path_buf();
        let args_owned = args.to_vec();
        Box::pin(async move {
            run_blocking(move || {
                let output = Command::new(&program_owned)
                    .args(&args_owned)
                    .stdin(Stdio::null())
                    .output()
                    .map_err(|e| {
                        KoiError::BackendError(format!(
                            "failed executing '{}': {e}",
                            program_owned.display()
                        ))
                    })?;
                Ok(CommandOutput {
                    status_code: output.status.code(),
                    stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
                    stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
                })
            })
            .await?
        })
    }

    fn spawn<'a>(
        &'a self,
        program: &'a Path,
        args: &'a [String],
    ) -> BoxFuture<'a, KoiResult<Box<dyn ChildProcess>>> {
        let program_owned = program.to_path_buf();
        let args_owned = args.to_vec();
        Box::pin(async move {
            run_blocking(move || {
                let child = Command::new(&program_owned)
                    .args(&args_owned)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                    .map_err(|e| {
                        KoiError::BackendError(format!(
                            "failed spawning '{}': {e}",
                            program_owned.display()
                        ))
                    })?;
                let boxed: Box<dyn ChildProcess> = Box::new(StdChildProcess { child });
                Ok(boxed)
            })
            .await?
        })
    }
}

struct OneshotState<T> {
    value: Option<T>,
    waker: Option<Waker>,
}

struct OneshotFuture<T> {
    state: Arc<Mutex<OneshotState<T>>>,
}

impl<T> Future for OneshotFuture<T> {
    type Output = T;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(val) = guard.value.take() {
            return Poll::Ready(val);
        }
        guard.waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

/// Executes a blocking closure on a dedicated OS thread without stalling the async executor.
pub async fn run_blocking<F, T>(f: F) -> KoiResult<T>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    let state = Arc::new(Mutex::new(OneshotState::<KoiResult<T>> {
        value: None,
        waker: None,
    }));
    let state_tx = Arc::clone(&state);

    std::thread::Builder::new()
        .name("koi-backend-cmd".to_string())
        .spawn(move || {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f))
                .map_err(|_| KoiError::InternalError("backend worker thread panicked".to_string()));
            let waker = {
                let mut guard = state_tx.lock().unwrap_or_else(|e| e.into_inner());
                guard.value = Some(result);
                guard.waker.take()
            };
            if let Some(w) = waker {
                w.wake();
            }
        })
        .map_err(|e| {
            KoiError::InternalError(format!("failed spawning backend worker thread: {e}"))
        })?;

    OneshotFuture { state }.await
}

/// Non-blocking async sleep backed by a lightweight timer thread.
pub async fn sleep_async(duration: Duration) {
    if duration.is_zero() {
        return;
    }
    let state = Arc::new(Mutex::new(OneshotState::<()> {
        value: None,
        waker: None,
    }));
    let state_tx = Arc::clone(&state);
    if std::thread::Builder::new()
        .name("koi-backend-sleep".to_string())
        .spawn(move || {
            std::thread::sleep(duration);
            let waker = {
                let mut guard = state_tx.lock().unwrap_or_else(|e| e.into_inner());
                guard.value = Some(());
                guard.waker.take()
            };
            if let Some(w) = waker {
                w.wake();
            }
        })
        .is_ok()
    {
        OneshotFuture { state }.await;
    } else {
        std::thread::sleep(duration);
    }
}

/// Validates a managed phone instance identifier (`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$`).
pub fn validate_phone_id(id: &str) -> KoiResult<()> {
    let bytes = id.as_bytes();
    if bytes.is_empty()
        || bytes.len() > 64
        || !bytes[0].is_ascii_alphanumeric()
        || !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
    {
        return Err(KoiError::InvalidInput(format!(
            "invalid phone id '{id}': must match ^[a-zA-Z0-9][a-zA-Z0-9_-]{{0,63}}$"
        )));
    }
    Ok(())
}

/// Derives a safe phone instance identifier from a user-provided display name.
pub fn slugify_phone_id(name: &str) -> KoiResult<String> {
    let mut slug = String::with_capacity(name.len().min(64));
    let mut prev_dash = false;
    for ch in name.chars() {
        if slug.len() >= 64 {
            break;
        }
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if ch == '_' {
            if !slug.is_empty() {
                slug.push('_');
                prev_dash = false;
            }
        } else if !slug.is_empty() && !prev_dash {
            slug.push('-');
            prev_dash = true;
        }
    }
    while slug.ends_with('-') || slug.ends_with('_') {
        slug.pop();
    }
    if slug.is_empty() {
        return Err(KoiError::InvalidInput(
            "phone name must contain at least one ASCII alphanumeric character".to_string(),
        ));
    }
    validate_phone_id(&slug)?;
    Ok(slug)
}

#[cfg(test)]
pub(crate) mod test_support {
    use std::future::Future;
    use std::sync::{Arc, Condvar, Mutex};
    use std::task::{Context, Poll, Wake, Waker};

    struct CondvarWaker {
        notified: Mutex<bool>,
        cv: Condvar,
    }

    impl Wake for CondvarWaker {
        fn wake(self: Arc<Self>) {
            self.wake_by_ref();
        }

        fn wake_by_ref(self: &Arc<Self>) {
            let mut flag = self.notified.lock().unwrap();
            *flag = true;
            self.cv.notify_one();
        }
    }

    /// Minimal pure-`std` `block_on` executor for `koi-backends` unit tests.
    pub(crate) fn block_on<F: Future>(fut: F) -> F::Output {
        let mut fut = Box::pin(fut);
        let signal = Arc::new(CondvarWaker {
            notified: Mutex::new(false),
            cv: Condvar::new(),
        });
        let waker = Waker::from(Arc::clone(&signal));
        let mut cx = Context::from_waker(&waker);

        loop {
            match fut.as_mut().poll(&mut cx) {
                Poll::Ready(val) => return val,
                Poll::Pending => {
                    let mut flag = signal.notified.lock().unwrap();
                    while !*flag {
                        flag = signal.cv.wait(flag).unwrap();
                    }
                    *flag = false;
                }
            }
        }
    }
}
