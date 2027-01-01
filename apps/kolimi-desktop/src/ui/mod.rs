//! The desktop UI modules: design tokens, native component kit, shell,
//! Accounts & Sync, gallery and shared overlays.

pub mod accounts;
pub mod admin;
pub mod gallery;
pub mod security;
pub mod shell;
pub mod toast;

// Shared NSH design tokens and component kit, used by desktop, Android and
// the web NSH target.
pub use kolimi_nsh_ui::{design, kit};

/// Keeps NSH task polls and drops inside the Tokio runtime so reqwest/hyper
/// connection futures are spawned and dropped with a reactor available.
struct TaskRuntime<F> {
    runtime: Option<tokio::runtime::Handle>,
    future: Option<std::pin::Pin<Box<F>>>,
}

impl<F: std::future::Future> std::future::Future for TaskRuntime<F> {
    type Output = F::Output;

    fn poll(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        let this = self.get_mut();
        let _guard = this.runtime.as_ref().map(tokio::runtime::Handle::enter);
        if let Some(future) = this.future.as_mut() {
            future.as_mut().poll(cx)
        } else {
            cx.waker().wake_by_ref();
            std::task::Poll::Pending
        }
    }
}

impl<F> Drop for TaskRuntime<F> {
    fn drop(&mut self) {
        let _guard = self.runtime.as_ref().map(tokio::runtime::Handle::enter);
        drop(self.future.take());
    }
}

/// Runs app-level async work under a detached owner, so tasks started from a
/// row/view handler survive the UI re-render that the work itself triggers.
pub(crate) fn spawn_detached(future: impl std::future::Future<Output = ()> + 'static) {
    let runtime = tokio::runtime::Handle::try_current().ok();
    let task = TaskRuntime {
        runtime,
        future: Some(Box::pin(future)),
    };
    nsh_core::element::Owner::detached().run(|| {
        drop(nsh_core::prelude::spawn(task));
    });
}
