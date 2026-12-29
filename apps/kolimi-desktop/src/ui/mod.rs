//! The desktop UI modules: design tokens, native component kit, shell,
//! Accounts & Sync, gallery and shared overlays.

pub mod accounts;
pub mod admin;
pub mod design;
pub mod gallery;
pub mod kit;
pub mod security;
pub mod shell;
pub mod toast;

/// Runs app-level async work under a detached owner, so tasks started from a
/// row/view handler survive the UI re-render that the work itself triggers.
pub(crate) fn spawn_detached(future: impl std::future::Future<Output = ()> + 'static) {
    nsh_core::element::Owner::detached().run(|| {
        drop(nsh_core::prelude::spawn(future));
    });
}
