//! Shared UI-free Kolimi client core.
//!
//! Desktop, Android and future native shells use this crate for typed HTTP
//! APIs, auth helpers, portable account/config models, the `SecretStore`
//! contract and shared E2EE helpers. It has no NSH, keychain, filesystem
//! config-path or platform UI dependencies.

pub mod config;
pub mod secrets;

#[cfg(feature = "http")]
pub mod api;
#[cfg(feature = "http")]
pub mod api_session;
#[cfg(feature = "http")]
pub mod auth;
#[cfg(feature = "http")]
mod http;

#[cfg(feature = "e2ee")]
pub mod e2ee;
