//! Shared Kolimi Native Shell design tokens and component kit.
//!
//! Desktop, Android and (later) web NSH apps consume this crate by path so
//! the same tokens, typography, icons and controls stay consistent across
//! platforms. It has no app state, networking, filesystem or platform
//! dependencies — only NSH primitives.

pub mod design;
pub mod kit;
pub mod material;
