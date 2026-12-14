// SPDX-License-Identifier: GPL-3.0-only
//! The Bitwarden client protocol, in plain Rust: no GTK here, so it can be tested on its own
//! against a local Vaultwarden (tests/vaultwarden.rs).

pub mod api;
pub mod crypto;
pub mod generator;
pub mod health;
pub mod model;
pub mod session;
pub mod ssh;
pub mod totp;
