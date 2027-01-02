// SPDX-License-Identifier: GPL-3.0-only
// The shared blurbar.rs is identical in every Ctrl app; not every app uses all of it.
#[allow(dead_code)]
pub mod blurbar;
pub mod calm;
pub mod inview;
#[allow(dead_code)] // (shared: not every app has a clock in it)
pub mod number;
pub mod passing;
pub mod room;
pub mod release;
#[cfg(feature = "testhooks")]
pub mod soak;
#[cfg(feature = "testhooks")]
pub mod frametest;
pub mod clip;
pub mod copy;
pub mod edit;
pub mod fit;
pub mod folders;
pub mod generator;
pub mod health;
pub mod home;
pub mod item;
pub mod cover;
pub mod lock;
pub mod login;
pub mod quick;
pub mod send;
pub mod says;
pub mod settings;
pub mod targets;
mod title_slot;
pub mod vault;
pub mod hint;
pub mod widgets;
pub mod touchtext;
pub mod stays;
pub mod window;
pub mod you;
pub mod unreadable;
