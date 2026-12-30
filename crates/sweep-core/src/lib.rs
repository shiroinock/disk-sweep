//! Core of disk-sweep: parallel scanning, rule-based classification, and plan/apply.
//! Platform specifics live behind [`platform::Platform`].

// Tests only open what they made themselves.
#![cfg_attr(test, allow(clippy::disallowed_methods))]

pub mod git;
pub mod guard;
pub mod host;
pub mod index;
pub mod model;
pub mod outlook;
pub mod overview;
pub mod plan;
pub mod platform;
pub mod projects;
#[cfg(test)]
mod removal_tests;
pub mod rules;
pub mod scan;

pub use model::*;
