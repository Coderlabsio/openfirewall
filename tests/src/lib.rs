//! Test harness: stub backends, a minimal client and config fixtures.
// Test-only crate: a failed setup step should fail the test loudly, and API docs for
// panics/errors/must_use add nothing for helpers that only tests call.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::missing_panics_doc,
    clippy::missing_errors_doc,
    clippy::must_use_candidate,
    missing_docs
)]

pub mod backend;
pub mod client;
pub mod fixture;
