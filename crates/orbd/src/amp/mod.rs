//! Amp integration: the `orbd dispatch` client run by `amp orb provider` for each job,
//! and the supervisor for one `amp orb provider` child per provider.

pub mod dispatch;
pub mod provider;
pub mod threads;
