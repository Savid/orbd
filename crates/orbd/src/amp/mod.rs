//! Amp integration: the `orbd dispatch` client run by `amp orb provider` for each job,
//! and (milestone 2) the supervisor for one `amp orb provider` child per offering.

pub mod dispatch;
pub mod provider;
pub mod threads;
