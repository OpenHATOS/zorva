//! Deep scan sample analysis: queue, presigned object store URLs and analysis APIs.

pub(crate) mod admin;
pub mod config;
pub(crate) mod jobs;
pub(crate) mod lists;
pub(crate) mod lookup;
pub(crate) mod lookup_settings;
pub(crate) mod policy;
pub mod presign;
pub(crate) mod requests;
pub(crate) mod services;
pub(crate) mod settings;
pub(crate) mod store;
pub(crate) mod submissions;

const MIB: u64 = 1024 * 1024;

#[cfg(test)]
mod e2e_tests;
#[cfg(test)]
mod lookup_tests;
#[cfg(test)]
mod policy_tests;
#[cfg(test)]
mod route_tests;
#[cfg(test)]
mod settings_tests;
