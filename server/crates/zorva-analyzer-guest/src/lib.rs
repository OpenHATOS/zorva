//! Guest side of the Zorva deep scan analysis VM.
//!
//! The library holds the vsock protocol that the host analyzer and the guest
//! agent share. The binary runs as PID 1 in the VM (`--init`) and as the agent
//! (`--agent`).

pub mod client;
pub mod dynamic;
pub mod init;
mod port;
pub mod protocol;
pub mod results;
pub mod tools;
