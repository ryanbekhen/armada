//! The container network (ADR 0058): what the CNI plugin chain
//! (`agent/src/supervisor/cni.rs`) leaves on a node, read back so the
//! plugins' behaviour can be recorded and the code replacing them compared
//! with the recordings (node/tests/testdata/cni, replayed by
//! node/tests/cni.rs), and that code as it is written: `hostlocal`
//! (host-local's addresses), `loopback`, and `bridge`. The agent still
//! runs the plugins.

pub mod bridge;
pub mod hostlocal;
pub mod loopback;
pub mod snapshot;
