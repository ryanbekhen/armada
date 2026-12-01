//! The container network (ADR 0058): what the CNI plugin chain
//! (`agent/src/supervisor/cni.rs`) leaves on a node, read back so the
//! plugins' behaviour can be recorded and the code replacing them compared
//! with the recordings (node/tests/testdata/cni, replayed by
//! node/tests/cni.rs), and that code as it is written: `hostlocal`
//! (host-local's addresses), `loopback`, `bridge`, `portmap`, and `firewall`
//! (over `ipt`, and `dbus` for firewalld). The agent still runs the
//! plugins.

pub mod bridge;
mod dbus;
pub mod firewall;
pub mod hostlocal;
mod ipt;
pub mod loopback;
pub mod portmap;
pub mod snapshot;
