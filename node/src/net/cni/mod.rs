//! The container network (ADR 0058): what the CNI plugin chain
//! (`agent/src/supervisor/cni.rs`) leaves on a node, read back so the
//! plugins' behaviour can be recorded and the code replacing them compared
//! with the recordings (node/tests/testdata/cni).

pub mod snapshot;
