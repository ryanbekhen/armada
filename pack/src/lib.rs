//! armada-pack: the runtime pack's build tool (ADR 0011). It
//! reads the pins in `pack/lock.json`, downloads each upstream artifact
//! over HTTPS (curl), keeps it only when its SHA-256 matches, and writes
//! the pack `armadad` embeds (the bundle feature, daemon/build.rs): a
//! gzipped tar with MANIFEST.json first, then every file by name, the
//! layout `armadad` reads. It also collects the license texts of crun's
//! source (`licenses`) and crun's complete corresponding source with the
//! sources of the libraries the pack's static programs link (`sources`,
//! ADR 0056). `outdated` reports newer
//! releases of the pinned programs and the advisories that affect them
//! (.github/workflows/pack-updates.yml). Never shipped: it runs on the
//! machine that builds a release.

pub mod elf;
pub mod fetch;
pub mod gomod;
pub mod http;
pub mod lock;
pub mod outdated;
pub mod pack;
pub mod untar;
pub mod version;
