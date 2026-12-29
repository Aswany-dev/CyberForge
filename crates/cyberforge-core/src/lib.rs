//! Pure, zero-I/O Rust simulation engine for CyberForge.
//!
//! Strictly forbids host OS command execution, filesystem access, and network I/O.
//! Verified by `tests/isolation.rs`.

pub mod auth_sim;
pub mod catalogs;
pub mod commands;
pub mod common;
pub mod engine;
pub mod error;
pub mod events;
pub mod forensics;
pub mod hash;
pub mod http_sim;
pub mod mentor;
pub mod missions;
pub mod network;
pub mod progression;
pub mod sql_sim;
pub mod types;
pub mod vfs;
pub mod vuln;

pub const CYBERFORGE_VERSION: &str = "2.0.0";

pub use catalogs::{command_catalog, curriculum_levels, kali_tool_docs, mission_catalog};
pub use engine::{create_initial_simulation_state, CyberForgeEngine};
pub use error::CyberForgeError;
pub use hash::{md5_hex, sha1_hex, sha256_hex};
pub use network::is_simulated_target;
pub use progression::build_skill_tree;
pub use types::*;
