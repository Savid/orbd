//! An orb at rest as files, on its way to or from the store.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// What a host hands out of an orb ([`super::Runtime::export`]).
#[derive(Clone, Debug)]
pub struct Export {
    /// The runtime's description of the orb (e.g. its VM recipe).
    pub meta: serde_json::Value,
    pub files: Vec<Source>,
}

/// One file to export.
#[derive(Clone, Debug)]
pub struct Source {
    pub name: String,
    pub path: PathBuf,
}

/// What a host gets of an orb.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Header {
    pub orb: crate::model::OrbId,
    pub runtime: crate::model::RuntimeKind,
    /// The runtime's description of the orb (e.g. its VM recipe).
    pub meta: serde_json::Value,
    pub files: Vec<FileEntry>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileEntry {
    pub name: String,
    pub size: u64,
}
