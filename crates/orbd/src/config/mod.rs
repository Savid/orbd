//! YAML configuration. Defaults cover everything but the coordinator's `public_url` and
//! offerings; agents need no file at all. Unknown fields are rejected. Units are
//! normalised to exact integer bytes at load.

pub mod agent;
pub mod coordinator;

use serde::Deserialize;
use std::path::Path;

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("reading {path}: {source}")]
    Read {
        path: String,
        source: std::io::Error,
    },
    #[error("parsing {path}: {source}")]
    Parse {
        path: String,
        source: Box<serde_saphyr::Error>,
    },
    #[error("invalid configuration: {0}")]
    Invalid(String),
}

pub(crate) fn load_yaml<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T, ConfigError> {
    let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
        path: path.display().to_string(),
        source,
    })?;
    from_yaml(&text).map_err(|source| ConfigError::Parse {
        path: path.display().to_string(),
        source: Box::new(source),
    })
}

/// Numbers and booleans may stand in quotes (`vcpus: "2"`), which serde-saphyr 3 refuses
/// by itself.
pub(crate) fn from_yaml<T: for<'de> Deserialize<'de>>(
    text: &str,
) -> Result<T, serde_saphyr::Error> {
    let options = serde_saphyr::options! { coerce_quoted_scalars: true };
    serde_saphyr::from_str_with_options(text, options)
}
