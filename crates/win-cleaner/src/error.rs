#![cfg(windows)]

use std::path::PathBuf;
use thiserror::Error;
use win_safe::WinError;

/// Typed errors for `win-cleaner`.
#[derive(Debug, Error)]
pub enum CleanerError {
    #[error(transparent)]
    Win(#[from] WinError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("Path does not exist: {0}")]
    NotFound(PathBuf),

    #[error("Integrity check failed for {path}: {reason}")]
    Integrity { path: PathBuf, reason: String },

    #[error("Cross-volume hardlink unsupported: {src} vs {dst}")]
    CrossVolume { src: PathBuf, dst: PathBuf },

    #[error("Invalid argument: {0}")]
    InvalidInput(String),
}

pub type CleanerResult<T> = Result<T, CleanerError>;
