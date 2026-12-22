//! Failures, sorted into the exit categories that every Dev Tools product shares.

use dev_tools_product::{ErrorKind, ExitCategory, OperationOutcome};
use std::fmt;

pub type Result<T> = std::result::Result<T, Failure>;

#[derive(Debug)]
pub enum Failure {
    /// The configuration needs fixing.
    Configuration(String),
    /// The firewall or the system refused, or the guard is not in place.
    Operation(String),
    /// Something else changed, or could change, what the guard relies on.
    Integrity(String),
}

impl Failure {
    pub fn classify(&self) -> (ExitCategory, OperationOutcome, ErrorKind) {
        match self {
            Self::Configuration(_) => (
                ExitCategory::InvalidInput,
                OperationOutcome::Failed,
                ErrorKind::InvalidConfiguration,
            ),
            Self::Operation(_) => (
                ExitCategory::OperationalFailure,
                OperationOutcome::Failed,
                ErrorKind::Operational,
            ),
            Self::Integrity(_) => (
                ExitCategory::AuthorityViolation,
                OperationOutcome::IntegrityViolation,
                ErrorKind::Integrity,
            ),
        }
    }

    /// Adds a sentence without changing what kind of failure this is.
    pub fn with_note(self, note: &str) -> Self {
        let add = |message| format!("{message}\n{note}");
        match self {
            Self::Configuration(message) => Self::Configuration(add(message)),
            Self::Operation(message) => Self::Operation(add(message)),
            Self::Integrity(message) => Self::Integrity(add(message)),
        }
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let (Self::Configuration(message) | Self::Operation(message) | Self::Integrity(message)) =
            self;
        f.write_str(message)
    }
}
