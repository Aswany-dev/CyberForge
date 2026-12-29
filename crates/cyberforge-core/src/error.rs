use thiserror::Error;

#[derive(Debug, Error)]
pub enum CyberForgeError {
    #[error("Invalid environment id: {0}")]
    InvalidEnvironment(String),

    #[error("Invalid difficulty level: {0}")]
    InvalidDifficulty(String),

    #[error("Invalid alert status: {0}")]
    InvalidAlertStatus(String),

    #[error("Invalid firewall action: {0}")]
    InvalidFirewallAction(String),

    #[error("Not found: {0}")]
    NotFound(String),

    #[error("Cannot close the last remaining session.")]
    LastSession,

    #[error("{0}")]
    Validation(String),
}
