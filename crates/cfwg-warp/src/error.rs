use thiserror::Error;

#[derive(Debug, Error)]
pub enum WarpError {
    #[error("{0}")]
    Config(String),

    #[error("{context}: {source}")]
    Io {
        context: String,
        #[source]
        source: std::io::Error,
    },

    #[error("{context}: {source}")]
    Json {
        context: String,
        #[source]
        source: serde_json::Error,
    },

    #[error("{context}: {source}")]
    Http {
        context: String,
        #[source]
        source: reqwest::Error,
    },

    #[error("unexpected status code: {status}")]
    HttpStatus { status: u16 },

    #[error("{0}")]
    Bootstrap(String),

    #[error("run {command}: {detail}")]
    Command { command: String, detail: String },

    #[error("{0}")]
    WireGuard(String),

    #[error("{0}")]
    Router(String),

    #[error("{0}")]
    Network(String),
}
