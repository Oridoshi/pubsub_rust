//! Bibliothèque de publication/abonnement (pub/sub) asynchrone au-dessus de QUIC.
//!
//! # Logs
//!
//! Cette bibliothèque émet ses logs via [`tracing`] et n'initialise pas de *subscriber*
//! global elle-même. Pour afficher les logs côté application, initialisez par exemple
//! `tracing-subscriber` au démarrage (avec la variable d'environnement `RUST_LOG`) :
//!
//! ```no_run
//! tracing_subscriber::fmt()
//!        .with_env_filter(
//!            tracing_subscriber::EnvFilter::try_from_default_env()
//!                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
//!        )
//!        .init();
//! ```


pub mod common;           // privé : interne à la lib
pub mod client;       // public : utilisable de l'extérieur
pub mod server;
mod topic_tree;
mod access;

pub use client::PSClient;
pub use server::PSServer;
pub use common::{TopicName, TopicFilter};
pub use access::{ClientInfo, AccessPolicy, AllowAllPolicy, DenyAllPolicy};