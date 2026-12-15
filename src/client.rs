use std::{
    fs, io,
    net::SocketAddr,
    path::{PathBuf},
    sync::Arc,
};
use std::collections::{HashMap, VecDeque};
use std::net::ToSocketAddrs;
use anyhow::{Result, anyhow, bail};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{Connection, RecvStream};
use tracing::{error, info};
use url::Url;
use uuid::Uuid;
use crate::common;
use crate::common::{ServerMessageHandler, TopicFilter, TopicName};

#[derive(Clone)]
pub struct Topic {
    name: TopicName,
    inbox: VecDeque<Vec<u8>>,
}

struct Server {
    connection: Connection,
    send: tokio::sync::Mutex<quinn::SendStream>,
}

/// Options de connexion pour un [`PSClient`] via [`PSClient::create_and_connect`].
pub struct CliOpt {
    /// URL du serveur QUIC auquel se connecter (ex. `"https://localhost:4433"`).
    pub url_server: Url,

    /// Nom d'hôte de substitution utilisé pour vérifier le certificat TLS (par défaut, l'hôte de `url_server`).
    pub server_name: Option<String>,

    /// Chemin vers le certificat du serveur à approuver (format DER). Si `None`, cherche le certificat local par défaut.
    pub cert: Option<PathBuf>,

    /// Adresse UDP locale sur laquelle lier le client (ex. `"[::]:0"` ou `"127.0.0.1:0"`).
    pub bind: SocketAddr,

    /// Chemin vers le certificat du client à utiliser pour l'authentification mTLS (format DER). Si `None`, le client se connecte sans certificat.
    pub client_cert: Option<PathBuf>,
    /// Chemin vers la clé privée PKCS#8 du client correspondant à `client_cert` (format DER).
    pub client_key: Option<PathBuf>,
}

type Topics = Arc<tokio::sync::Mutex<HashMap<TopicName, Topic>>>;

/// Client pub/sub QUIC permettant de publier et recevoir des messages sur des topics.
///
/// # Méthodes principales
///
/// - [`PSClient::new`] : crée un client non connecté
/// - [`PSClient::create_and_connect`] : établit la connexion QUIC (avec ou sans certificat client mTLS) via [`CliOpt`]
/// - [`PSClient::create_topic`] : crée un topic fiable (stream) ou non fiable (datagramme)
/// - [`PSClient::subscribe`] / [`PSClient::unsubscribe`] : gère les abonnements par [`TopicFilter`] (exact ou wildcards `+` / `#`)
/// - [`PSClient::publish`] / [`PSClient::publish_unreliable`] : publie un message binaire sur un topic
/// - [`PSClient::recv`] / [`PSClient::try_recv`] : lit les messages reçus sur un topic
/// - [`PSClient::close`] : ferme proprement la connexion QUIC
///
/// # Logs
///
/// Les logs sont émis via [`tracing`] (voir la documentation de la crate [`crate`] pour les activer).
#[derive(Clone)]
pub struct PSClient {
    /// Identifiant unique (UUID v4) reçu du serveur dans le message `Welcome`.
    pub id: Option<Uuid>,
    pub topic_name: Option<TopicName>,

    server: Option<Arc<Server>>,
    /// Boîtes de réception locales indexées par nom de topic.
    pub topics: Topics,
    notify: Arc<tokio::sync::Notify>,

    request_id: Arc<tokio::sync::Mutex<u32>>,
}


impl PSClient {
    pub fn new() -> Self {
        PSClient {
            id: None,
            topic_name: None,
            server: None,
            topics: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            notify: Arc::new(tokio::sync::Notify::new()),
            request_id: Arc::new(tokio::sync::Mutex::new(0)),
        }
    }

    ///Ouvre la connexion avec le serveur et ouvre un stream de communication. Le serveur doit être en écoute sur l'adresse et le port spécifiés.
    pub async fn create_and_connect(&mut self, options: CliOpt) -> Result<()> {
        //type cryptographique par défaut pour rustls
        let _ = rustls::crypto::ring::default_provider().install_default();

        let url = options.url_server;
        let url_host = url.host_str().ok_or_else(|| anyhow!("URL sans hôte"))?;
        let url_host = url_host.trim_start_matches('[').trim_end_matches(']').to_string();
        let remote = (url_host.clone(), url.port().unwrap_or(4433))
            .to_socket_addrs()?
            .next()
            .ok_or_else(|| anyhow!("Could not resolve address"))?;

        //certificate handling
        let cert_name = options.server_name.unwrap_or(url_host);
        let mut roots = rustls::RootCertStore::empty();
        if let Some(ca_path) = options.cert {
            roots.add(CertificateDer::from(fs::read(ca_path)?))?;
        } else {
            let dirs = directories_next::ProjectDirs::from("org", "orga", "pubsub").ok_or_else(|| anyhow!("dossier de données introuvable"))?;
            match fs::read(dirs.data_local_dir().join("tls").join("cert.der")) {
                Ok(cert) => {
                    roots.add(CertificateDer::from(cert))?;
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    info!("Local server certificate not found");
                }
                Err(e) => {
                    error!("Failed to open local server certificate: {}", e);
                }
            }
        }

        //create the client configuration
        let builder = rustls::ClientConfig::builder().with_root_certificates(roots);
        let mut client_crypto = match (&options.client_cert, &options.client_key) {
            (Some(cert_path), Some(key_path)) => {
                let cert_chain = vec![CertificateDer::from(fs::read(cert_path)?)];
                let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(fs::read(key_path)?));
                builder.with_client_auth_cert(cert_chain, key)?
            }
            _ => builder.with_no_client_auth(),
        };
        client_crypto.alpn_protocols = common::ALPN_PUBSUB_CLIENT.iter().map(|&x| x.into()).collect();

        let client_config = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(client_crypto)?));
        let mut endpoint = quinn::Endpoint::client(options.bind)?;
        endpoint.set_default_client_config(client_config);

        //connect to the server
        let conn = endpoint
            .connect(remote, &cert_name)?
            .await
            .map_err(|e| anyhow!("Failed to connect: {}", e))?;

        info!("Connected to {} at {}", cert_name, remote);

        let (send, mut recv) = conn
            .accept_bi()
            .await
            .map_err(|e| anyhow!("Failed to accept stream: {}", e))?;

        //receive the welcome message from the server
        let Some(data) = common::read_message(&mut recv).await? else {
            bail!("Connexion fermée avant réception du Welcome");
        };
        let common::ServerMessage::Welcome(id) =
            common::ServerMessage::deserialize(&data).map_err(|e| anyhow!(e))?
        else {
            bail!("Premier message attendu : Welcome");
        };
        self.id = Some(id);
        info!("Received Welcome message with id: {}", id);

        //store the server connection and endpoint in the PSClient struct
        let server = Arc::new(Server {
            connection: conn.clone(),
            send: tokio::sync::Mutex::new(send),
        });
        self.server = Some(Arc::clone(&server));

        let handler = ServerMessageHandlerImpl {
            client: self.clone(),
            server: Arc::clone(&server),
        };

        let dgram_handler = handler.clone();
        let dgram_conn = conn.clone();

        let dgram_task = tokio::spawn(async move {
            let _ = Self::read_loop_dgram(dgram_conn, &dgram_handler).await;
        });

        tokio::spawn(async move {
            if let Err(e) = Self::read_loop(&handler, &mut recv).await {
                error!("read loop failed: {e}");
            }
        });

        Ok(())
    }

    async fn read_loop(handler: &ServerMessageHandlerImpl, recv: &mut RecvStream) -> Result<()> {
        let id = handler.server.connection.stable_id();
        loop {
            let Some(data) = common::read_message(recv).await? else {
                info!("client {id} closed its stream");
                return Ok(());
            };
            let msg = common::ServerMessage::deserialize(&data).map_err(|e| anyhow!(e))?;
            msg.handle_message(handler).await.map_err(|e| anyhow!(e))?;
        }
    }

    async fn read_loop_dgram(conn: Connection, handler: &ServerMessageHandlerImpl) -> Result<()> {
        loop {
            match conn.read_datagram().await {
                Ok(bytes) => {
                    match common::ServerMessage::deserialize(&bytes) {
                        // seul Publish a du sens en datagramme
                        Ok(msg @ common::ServerMessage::Publish(..)) => {
                            if let Err(e) = msg.handle_message(handler).await {
                                error!("datagramme refusé : {e}");
                            }
                        }
                        Ok(_) => error!("commande interdite en datagramme"),
                        Err(e) => error!("datagramme invalide : {e}"),
                    }
                }
                Err(_) => {
                    info!("client {} closed its datagram stream", conn.stable_id());
                    return Ok(());
                }
            }
        }
    }

    /// Retire et renvoie le plus ancien message reçu sur `topic` (None si l'inbox est vide).
    pub async fn try_recv(&self, topic: &TopicName) -> Option<Vec<u8>> {
        self.topics.lock().await.get_mut(topic)?.inbox.pop_front()
    }

    /// Attend et retire le plus ancien message reçu sur `topic` (sans attente active).
    pub async fn recv(&self, topic: &TopicName) -> Vec<u8> {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Some(msg) = self.try_recv(topic).await {
                return msg;
            }
            notified.await;
        }
    }

    /// Renvoie tous les messages reçus sur tous les topics depuis le dernier appel.
    pub async fn receive_messages(&self) -> Vec<(TopicName, Vec<u8>)> {
        let mut messages = Vec::new();
        let mut topics = self.topics.lock().await;
        for (topic_name, topic) in topics.iter_mut() {
            while let Some(message) = topic.inbox.pop_front() {
                messages.push((topic_name.clone(), message));
            }
        }
        messages
    }

    /// renvoie tout les messages reçus par rapport à un topic filter
    pub async fn receive_messages_by_filter(&self, topic_filter: &TopicFilter) -> Vec<(TopicName, Vec<u8>)> {
        let mut messages = Vec::new();
        let mut topics = self.topics.lock().await;
        for (topic_name, topic) in topics.iter_mut() {
            if topic_filter.matches(topic_name) {
                while let Some(message) = topic.inbox.pop_front() {
                    messages.push((topic_name.clone(), message));
                }
            }
        }
        messages
    }

    /// Ferme proprement la connexion QUIC (arrête les tâches de lecture associées).
    pub fn close(&self) {
        if let Some(server) = &self.server {
            server.connection.close(0u32.into(), b"bye");
        }
    }

    async fn send_message(&self, message: common::ClientMessage) -> Result<()> {
        if let Some(server) = &self.server {
            let data = message.serialize();
            let mut send = server.send.lock().await;
            common::send_message(&mut *send, &data).await?;
            Ok(())
        } else {
            Err(anyhow!("Not connected to a server"))
        }
    }
    
    async fn send_unreliable_message(&self, message: common::ClientMessage) -> Result<()> {
        if let Some(server) = &self.server {
            let data = message.serialize();
            common::send_unreliable_message(&server.connection, data)?;
            Ok(())
        } else {
            Err(anyhow!("Not connected to a server"))
        }
    }
    
    pub async fn publish(&self, topic_name: &TopicName, data: Vec<u8>, ack: bool) -> Result<()> {
        let request_id = {
            let mut id_lock = self.request_id.lock().await;
            *id_lock += 1;
            *id_lock
        };
        let payload = common::PublishPayload {
            topic: topic_name.clone(),
            data,
        };

        self.send_message(common::ClientMessage::Publish(request_id, ack, payload)).await
    }
    
    pub async fn publish_unreliable(&self, topic_name: &TopicName, data: Vec<u8>) -> Result<()> {
        let request_id = {
            let mut id_lock = self.request_id.lock().await;
            *id_lock += 1;
            *id_lock
        };
        let payload = common::PublishPayload {
            topic: topic_name.clone(),
            data,
        };

        self.send_unreliable_message(common::ClientMessage::Publish(request_id, false, payload)).await
    }
    
    pub async fn create_topic(&self, topic_name: &TopicName, reliable: bool) -> Result<()> {
        let request_id = {
            let mut id_lock = self.request_id.lock().await;
            *id_lock += 1;
            *id_lock
        };
        self.send_message(common::ClientMessage::CreateTopic(request_id, topic_name.clone(), reliable)).await
    }
    
    pub async fn subscribe(&self, topic_filter: &TopicFilter) -> Result<()> {
        let request_id = {
            let mut id_lock = self.request_id.lock().await;
            *id_lock += 1;
            *id_lock
        };
        self.send_message(common::ClientMessage::Subscribe(request_id, topic_filter.clone())).await
    }
    
    pub async fn unsubscribe(&self, topic_filter: &TopicFilter) -> Result<()> {
        let request_id = {
            let mut id_lock = self.request_id.lock().await;
            *id_lock += 1;
            *id_lock
        };
        self.send_message(common::ClientMessage::Unsubscribe(request_id, topic_filter.clone())).await
    }
}

#[derive(Clone)]
struct ServerMessageHandlerImpl {
    client: PSClient,
    server: Arc<Server>,
}

impl ServerMessageHandler for ServerMessageHandlerImpl {
    async fn on_ack(&self, request_id: u32) -> std::result::Result<(), String> {
        info!("Received ACK for request ID: {}", request_id);
        Ok(())
    }

    async fn on_error(&self, request_id: u32, topic: String) -> std::result::Result<(), String> {
        error!("Received error for request ID: {}, topic: {}", request_id, topic);
        Ok(())
    }

    ///print the message received from the server


    async fn on_publish(&self, topic: TopicName, message: Vec<u8>) -> std::result::Result<(), String> {
        info!("Received {} bytes on topic {}", message.len(), topic.as_str());

        self.client.topics.lock().await.entry(topic.clone()).or_insert(Topic {
            name: topic.clone(),
            inbox: VecDeque::new(),
        }).inbox.push_back(message);
        self.client.notify.notify_waiters();

        Ok(())
    }

    async fn on_topic_delete(&self, topic: TopicName) -> std::result::Result<(), String> {
        info!("Received topic delete for topic {}", topic.as_str());

        self.client.topics.lock().await.remove(&topic);
        self.client.notify.notify_waiters();

        Ok(())
    }
}