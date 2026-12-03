use std::{
    ascii, fs, io,
    net::SocketAddr,
    path::{self, Path, PathBuf},
    str,
    sync::Arc,
};
use std::collections::{HashMap};
use anyhow::{Context, Result, anyhow};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::pki_types::pem::PemObject;
use quinn::crypto::rustls::QuicServerConfig;
use quinn::{Connection, Incoming, RecvStream};
use tracing::{error, info};
use crate::common;
use crate::common::{ClientMessageHandler, TopicName};
use tokio::sync::{mpsc};

type Clients = Arc<tokio::sync::Mutex<HashMap<usize, Arc<Client>>>>;

struct Client {
    connection: Connection,
    tx: mpsc::Sender<Vec<u8>>,   // file d'envoi (messages déjà sérialisés)
}

impl Client {
    fn new(connection: Connection, send: quinn::SendStream) -> Self {
        let (tx, rx) = mpsc::channel::<Vec<u8>>(256);
        tokio::spawn(Self::writer_task(send, rx));
        Client { connection, tx }
    }

    async fn writer_task(mut send: quinn::SendStream, mut rx: mpsc::Receiver<Vec<u8>>) {
        while let Some(data) = rx.recv().await {
            if let Err(e) = common::send_message(&mut send, &data).await {
                error!("écriture vers le client échouée : {e}");
                break;   // le flux est cassé : on arrête
            }
        }
        // tous les Sender détruits, ou erreur : on ferme proprement le flux
        let _ = send.finish();
    }
}

struct Topic {
    name: TopicName,
    subscribers: Vec<Arc<Client>>,
    reliable: bool, // true if the topic is reliable, false if it is not

    tx_in: mpsc::Sender<Vec<u8>>,
}

/// Options de configuration pour démarrer un [`PSServer`] via [`PSServer::start`].
pub struct ServOpt {
    /// Chemin vers la clé privée TLS du serveur (format DER ou PEM).
    pub key: PathBuf,
    /// Chemin vers le certificat TLS du serveur (format DER ou PEM).
    pub cert: PathBuf,
    /// Active la validation d'adresse sans état (QUIC stateless retry) contre le spoofing.
    pub stateless_retry: bool,
    /// Adresse IP et port d'écoute du serveur (ex. `"[::]:4433"` ou `"127.0.0.1:4433"`).
    pub listen: SocketAddr,
    /// Adresse IP à bloquer (les connexions provenant de cette adresse sont refusées).
    pub block: Option<SocketAddr>,
    /// Nombre maximal de connexions simultanées autorisées (`None` = illimité).
    pub connection_limit: Option<usize>,
}

type Topics = Arc<tokio::sync::Mutex<HashMap<TopicName, Topic>>>;

/// Serveur pub/sub QUIC gérant les connexions clients, les topics et la diffusion des messages.
///
/// # Méthodes principales
///
/// - [`PSServer::create_certificate`] : génère une paire certificat/clé auto-signée (dev)
/// - [`PSServer::new`] : crée une instance de serveur
/// - [`PSServer::start`] : démarre l'écoute QUIC avec les options [`ServOpt`]
///
/// # Logs
///
/// Les logs sont émis via [`tracing`] (voir la documentation de la crate [`crate`] pour les activer).
#[derive(Clone)]
pub struct PSServer {
    topics: Topics, //hashmap of topics with name as key and topic as value
    clients: Clients,
}

impl PSServer {
    pub fn new() -> Self {
        PSServer {
            topics: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            clients: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
        }
    }

    pub async fn start(&self, options: ServOpt) -> Result<()> {
        //type cryptographique par défaut pour rustls
        let _ = rustls::crypto::ring::default_provider().install_default();

        let (cert, key) = Self::get_key_and_cert(&options.cert, &options.key)?;

        let mut server_crypto = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(cert, key)
            .context("failed to create server config")?;
        server_crypto.alpn_protocols = common::ALPN_PUBSUB.iter().map(|&x| x.into()).collect();

        let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(
            QuicServerConfig::try_from(server_crypto).context("invalid QUIC crypto config")?,
        ));

        // setup transport config
        let transport_config = Arc::get_mut(&mut server_config.transport)
            .context("transport config already shared")?;
        transport_config.max_concurrent_bidi_streams(1_u8.into()); // un seul flux par client

        let endpoint = quinn::Endpoint::server(server_config, options.listen)
            .context("failed to create server endpoint")?;
        info!("listening on {}", endpoint.local_addr()?);

        while let Some(conn) = endpoint.accept().await {
            if options
                .connection_limit
                .is_some_and(|n| endpoint.open_connections() >= n)
            {
                info!("refusing due to open connection limit");
                conn.refuse();
            } else if Some(conn.remote_address()) == options.block {
                info!("refusing blocked client IP address");
                conn.refuse();
            } else if options.stateless_retry && !conn.remote_address_validated() {
                info!("requiring connection to validate its address");
                if let Err(e) = conn.retry() {
                    error!("failed to send retry: {e}");
                }
            } else {
                info!("accepting connection");
                let server = self.clone();
                tokio::spawn(async move {
                    if let Err(e) = server.handle_connection(conn).await {
                        error!("connection failed: {e}");
                    }
                });
            }
        }

        Ok(())
    }

    fn get_key_and_cert(cert_path: &Path, key_path: &Path,) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
        let (cert, key) = {
            let key = if key_path.extension().is_some_and(|x| x == "der") {
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                    fs::read(key_path).context("failed to read private key file")?,
                ))
            } else {
                PrivateKeyDer::from_pem_file(key_path)
                    .context("failed to read PEM from private key file")?
            };

            let cert_chain = if cert_path.extension().is_some_and(|x| x == "der") {
                vec![CertificateDer::from(
                    fs::read(cert_path).context("failed to read certificate chain file")?,
                )]
            } else {
                CertificateDer::pem_file_iter(cert_path)
                    .context("failed to read PEM from certificate chain file")?
                    .collect::<Result<_, _>>()
                    .context("invalid PEM-encoded certificate")?
            };

            (cert_chain, key)
        };

        Ok((cert, key))
    }

    /// Crée un certificat auto-signé et sa clé privée.
    ///
    /// Si aucun chemin n'est fourni, les fichiers sont écrits dans le dossier
    /// de données de l'application (sous-dossier `tls`).
    ///
    /// # Arguments
    ///
    /// * `cert_path` - chemin du certificat, ou `None` pour le chemin par défaut
    /// * `key_path` - chemin de la clé privée, ou `None` pour le chemin par défaut
    ///
    /// # Returns
    ///
    /// Les chemins `(certificat, clé)` des fichiers utilisés.
    ///
    /// # Errors
    ///
    /// Renvoie une erreur si un seul des deux fichiers existe, ou si
    /// l'écriture sur le disque échoue.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// let (cert_path, key_path) = PSServer::create_certificate(None, None)?;
    /// ```
    pub fn create_certificate(cert_path: Option<PathBuf>, key_path: Option<PathBuf>) -> Result<(PathBuf,PathBuf)> {
        let default_dir = || -> Result<PathBuf> {
            let dirs = directories_next::ProjectDirs::from("org", "orga", "pubsub")
                .context("impossible de déterminer le dossier de données")?;
            Ok(dirs.data_local_dir().join("tls"))
        };

        let cert_path = match cert_path {
            Some(p) => p,
            None => default_dir()?.join("cert.der"),
        };
        let key_path = match key_path {
            Some(p) => p,
            None => default_dir()?.join("key.der"),
        };

        if cert_path.exists() && key_path.exists() {
            return Ok((cert_path, key_path));   // déjà là, rien à faire
        }
        if cert_path.exists() || key_path.exists() {
            anyhow::bail!("un seul des deux fichiers existe : état incohérent, supprime-les");
        }

        let generated = rcgen::generate_simple_self_signed(vec!["localhost".into()])
            .context("échec de la génération du certificat")?;
        let key = PrivatePkcs8KeyDer::from(generated.signing_key.serialize_der());

        if let Some(parent) = cert_path.parent() {
            fs::create_dir_all(parent).context("failed to create certificate directory")?;
        }
        fs::write(&cert_path, generated.cert.der()).context("failed to write certificate")?;

        if let Some(parent) = key_path.parent() {
            fs::create_dir_all(parent).context("failed to create key directory")?;
        }
        fs::write(&key_path, key.secret_pkcs8_der()).context("failed to write private key")?;

        Ok((cert_path, key_path))
    }
    async fn handle_connection(&self, incoming: Incoming) -> Result<()> {
        let connection = incoming.await?;
        let id = connection.stable_id();
        info!("accepted connection from {} with id {}", connection.remote_address(), id);

        let (send, mut recv) = match connection.accept_bi().await {
            Ok(s) => s,
            Err(quinn::ConnectionError::ApplicationClosed { .. }) => {
                info!("connection closed by peer");
                return Ok(());
            }
            Err(e) => return Err(e.into()),
        };

        let client = Arc::new(Client::new(connection.clone(), send));
        self.clients.lock().await.insert(id, Arc::clone(&client));

        let dgram_handler = ClientMessageHandlerImpl {
            server: self.clone(),
            client: Arc::clone(&client)
        };
        let dgram_conn = connection.clone();

        let dgram_task = tokio::spawn(async move {
            let _ = Self::read_loop_dgram(dgram_conn, &dgram_handler).await;
        });//TODO: voir si faire handle custom

        let handler = ClientMessageHandlerImpl {
            server: self.clone(),
            client: Arc::clone(&client),
        };
        let result = Self::read_loop(&handler, &mut recv).await;

        // nettoyage dans tous les cas
        dgram_task.abort();
        self.clients.lock().await.remove(&id);

        {
            let mut topics = self.topics.lock().await;
            topics.retain(|name, t| {
                let before = t.subscribers.len();
                t.subscribers.retain(|c| c.connection.stable_id() != id);
                let was_subscribed = t.subscribers.len() != before;
                let remove = was_subscribed && t.subscribers.is_empty();
                
                let name = name.as_str();
                if remove { info!("Topic {name} supprimé : plus d'abonnés"); }
                !remove
            });
        }   // verrou relâché ici

        connection.close(0u32.into(), b"bye");

        result
    }
    async fn read_loop(handler: &ClientMessageHandlerImpl, recv: &mut RecvStream) -> Result<()> {
        let id = handler.client.connection.stable_id();
        loop {
            let Some(data) = common::read_message(recv).await? else {
                info!("client {id} closed its stream");
                return Ok(());
            };

            // malformé : on coupe la connexion (le ? remonte l'erreur)
            let msg = common::ClientMessage::deserialize(&data).map_err(|e| anyhow!(e))?;

            let req_id = msg.request_id();
            match msg.handle_message(handler).await {
                Ok(()) => {
                    if req_id == 0 { continue; } // pas d'Ack pour les messages sans request_id

                    if let Err(e) = handler.server.send_ack(&handler.client, req_id).await {
                        error!("client {id} : échec de l'envoi de l'Ack : {e}");
                    }
                }
                Err(e) => {
                    error!("client {id} : {e}");
                    // on envoie un message d'erreur au client, mais on ne ferme pas la connexion
                    if let Err(e) = handler.server.send_error(&handler.client, req_id, e).await {
                        error!("client {id} : échec de l'envoi du message d'erreur : {e}");
                    }
                }
            }
        }
    }

    async fn read_loop_dgram(conn: Connection, handler: &ClientMessageHandlerImpl) -> Result<()> {
        loop {
            match conn.read_datagram().await {
                Ok(bytes) => {
                    match common::ClientMessage::deserialize(&bytes) {
                        // seul Publish a du sens en datagramme
                        Ok(msg @ common::ClientMessage::Publish(..)) => {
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

    async fn inbox_worker(mut rx: mpsc::Receiver<Vec<u8>>, tx_out: mpsc::Sender<Vec<u8>>) {
        while let Some(msg) = rx.recv().await {
            // transformation / filtrage / job éventuel ici
            if tx_out.send(msg).await.is_err() { break; }
        }
        // rx fermé (plus de Sender) : on sort, ce qui ferme tx_out et arrête l'étage suivant
    }

    async fn outbox_worker(server: PSServer, name: TopicName, mut rx: mpsc::Receiver<Vec<u8>>) {
        while let Some(msg) = rx.recv().await {
            let (subs, reliable) = {
                let topics = server.topics.lock().await;
                match topics.get(&name) {
                    Some(t) => (t.subscribers.clone(), t.reliable),
                    None => return,
                }
            };
            let msg = common::PublishPayload { topic: name.clone(), data: msg };
            let data = common::ServerMessage::Publish(msg).serialize();

            for sub in &subs {
                if reliable {
                    match sub.tx.try_send(data.clone()) {
                        Ok(()) => {}
                        Err(mpsc::error::TrySendError::Full(_)) => {
                            error!("client {} trop lent, message jeté", sub.connection.stable_id());
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => {
                            // tâche d'écriture morte : le client sera nettoyé par handle_connection
                        }
                    }
                } else if let Err(e) = common::send_unreliable_message(&sub.connection, data.clone()) {
                    error!("datagramme échoué : {e}");
                }
            }
        }
    }

    ///check if the topic has any subscribers, if yes do nothing, if no, delete the topic, if the topic does not exist, return an error
    async fn delete_topic(&self, topic: TopicName) -> std::result::Result<(), String> {
        let mut topics = self.topics.lock().await;
        if let Some(t) = topics.get(&topic) {
            if t.subscribers.is_empty() {
                topics.remove(&topic);
                info!("Topic {} deleted because it has no subscribers", topic.as_str());
                Ok(())
            } else {
                info!("Topic {} not deleted because it has subscribers", topic.as_str());
                Ok(())
            }
        } else {
            Err(format!("Topic {} does not exist", topic.as_str()))
        }
    }

    async fn send_error(&self, client: &Client, request_id: u32, error: String) -> Result<()> {
        let msg = common::ServerMessage::Error(request_id, error);
        let data = msg.serialize();
        client.tx.send(data).await.map_err(|e| anyhow!("failed to send error message: {e}"))
    }

    async fn send_ack(&self, client: &Client, request_id: u32) -> Result<()> {
        let msg = common::ServerMessage::Ack(request_id);
        let data = msg.serialize();
        client.tx.send(data).await.map_err(|e| anyhow!("failed to send ack message: {e}"))
    }
}

#[derive(Clone)]
struct ClientMessageHandlerImpl {
    server: PSServer,
    client: Arc<Client>
}

impl ClientMessageHandler for ClientMessageHandlerImpl {
    async fn on_create_topic(&self, request_id: u32, topic: TopicName, reliable: bool) -> Result<(), String> {
        let (tx_in, rx_in) = mpsc::channel::<Vec<u8>>(1024);
        let (tx_out, rx_out) = mpsc::channel::<Vec<u8>>(1024);

        {
            let mut topics = self.server.topics.lock().await;
            if topics.contains_key(&topic) {
                return Err(format!("Topic {} already exists", topic.as_str()));
            }
            topics.insert(topic.clone(), Topic {
                name: topic.clone(),
                subscribers: Vec::new(),
                reliable,
                tx_in,
            });
        }   // verrou relâché

        tokio::spawn(PSServer::inbox_worker(rx_in, tx_out));
        tokio::spawn(PSServer::outbox_worker(self.server.clone(), topic.clone(), rx_out));

        info!("Topic {} created (reliable: {})", topic.as_str(), reliable);
        Ok(())
    }

    async fn on_subscribe(&self, request_id: u32, topic: TopicName) -> std::result::Result<(), String> {
        let mut topics = self.server.topics.lock().await;
        if let Some(t) = topics.get_mut(&topic) {
            let id = self.client.connection.stable_id();
            if !t.subscribers.iter().any(|c| c.connection.stable_id() == id) { t.subscribers.push(Arc::clone(&self.client)) };

            info!("Client {} subscribed to topic {}", id, topic.as_str());
            Ok(())
        } else {
            Err(format!("Topic {} does not exist", topic.as_str()))
        }
    }

    async fn on_unsubscribe(&self, request_id: u32, topic: TopicName) -> std::result::Result<(), String> {
        let mut topics = self.server.topics.lock().await;
        if let Some(t) = topics.get_mut(&topic) && t.subscribers.iter().any(|c| c.connection.stable_id() == self.client.connection.stable_id()) {
            t.subscribers.retain(|c| c.connection.stable_id() != self.client.connection.stable_id());
            info!("Client {} unsubscribed from topic {}", self.client.connection.stable_id(), topic.as_str());

            drop(topics);
            self.server.delete_topic(topic).await?;
            Ok(())
        } else {
            Err(format!("Topic {} does not exist", topic.as_str()))
        }
    }

    ///put the message in the inbox of the topic, if the topic exists, otherwise return an error
    async fn on_publish(&self, request_id: u32, topic: TopicName, message: Vec<u8>) -> Result<(), String> {
        // on clone le Sender sous verrou court, puis on envoie HORS verrou
        let tx = {
            let topics = self.server.topics.lock().await;
            topics.get(&topic).ok_or(format!("Topic {} does not exist", topic.as_str()))?.tx_in.clone()
        };
        tx.try_send(message).map_err(|e| match e {
            mpsc::error::TrySendError::Full(_) => "topic saturé".to_string(),
            mpsc::error::TrySendError::Closed(_) => "topic fermé".to_string(),
        })
    }//TODO: VOIR SI REMPLACER TRY_SEND PAR TIMEOUT
}