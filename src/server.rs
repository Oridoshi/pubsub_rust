use std::{
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
    str,
    sync::Arc,
};
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};
use std::sync::atomic::{AtomicU32, Ordering};
use anyhow::{Context, Result, anyhow};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::pki_types::pem::PemObject;
use quinn::crypto::rustls::QuicServerConfig;
use quinn::{Connection, Incoming, RecvStream};
use tracing::{error, info, warn};
use crate::common;
use crate::common::{ClientMessageHandler, TopicFilter, TopicName};
use tokio::sync::{mpsc};
use uuid::Uuid;
use crate::topic_tree::{TopicEvent, TopicTree};
use crate::access::{ClientInfo, AccessPolicy, AllowAllPolicy, PinnedServiceCertVerifier};

type Clients = Arc<tokio::sync::Mutex<HashMap<Uuid, Arc<Client>>>>;

pub(crate) struct Client {
    pub info: ClientInfo,
    pub connection: Connection,
    pub tx: mpsc::Sender<Vec<u8>>,   // file d'envoi (messages déjà sérialisés)
    pub limiter: std::sync::Mutex<RateLimiter>,
    pub violations: AtomicU32,
}

impl Client {
    fn new(id: Uuid, connection: Connection, send: quinn::SendStream, trusted: bool) -> Self {
        let (tx, rx) = mpsc::channel::<Vec<u8>>(256);
        tokio::spawn(Self::writer_task(send, rx));
        let info = ClientInfo {
            id,
            remote_addr: connection.remote_address(),
            trusted
        };
        let limiter = std::sync::Mutex::new(RateLimiter::new());
        Client {
            info,
            connection,
            tx,
            limiter,
            violations: AtomicU32::new(0),
        }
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

    fn record_violation(&self, max: u32, reason: &str) {
        let violations = self.violations.fetch_add(1, Ordering::SeqCst) + 1;
        warn!("Client {} violation {}: {}", self.info.id, violations, reason);
        if violations > max {
            self.kick("Too many violations");
        }
    }

    fn kick(&self, reason: &str) {
        warn!("Client {} kicked: {}", self.info.id, reason);
        let err_msg = common::ServerMessage::Error(0, reason.to_string()).serialize();
        let _ = self.tx.try_send(err_msg);
        self.connection.close(0u32.into(), reason.as_bytes());
    }
}

/// Limites de ressources et protection anti-abus appliquées par client.
pub struct ClientQuotas {
    /// Profondeur maximale autorisée pour un [`TopicName`] créé par un client.
    pub max_depth: usize,
    /// Taille maximale en octets d'un message publié.
    pub max_message_size: usize,
    /// Nombre maximal de messages publiés par seconde (fenêtre fixe de 1 s).
    pub max_message_per_sec: u32,
    /// Nombre maximal de violations (accès refusé, quota dépassé) avant déconnexion forcée (kick).
    pub max_violations: u32,
}

pub(crate) struct RateLimiter {
    window_start: Instant,
    count: u32,
}

impl RateLimiter {
    fn new() -> Self {
        Self { window_start: Instant::now(), count: 0 }
    }

    fn check(&mut self, max_per_sec: u32) -> bool {
        if self.window_start.elapsed() >= Duration::from_secs(1) {
            self.window_start = Instant::now();
            self.count = 0;
        }
        if self.count >= max_per_sec {
            return false;
        }
        self.count += 1;
        true
    }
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
    /// Si `true`, la création d'un topic parent est autorisée si le topic demandé n'existe pas.
    pub create_parent_topic: bool,

    /// Liste des certificats clients (DER) reconnus comme clients de confiance (`ClientInfo::trusted = true`).
    /// Si vide, l'authentification par certificat client est désactivée.
    pub trusted_client_certs: Vec<PathBuf>,
    /// Quotas appliqués par client (`None` = quotas par défaut : profondeur 10, 1 Mo, 1000 msg/s, 10 violations).
    pub client_quotas: Option<Arc<ClientQuotas>>,
    /// Politique d'accès unique (implémentation de [`AccessPolicy`], vérifie `client.trusted` si besoin). Défaut : [`AllowAllPolicy`].
    pub policy: Option<Arc<dyn AccessPolicy>>,
}

/// Serveur pub/sub QUIC gérant les connexions clients, l'arbre de topics et la diffusion des messages.
///
/// # Méthodes principales
///
/// - [`crate::common::create_certificate`] : génère une paire certificat/clé auto-signée (dev)
/// - [`PSServer::new`] : crée une instance de serveur
/// - [`PSServer::start`] : démarre l'écoute QUIC avec les options [`ServOpt`]
/// - [`PSServer::create_topic`] / [`PSServer::delete_topic`] : crée ou ferme proprement un topic (et ses enfants)
/// - [`PSServer::publish`] : publie un message depuis l'application hôte
/// - [`PSServer::subscribe_client`] / [`PSServer::unsubscribe_client`] : gère les abonnements d'un client côté serveur
///
/// # Logs
///
/// Les logs sont émis via [`tracing`] (voir la documentation de la crate [`crate`] pour les activer).
#[derive(Clone)]
pub struct PSServer {
    topic_tree: Arc<tokio::sync::Mutex<TopicTree>>, //hashmap of topics with name as key and topic as value
    default_client_topic_path: TopicName,
    clients: Clients,
    client_quotas: Arc<ClientQuotas>,
    policy: Arc<dyn AccessPolicy>,
}

const DEFAULT_CLIENT_TOPIC_PATH: &str = "client";
const DEFAULT_CLIENT_QUOTAS: ClientQuotas = ClientQuotas {
    max_depth: 10,
    max_message_size: 1024 * 1024, // 1 MB
    max_message_per_sec: 1000,
    max_violations: 10,
};
fn default_client_policy() -> Arc<dyn AccessPolicy> {
    Arc::new(AllowAllPolicy)
}


impl PSServer {
    pub fn new() -> Self {
        PSServer {
            topic_tree: Arc::new(tokio::sync::Mutex::new(TopicTree::new(Some(true)))),
            default_client_topic_path: TopicName::new(DEFAULT_CLIENT_TOPIC_PATH).unwrap(), // default topic path for clients to subscribe to, can be changed later
            clients: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            client_quotas: Arc::new(DEFAULT_CLIENT_QUOTAS),
            policy: default_client_policy(),
        }
    }

    pub async fn start(&mut self, options: ServOpt) -> Result<()> {
        //type cryptographique par défaut pour rustls
        let _ = rustls::crypto::ring::default_provider().install_default();

        let allowed_certs = options.trusted_client_certs.iter().map(|path| {
            let cert_bytes = fs::read(path).context("failed to read trusted client certificate file")?;
            Ok(cert_bytes)
        }).collect::<Result<HashSet<Vec<u8>>>>()?;

        let (cert, key) = Self::get_key_and_cert(&options.cert, &options.key)?;

        let builder = rustls::ServerConfig::builder();
        let mut server_crypto = if allowed_certs.is_empty() {
            builder.with_no_client_auth().with_single_cert(cert, key)?
        } else {
            let verifier = Arc::new(PinnedServiceCertVerifier::new(allowed_certs));
            builder.with_client_cert_verifier(verifier).with_single_cert(cert, key)?
        };
        server_crypto.alpn_protocols = common::ALPN_PUBSUB_CLIENT.iter().map(|&x| x.into()).collect();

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

        //topic setting
        self.topic_tree.lock().await.set_create_parent(options.create_parent_topic);
        let _ = self.create_topic(self.default_client_topic_path.clone(), true).await;

        self.client_quotas = options.client_quotas.unwrap_or_else(|| Arc::new(DEFAULT_CLIENT_QUOTAS));

        //policy
        self.policy = options.policy.unwrap_or_else(|| default_client_policy());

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
                let mut server = self.clone();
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
    async fn handle_connection(&mut self, incoming: Incoming) -> Result<()> {
        let connection = incoming.await?;
        let id = Uuid::new_v4();
        info!("accepted connection from {} with id {}", connection.remote_address(), id);

        let (mut send, mut recv) = connection.open_bi().await?;

        // on envoie un message de bienvenue au client avec son ID
        let welcome = common::ServerMessage::Welcome(id).serialize();
        common::send_message(&mut send, &welcome).await?;

        let is_trusted = connection
            .peer_identity()
            .and_then(|id| id.downcast::<Vec<CertificateDer<'static>>>().ok())
            .is_some_and(|certs| !certs.is_empty());

        if is_trusted {
            info!("Client {} is trusted (presented a valid certificate)", id);
        } else {
            info!("Client {} is not trusted (no valid certificate presented)", id);
        }

        let client = Arc::new(Client::new(id, connection.clone(), send, is_trusted));
        self.clients.lock().await.insert(id, Arc::clone(&client));

        let mut dgram_handler = ClientMessageHandlerImpl {
            server: self.clone(),
            client: Arc::clone(&client)
        };

        let dgram_task = tokio::spawn(async move {
            let _ = Self::read_loop_dgram(&mut dgram_handler).await;
        });//TODO: voir si faire handle custom

        let mut handler = ClientMessageHandlerImpl {
            server: self.clone(),
            client: Arc::clone(&client),
        };
        let result = Self::read_loop(&mut handler, &mut recv).await;

        // nettoyage dans tous les cas
        dgram_task.abort();
        self.clients.lock().await.remove(&id);

        {
            match self.topic_tree.lock().await.unsubscribe_all(id) {
                Ok(_) => info!("client {} unsubscribed from all topics", id),
                Err(e) => error!("failed to unsubscribe client {} from all topics: {}", id, e),
            }
        }   // verrou relâché ici


        connection.close(0u32.into(), b"bye");

        result
    }
    async fn read_loop(handler: &mut ClientMessageHandlerImpl, recv: &mut RecvStream) -> Result<()> {
        let id = handler.client.info.id;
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
                    if !msg.wants_ack() { continue; }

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

    async fn read_loop_dgram(handler: &mut ClientMessageHandlerImpl) -> Result<()> {
        loop {
            match handler.client.connection.read_datagram().await {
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
                    info!("client {} closed its datagram stream", handler.client.info.id);
                    return Ok(());
                }
            }
        }
    }

    async fn inbox_worker(mut rx: mpsc::Receiver<TopicEvent>, tx_out: mpsc::Sender<TopicEvent>) {
        while let Some(msg) = rx.recv().await {
            // transformation / filtrage / job éventuel ici
            if tx_out.send(msg).await.is_err() { break; }
        }
        // rx fermé (plus de Sender) : on sort, ce qui ferme tx_out et arrête l'étage suivant
    }

    async fn outbox_worker(self, topic_name: TopicName, mut rx: mpsc::Receiver<TopicEvent>) {
        while let Some(msg) = rx.recv().await {
            let (subs, reliable) = {
                let tree = self.topic_tree.lock().await;
                let (mut subs, reliable) = match tree.get(&topic_name) {
                    Some(topic) => (topic.subscribers.clone(), topic.reliable),
                    None => return,
                };
                for sub in tree.get_wildcard_subscribers(&topic_name) {
                    subs.insert(sub.info.id, sub);
                }
                (subs, reliable)
            };

            let mut is_delete = false;

            let data = match msg {
                TopicEvent::Message(data) =>{
                    let payload = common::PublishPayload {
                        topic: topic_name.clone(),
                        data,
                    };

                    common::ServerMessage::Publish(payload).serialize()
                },
                TopicEvent::Delete() => {
                    self.topic_tree.lock().await.finish_closing(&topic_name).ok();
                    is_delete = true;
                    common::ServerMessage::TopicDelete(topic_name.clone()).serialize()
                }
            };

            for sub in &subs {
                let sub = sub.1.clone();
                if reliable || is_delete {
                    match sub.tx.try_send(data.clone()) {
                        Ok(()) => {}
                        Err(mpsc::error::TrySendError::Full(_)) => {
                            error!("client {} trop lent, message jeté", sub.info.id);
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => {
                            // tâche d'écriture morte : le client sera nettoyé par handle_connection
                        }
                    }
                } else if let Err(e) = common::send_unreliable_message(&sub.connection, data.clone()) {
                    error!("datagramme échoué : {e}");
                }
            }

            if is_delete {
                info!("Topic {} deleted", topic_name.as_str());
                break
            }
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

    async fn can_delete(&self, topic_name: &TopicName) -> bool {
        match self.topic_tree.lock().await.get(topic_name) {
            Some(t) => !t.has_subscribers(),
            None => false,
        }
    }

    ///check if the topic has any subscribers, if yes do nothing, if no, delete the topic, if the topic does not exist, return an error
    pub async fn delete_topic(&self, topic_name: TopicName) -> std::result::Result<(), String> {
        if !self.can_delete(&topic_name).await {
            return Err(format!("Can't delete topic {} because it does not exist", topic_name.as_str()));
        }

        let tx_list = self.topic_tree.lock().await.start_closing(&topic_name)?;

        for tx in tx_list {
            let _ = tx.send(TopicEvent::Delete()).await;
        }

        Ok(())
    }

    pub async fn create_topic(&self, topic_name: TopicName, reliable: bool) -> Result<(), String> {
        let created_topics = {
            match self.topic_tree.lock().await.insert(&topic_name, reliable) {
                Ok(topics) => topics,
                Err(e) => {
                    return Err(e);
                }
            }
        };

        for (topic_name, rx_in) in created_topics {
            let (tx_out, rx_out) = mpsc::channel::<TopicEvent>(1024);

            tokio::spawn(PSServer::inbox_worker(rx_in, tx_out));
            tokio::spawn(PSServer::outbox_worker(self.clone(), topic_name.clone(), rx_out));

            info!("Topic {} created (reliable: {})", topic_name.as_str(), reliable);
        }

        Ok(())
    }

    pub async fn publish(&self, topic_name: TopicName, message: Vec<u8>) -> Result<(), String> {
        // on clone le Sender sous verrou court, puis on envoie HORS verrou
        let tx_in = match self.topic_tree.lock().await.get(&topic_name) {
            Some(t) => {
                if t.closing {
                    let err_msg = format!("Topic {} is closing, cannot publish", topic_name.as_str());
                    return Err(err_msg);
                }

                t.tx_in.clone()
            },
            None => {
                let err_msg = format!("Topic {} does not exist", topic_name.as_str());
                return Err(err_msg);
            }
        };

        let message = TopicEvent::Message(message);
        match tx_in.send(message).await {
            Ok(_) => {
                Ok(())
            }
            Err(e) => {
                let err_msg = format!("Failed to publish message to topic {}: {}", topic_name.as_str(), e);
                Err(err_msg)
            }
        }
    }//TODO: VOIR SI REMPLACER TRY_SEND PAR TIMEOUT

    pub async fn subscribe_client(&self, client_id: Uuid, topic_name: &TopicName) -> Result<(), String> {
        let client = self.clients.lock().await.get(&client_id).cloned()
            .ok_or_else(|| format!("Client Uuid {client_id} is not valid"))?;

        self.topic_tree.lock().await.subscribe(topic_name, client)
            .map_err(|e| format!("Client {client_id} failed to subscribe to topic {}: {e}", topic_name.as_str()))?;

        info!("Client {client_id} subscribed to topic {}", topic_name.as_str());
        Ok(())
    }

    pub async fn unsubscribe_client(&self, client_id: Uuid, topic_name: &TopicName){
        let mut tree = self.topic_tree.lock().await;
        match tree.unsubscribe(topic_name, client_id) {
            Ok(_) => {
                info!("Client {client_id} unsubscribed from topic {}", topic_name.as_str());
            }
            Err(e) => {
                error!("Client {client_id} failed to unsubscribe from topic {}: {}", topic_name.as_str(), e);
            }
        }
    }

    pub async fn is_client_exist(&self, client_id: &Uuid) -> bool {
        self.clients.lock().await.contains_key(client_id)
    }

    pub(crate) async fn get_client(&self, client_id: &Uuid) -> Option<Arc<Client>> {
        self.clients.lock().await.get(client_id).cloned()
    }
}

#[derive(Clone)]
struct ClientMessageHandlerImpl {
    server: PSServer,
    client: Arc<Client>
}

impl ClientMessageHandler for ClientMessageHandlerImpl {
    async fn on_create_topic(&mut self,topic_name: TopicName, reliable: bool) -> Result<(), String> {
        if !self.server.policy.can_create_topic(&self.client.info, &topic_name) {
            let err_msg = format!("Client {} is not allowed to create topic {}", self.client.info.id, topic_name.as_str());

            self.client.record_violation(self.server.client_quotas.max_violations, "Topic creation not allowed");

            return Err(err_msg);
        }

        if topic_name.depth() > self.server.client_quotas.max_depth {
            let err_msg = format!("Topic {} exceeds the maximum depth ({})", topic_name.as_str(), self.server.client_quotas.max_depth);

            self.client.record_violation(self.server.client_quotas.max_violations, "Maximum topic depth exceeded");

            return Err(err_msg);
        }

        self.server.create_topic(topic_name, reliable).await
    }

    async fn on_subscribe(&mut self, topic_filter: TopicFilter) -> std::result::Result<(), String> {
        if !self.server.policy.can_subscribe(&self.client.info, &topic_filter) {
            let err_msg = format!("Client {} is not allowed to subscribe to topic {}", self.client.info.id, topic_filter.as_str());

            self.client.record_violation(self.server.client_quotas.max_violations, "Subscription not allowed");

            return Err(err_msg);
        }

        if topic_filter.is_wildcard() {
            match self.server.topic_tree.lock().await.add_wildcard_subscription(topic_filter.clone(), Arc::clone(&self.client)) {
                Ok(_) => {
                    info!("Client {} subscribed to wildcard topic {}", self.client.info.id, topic_filter.as_str());
                    Ok(())
                }
                Err(_) => {
                    let err_msg = format!("Wildcard topic {} does not exist", topic_filter.as_str());
                    Err(err_msg)
                }
            }
        } else {
            let topic_name = TopicName::new(topic_filter.as_str().to_string())
                .map_err(|e| format!("Invalid topic name '{}': {}", topic_filter.as_str(), e))?;

            match self.server.topic_tree.lock().await.subscribe(&topic_name, Arc::clone(&self.client)) {
                Ok(_) => {
                    info!("Client {} subscribed to topic {}", self.client.info.id, topic_name.as_str());
                    Ok(())
                }
                Err(_) => {
                    let err_msg = format!("Topic {} does not exist", topic_name.as_str());
                    Err(err_msg)
                }
            }
        }
    }

    async fn on_unsubscribe(&mut self, topic_filter: TopicFilter) -> std::result::Result<(), String> {
        

        if topic_filter.is_wildcard() {
            match self.server.topic_tree.lock().await.remove_wildcard_subscription(&topic_filter, self.client.info.id){
                Ok(_) => {
                    info!("Client {} unsubscribed from wildcard topic {}", self.client.info.id, topic_filter.as_str());
                    Ok(())
                }
                Err(_) => {
                    let err_msg = format!("Wildcard topic {} does not exist", topic_filter.as_str());
                    Err(err_msg)
                }
            }
        } else {
            let topic_name = TopicName::new(topic_filter.as_str().to_string())
                .map_err(|e| format!("Invalid topic name '{}': {}", topic_filter.as_str(), e))?;

            match self.server.topic_tree.lock().await.unsubscribe(&topic_name, self.client.info.id) {
                Ok(_) => {
                    info!("Client {} unsubscribed from topic {}", self.client.info.id, topic_name.as_str());
                    Ok(())
                }
                Err(_) => {
                    let err_msg = format!("Topic {} does not exist", topic_name.as_str());
                    Err(err_msg)
                }
            }
        }
    }

    ///put the message in the inbox of the topic, if the topic exists, otherwise return an error
    async fn on_publish(&mut self, topic_name: TopicName, message: Vec<u8>) -> Result<(), String> {
        if !self.server.policy.can_publish(&self.client.info, &topic_name) {
            let err_msg = format!("Client {} is not allowed to publish to topic {}", self.client.info.id, topic_name.as_str());

            self.client.record_violation(self.server.client_quotas.max_violations, "Publish not allowed");

            return Err(err_msg);
        }

        if message.len() > self.server.client_quotas.max_message_size {
            let err_msg = format!("Message size {} exceeds the maximum allowed size {}", message.len(), self.server.client_quotas.max_message_size);

            self.client.record_violation(self.server.client_quotas.max_violations, "Message size exceeded");

            return Err(err_msg);
        }

        if !self.client.limiter.lock().unwrap().check(self.server.client_quotas.max_message_per_sec) {
            let err_msg = format!("Client {} exceeded the maximum message rate of {} messages per second", self.client.info.id, self.server.client_quotas.max_message_per_sec);

            self.client.record_violation(self.server.client_quotas.max_violations, "Too many messages per second");

            return Err(err_msg);
        }

        self.server.publish(topic_name, message).await
    }

    async fn on_subscribe_client(&mut self, client_id: Uuid, topic_filter: TopicFilter) -> std::result::Result<(), String> {
        if !self.server.policy.can_subscribe_client(&self.client.info, &topic_filter) {
            let err_msg = format!("Client {} is not allowed to subscribe client {} to topic {}", self.client.info.id, client_id, topic_filter.as_str());

            self.client.record_violation(self.server.client_quotas.max_violations, "Subscribe client not allowed");

            return Err(err_msg);
        }

        let Some(client_to_subscribe) = self.server.get_client(&client_id).await else {
            let err_msg = format!("Client {} does not exist", client_id);
            return Err(err_msg);
        };

        if topic_filter.is_wildcard() {
            match self.server.topic_tree.lock().await.add_wildcard_subscription(topic_filter.clone(), Arc::clone(&client_to_subscribe)) {
                Ok(_) => {
                    info!("Client {} subscribed to wildcard topic {}", client_to_subscribe.info.id, topic_filter.as_str());
                    Ok(())
                }
                Err(_) => {
                    let err_msg = format!("Wildcard topic {} does not exist", topic_filter.as_str());
                    Err(err_msg)
                }
            }
        } else {
            let topic_name = TopicName::new(topic_filter.as_str().to_string())
                .map_err(|e| format!("Invalid topic name '{}': {}", topic_filter.as_str(), e))?;

            match self.server.topic_tree.lock().await.subscribe(&topic_name, Arc::clone(&client_to_subscribe)) {
                Ok(_) => {
                    info!("Client {} subscribed to topic {}", client_to_subscribe.info.id, topic_name.as_str());
                    Ok(())
                }
                Err(_) => {
                    let err_msg = format!("Topic {} does not exist", topic_name.as_str());
                    Err(err_msg)
                }
            }
        }
    }

    async fn on_unsubscribe_client(&mut self, client_id: Uuid, topic_filter: TopicFilter) -> std::result::Result<(), String> {
        if !self.server.policy.can_unsubscribe_client(&self.client.info, &topic_filter) {
            let err_msg = format!("Client {} is not allowed to unsubscribe client {} from topic {}", self.client.info.id, client_id, topic_filter.as_str());

            self.client.record_violation(self.server.client_quotas.max_violations, "Unsubscribe client not allowed");

            return Err(err_msg);
        }

        let Some(client_to_unsubscribe) = self.server.get_client(&client_id).await else {
            let err_msg = format!("Client {} does not exist", client_id);
            return Err(err_msg);
        };

        if topic_filter.is_wildcard() {
            match self.server.topic_tree.lock().await.remove_wildcard_subscription(&topic_filter, client_to_unsubscribe.info.id){
                Ok(_) => {
                    info!("Client {} unsubscribed from wildcard topic {}", client_to_unsubscribe.info.id, topic_filter.as_str());
                    Ok(())
                }
                Err(_) => {
                    let err_msg = format!("Wildcard topic {} does not exist", topic_filter.as_str());
                    Err(err_msg)
                }
            }
        } else {
            let topic_name = TopicName::new(topic_filter.as_str().to_string())
                .map_err(|e| format!("Invalid topic name '{}': {}", topic_filter.as_str(), e))?;

            match self.server.topic_tree.lock().await.unsubscribe(&topic_name, client_to_unsubscribe.info.id) {
                Ok(_) => {
                    info!("Client {} unsubscribed from topic {}", client_to_unsubscribe.info.id, topic_name.as_str());
                    Ok(())
                }
                Err(_) => {
                    let err_msg = format!("Topic {} does not exist", topic_name.as_str());
                    Err(err_msg)
                }
            }
        }
    }
}

//------------------------//
// TESTS (PAR IA)
//------------------------//
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rate_limiter_blocks_above_limit_and_resets_after_window() {
        let mut limiter = RateLimiter::new();
        assert!(limiter.check(3));
        assert!(limiter.check(3));
        assert!(limiter.check(3));
        // 4e message dans la même seconde -> refusé
        assert!(!limiter.check(3));

        // Simule l'expiration de la fenêtre d'1 seconde
        limiter.window_start = Instant::now() - Duration::from_secs(2);
        assert!(limiter.check(3));
        assert_eq!(limiter.count, 1);
    }

    #[test]
    fn default_quotas_are_positive() {
        assert!(DEFAULT_CLIENT_QUOTAS.max_depth > 0);
        assert!(DEFAULT_CLIENT_QUOTAS.max_message_size > 0);
        assert!(DEFAULT_CLIENT_QUOTAS.max_message_per_sec > 0);
        assert!(DEFAULT_CLIENT_QUOTAS.max_violations > 0);
    }

    #[test]
    fn atomic_violation_counter_reaches_threshold() {
        let violations = AtomicU32::new(0);
        let max_violations = 3;

        for expected in 1..=max_violations {
            let count = violations.fetch_add(1, Ordering::Relaxed) + 1;
            assert_eq!(count, expected);
            if expected < max_violations {
                assert!(count < max_violations);
            } else {
                assert!(count >= max_violations);
            }
        }
    }

    #[tokio::test]
    async fn trusted_client_mtls_e2e() {
        use crate::client::{CliOpt, PSClient};

        struct TrustedOnlyPolicy;
        impl AccessPolicy for TrustedOnlyPolicy {
            fn can_publish(&self, c: &ClientInfo, _: &TopicName) -> bool { c.trusted }
            fn can_subscribe(&self, c: &ClientInfo, _: &TopicFilter) -> bool { c.trusted }
            fn can_create_topic(&self, c: &ClientInfo, _: &TopicName) -> bool { c.trusted }
            fn can_delete_topic(&self, c: &ClientInfo, _: &TopicName) -> bool { c.trusted }
            fn can_subscribe_client(&self, c: &ClientInfo, _: &TopicFilter) -> bool { c.trusted }
            fn can_unsubscribe_client(&self, c: &ClientInfo, _: &TopicFilter) -> bool { c.trusted }
        }

        let tmp = std::env::temp_dir().join(format!("pubsub_mtls_test_{}", Uuid::new_v4()));
        fs::create_dir_all(&tmp).unwrap();

        let (srv_cert, srv_key) = common::create_certificate(
            Some(tmp.join("srv_cert.der")),
            Some(tmp.join("srv_key.der")),
        )
        .unwrap();
        let (trusted_cert, trusted_key) = common::create_certificate(
            Some(tmp.join("trusted_cert.der")),
            Some(tmp.join("trusted_key.der")),
        )
        .unwrap();
        let (rogue_cert, rogue_key) = common::create_certificate(
            Some(tmp.join("rogue_cert.der")),
            Some(tmp.join("rogue_key.der")),
        )
        .unwrap();

        let port = 44_650;
        let mut server = PSServer::new();
        let opts = ServOpt {
            key: srv_key,
            cert: srv_cert.clone(),
            stateless_retry: false,
            listen: ([127, 0, 0, 1], port).into(),
            block: None,
            connection_limit: None,
            create_parent_topic: true,
            trusted_client_certs: vec![trusted_cert.clone()],
            client_quotas: None,
            policy: Some(Arc::new(TrustedOnlyPolicy)),
        };

        let srv_handle = tokio::spawn(async move {
            let _ = server.start(opts).await;
        });
        tokio::time::sleep(Duration::from_millis(200)).await;

        let url: url::Url = format!("https://127.0.0.1:{port}").parse().unwrap();

        // 1. Client avec certificat autorisé (trusted) -> connexion + create_topic + subscribe + publish OK
        let mut trusted_client = PSClient::new();
        trusted_client
            .create_and_connect(CliOpt {
                url_server: url.clone(),
                server_name: Some("localhost".into()),
                cert: Some(srv_cert.clone()),
                bind: ([127, 0, 0, 1], 0).into(),
                client_cert: Some(trusted_cert),
                client_key: Some(trusted_key),
            })
            .await
            .expect("le client trusted doit pouvoir se connecter");

        let t = TopicName::new("world/doors").unwrap();
        let f = TopicFilter::new("world/#").unwrap();
        trusted_client.create_topic(&t, true).await.unwrap();
        trusted_client.subscribe(&f).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        trusted_client.publish(&t, b"open".to_vec(), false).await.unwrap();

        let received = tokio::time::timeout(Duration::from_secs(2), trusted_client.recv(&t))
            .await
            .expect("le client trusted doit recevoir son message");
        assert_eq!(received, b"open");

        // 2. Joueur normal (sans certificat) -> connexion acceptée (client_auth_mandatory = false)
        let mut player = PSClient::new();
        player
            .create_and_connect(CliOpt {
                url_server: url.clone(),
                server_name: Some("localhost".into()),
                cert: Some(srv_cert.clone()),
                bind: ([127, 0, 0, 1], 0).into(),
                client_cert: None,
                client_key: None,
            })
            .await
            .expect("un joueur sans certificat doit pouvoir se connecter");

        // 3. Intrus avec certificat NON listé -> rejeté dès le handshake TLS
        let mut rogue = PSClient::new();
        let rogue_res = rogue
            .create_and_connect(CliOpt {
                url_server: url,
                server_name: Some("localhost".into()),
                cert: Some(srv_cert),
                bind: ([127, 0, 0, 1], 0).into(),
                client_cert: Some(rogue_cert),
                client_key: Some(rogue_key),
            })
            .await;
        assert!(rogue_res.is_err(), "un certificat non autorisé doit être rejeté");

        trusted_client.close();
        player.close();
        srv_handle.abort();
        let _ = fs::remove_dir_all(&tmp);
    }
}