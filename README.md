# pubsub

Bibliothèque Rust de **publication/abonnement** (pub/sub) asynchrone au-dessus de **QUIC**
([quinn](https://github.com/quinn-rs/quinn)), conçue pour être intégrée comme couche réseau
dans un jeu multijoueur. Un serveur gère un arbre de *topics* hiérarchiques ; des clients (joueurs
ou services de confiance authentifiés par certificat) peuvent créer des topics, s'y abonner
(y compris par wildcards), publier des charges binaires arbitraires et recevoir des messages.

## Fonctionnalités

- Transport **QUIC chiffré (TLS 1.3)** avec un flux bidirectionnel long par client et identifiant **UUID v4** attribué au handshake (`Welcome`)
- **Topics hiérarchiques** (`TopicTree`, séparateur `/`, validation stricte via `TopicName`) et **abonnements par wildcards** `+` et `#` (`TopicFilter`, y compris pour les topics créés après l'abonnement)
- Topics **fiables** (flux ordonné) ou **non fiables** (datagrammes QUIC), choisis à la création du topic
- Chaîne de traitement par topic (`inbox_worker` → `outbox_worker`) via canaux `tokio::sync::mpsc` bornés et fermeture ordonnée par sentinelle (`TopicEvent::Delete` → notification `TopicDelete` sans perte de messages en transit)
- File d'envoi et tâche d'écriture dédiées par client : un abonné lent ne bloque pas les autres
- **Contrôle d'accès (`AccessPolicy`)** unique et personnalisable (`AllowAllPolicy`, `DenyAllPolicy`, ou règle métier basée sur `ClientInfo::trusted`)
- **Clients de confiance (mTLS par certificats épinglés)** : authentification optionnelle via une liste de certificats DER (`ServOpt::trusted_client_certs`), sans CA commune requise ; les joueurs sans certificat restent acceptés
- **Quotas & protection anti-abus par client** (`ClientQuotas` : profondeur max, taille de message, débit `msg/s`, compteur de violations avec kick automatique)
- Réception asynchrone sans attente active côté client (`recv` via `tokio::sync::Notify`, ou `try_recv`) avec support des charges binaires arbitraires
- Protocole binaire directionnel (`ClientMessage` / `ServerMessage`) avec `request_id`, `Ack` / `Error`, et flag `ack` optionnel sur `Publish`
- Suite de **benchmarks** complète (Criterion, percentiles HDR et émulation de réseaux virtuels multi-clients)

## Structure

```text
pubsub/
├── src/
│   ├── lib.rs             # point d'entrée & ré-exports (PSClient, PSServer, TopicName, TopicFilter, AccessPolicy…)
│   ├── common/mod.rs      # protocole (ClientMessage, ServerMessage, TopicName, TopicFilter), framing, ALPN, create_certificate
│   ├── topic_tree.rs      # arbre hiérarchique TopicTree, abonnements wildcards, fermeture ordonnée (start_closing / finish_closing)
│   ├── access.rs          # ClientInfo, AccessPolicy (AllowAll / DenyAll), PinnedServiceCertVerifier (mTLS)
│   ├── server.rs          # PSServer, ServOpt, ClientQuotas, RateLimiter, gestion des connexions et diffusion
│   └── client.rs          # PSClient, CliOpt, envoi et réception (flux + datagrammes, mTLS optionnel)
└── benches/
    ├── harness/
    │   ├── mod.rs         # démarrage serveur/client partagé pour les benchs
    │   └── netem.rs       # émulateur réseau UDP multi-clients (latence, gigue, pertes, débit)
    ├── pubsub_bench.rs    # latence & débit Criterion (rapports HTML)
    ├── latency_report.rs  # distribution de latence (p50, p90, p99, p99.9) en local
    └── netem_report.rs    # benchmarks sur réseaux émulés (LAN, Wi-Fi, WAN, 4G, dégradé)
```

## Prérequis

- Rust (édition **2024**)
- Un certificat et une clé privée au format **DER** ou **PEM** côté serveur
- Le certificat du serveur (`cert.der`) côté client (et optionnellement un certificat/clé client pour les services de confiance)

## Démarrage rapide

> **Fournisseur crypto (`rustls`) :** par défaut, `ring` est installé automatiquement dans `PSServer::start` (`src/server.rs`) et `PSClient::create_and_connect` (`src/client.rs`). Si vous souhaitez utiliser un autre fournisseur crypto, installez-le avant ces appels (ou modifiez la première ligne de ces méthodes).

### 1. Générer un certificat auto-signé (développement)

```rust
let (cert_path, key_path) = pubsub::common::create_certificate(None, None)?;
```

Les fichiers sont créés dans le dossier local de données de l'application (sous-dossier `tls`).
La fonction ne les écrase jamais s'ils existent déjà. Le certificat généré est valide pour `localhost`.

### 2. Lancer le serveur

```rust
use std::sync::Arc;
use pubsub::server::ServOpt;
use pubsub::{AllowAllPolicy, PSServer};

let mut server = PSServer::new();
server.start(ServOpt {
    key: key_path,
    cert: cert_path.clone(),
    stateless_retry: false,
    listen: "[::]:4433".parse()?,
    block: None,
    connection_limit: None,
    create_parent_topic: true,
    trusted_client_certs: vec![], // liste des cert.der des services de confiance
    client_quotas: None,          // None = quotas par défaut
    policy: Some(Arc::new(AllowAllPolicy)),
}).await?;
```

### 3. Connecter un client et échanger des messages

```rust
use pubsub::client::CliOpt;
use pubsub::{PSClient, TopicFilter, TopicName};

let mut client = PSClient::new();
client.create_and_connect(CliOpt {
    url_server: "https://localhost:4433".parse()?,
    server_name: None,            // nom vérifié dans le certificat
    cert: Some(cert_path),        // certificat du serveur de confiance
    bind: "[::]:0".parse()?,
    client_cert: None,            // Some(cert) + Some(key) pour un client de confiance (mTLS)
    client_key: None,
}).await?;

// Créer un topic fiable, s'abonner (exact ou wildcard) et publier
let chat = TopicName::new("game/chat").map_err(anyhow::Error::msg)?;
let filter = TopicFilter::new("game/#").map_err(anyhow::Error::msg)?;
client.create_topic(&chat, true).await?;
client.subscribe(&filter).await?;
// Le 3e argument (`ack`) indique si le serveur doit répondre par un Ack
client.publish(&chat, b"Hello!".to_vec(), false).await?;

// Pour un topic non fiable (datagramme QUIC) :
// let pos = TopicName::new("game/positions").map_err(anyhow::Error::msg)?;
// client.publish_unreliable(&pos, b"...".to_vec()).await?;

// Lire le message reçu (attente asynchrone sans bloquer le CPU)
let msg = client.recv(&chat).await;

// Ou lecture non bloquante :
// let maybe_msg = client.try_recv(&chat).await;

// Se désabonner puis fermer proprement la connexion
client.unsubscribe(&filter).await?;
client.close();
```

### Clients de confiance (mTLS) & `AccessPolicy`

Pour distinguer un service de confiance (ex. serveur de jeu / `LocationServer`) d'un joueur anonyme :

1. Générez une paire `(service_cert, service_key)` avec `pubsub::common::create_certificate(...)`.
2. Ajoutez `service_cert` dans `ServOpt::trusted_client_certs` côté serveur, et passez `client_cert` / `client_key` dans `CliOpt` côté service.
3. Implémentez une `AccessPolicy` unique qui s'appuie sur `client.trusted` :

```rust
use pubsub::{AccessPolicy, ClientInfo, TopicFilter, TopicName};

struct GamePolicy;

impl AccessPolicy for GamePolicy {
    fn can_publish(&self, _c: &ClientInfo, _t: &TopicName) -> bool { true }
    fn can_subscribe(&self, c: &ClientInfo, _f: &TopicFilter) -> bool { c.trusted }
    fn can_create_topic(&self, c: &ClientInfo, _t: &TopicName) -> bool { c.trusted }
    fn can_delete_topic(&self, c: &ClientInfo, _t: &TopicName) -> bool { c.trusted }
    fn can_subscribe_client(&self, c: &ClientInfo, _f: &TopicFilter) -> bool { c.trusted }
    fn can_unsubscribe_client(&self, c: &ClientInfo, _f: &TopicFilter) -> bool { c.trusted }
}
```

Tout client présentant un certificat absent de `trusted_client_certs` est rejeté dès la poignée de main TLS 1.3 ; un joueur sans certificat est accepté avec `client.trusted == false`.

### Logs (optionnel)

La bibliothèque émet ses logs via [`tracing`](https://docs.rs/tracing) et n'initialise pas de *subscriber* global elle-même. Pour afficher les logs dans votre application, initialisez un *subscriber* au démarrage (par exemple avec `tracing-subscriber` et la feature `env-filter`) :

```rust
tracing_subscriber::fmt()
    .with_env_filter(
        tracing_subscriber::EnvFilter::try_from_default_env()
            .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("pubsub=info")),
    )
    .init();
```

Par défaut, les logs de niveau `info` de `pubsub` s'affichent. Vous pouvez surcharger ce niveau avec la variable d'environnement `RUST_LOG` :

```bash
# Linux / macOS
RUST_LOG=pubsub=debug cargo run

# Windows (PowerShell)
$env:RUST_LOG="pubsub=debug"; cargo run
```

## Protocole

ALPN : `pubsub-client/1`. Sur le flux fiable, chaque message est encadré ainsi : `[longueur : 4 octets big-endian][contenu]`
(taille maximale : 1 Mo). Le contenu commence par un octet de commande :

### Client → Serveur (`ClientMessage`)

| Octet | Commande          | Charge utile                                                               |
|-------|-------------------|----------------------------------------------------------------------------|
| `0`   | CreateTopic       | `request_id` (4 o) + nom du topic + `reliable` (`0`/`1`)                   |
| `1`   | Subscribe         | `request_id` (4 o) + filtre de topic (`TopicFilter`)                       |
| `2`   | Unsubscribe       | `request_id` (4 o) + filtre de topic (`TopicFilter`)                       |
| `3`   | Publish           | `request_id` (4 o) + `ack` (`0`/`1`) + nom du topic + `\0` + données       |
| `4`   | SubscribeClient   | `request_id` (4 o) + `client_id` (UUID, 16 o) + filtre de topic            |
| `5`   | UnsubscribeClient | `request_id` (4 o) + `client_id` (UUID, 16 o) + filtre de topic            |

### Serveur → Client (`ServerMessage`)

| Octet | Message     | Charge utile                                        |
|-------|-------------|-----------------------------------------------------|
| `0`   | Welcome     | `client_id` (UUID v4, 16 o)                         |
| `1`   | Ack         | `request_id` (4 o)                                  |
| `2`   | Error       | `request_id` (4 o) + message d'erreur UTF-8         |
| `3`   | Publish     | nom du topic + `\0` + données binaires              |
| `4`   | TopicDelete | nom du topic supprimé                               |

- Les `request_id` sont encodés en `u32` big-endian (4 octets).
- Sur `Publish`, si l'octet `ack` vaut `1`, le serveur répond par un `Ack(request_id)` ; s'il vaut `0`, aucun `Ack` n'est envoyé (les erreurs métier renvoient toujours `Error(request_id, ...)`).
- Les noms de topic (`TopicName`) utilisent `/` comme séparateur, longueur ≤ 256, profondeur ≤ 16, segments ≤ 64, sans segment vide, `.`, `..`, `\0`, `+` ni `#`.
- Les filtres (`TopicFilter`) ajoutent `+` (un segment) et `#` (dernier segment uniquement, zéro ou plusieurs niveaux).
- Les datagrammes (topics non fiables) transportent directement le contenu, sans préfixe de longueur, dans la limite de la taille maximale d'un datagramme QUIC (~1 200 octets).

## Benchmarks

Trois suites de benchmarks sont disponibles depuis le dossier `pubsub/` :

```bash
# 1. Latence aller-retour & rafale avec Criterion (génère target/criterion/report/index.html)
cargo bench --bench pubsub_bench
cargo bench --bench pubsub_bench -- roundtrip    # filtrer un groupe (roundtrip / burst)

# 2. Distribution de latence en local (p50, p90, p99, p99.9) via hdrhistogram
cargo bench --bench latency_report

# 3. Réseaux virtuels multi-clients (fan-out 1 -> 50 par défaut)
cargo bench --bench netem_report                 # 50 clients, tous les profils
cargo bench --bench netem_report -- wifi 4g      # filtrer certains profils
cargo bench --bench netem_report -- --clients 10 # choisir le nombre de clients
```

### Ordres de grandeur mesurés (fan-out 1 → 50 clients)

| Profil | Latence aller simple | Pertes | Débit / lien | Fiable p50 | Fiable p99 | Rafale (livr/s) |
|---|---|---|---|---|---|---|
| `direct` | 0 ms | 0 % | illimité | 0,29 ms | 0,65 ms | ~420 000 |
| `lan` | 0,5 ms ± 0,1 | 0 % | 1 Gbit/s | 1,38 ms | 1,84 ms | ~129 500 |
| `wifi` | 3 ms ± 2 | 0,5 % | 100 Mbit/s | 10,7 ms | 36,0 ms | ~41 300 |
| `wan` | 15 ms ± 3 | 0,1 % | 50 Mbit/s | 43,2 ms | 46,0 ms | ~16 400 |
| `4g` | 30 ms ± 10 | 1 % | 10 Mbit/s | 68,9 ms | 274 ms | ~4 630 |
| `degraded` | 50 ms ± 20 | 5 % | 2 Mbit/s | 122 ms | 782 ms | ~808 |

*(Mesures indicatives en local sur Windows avec proxy UDP émulé, 0 échec côté fiable.)*

## État du projet

En cours de développement, en vue d'une intégration dans un jeu multijoueur.

- [x] Serveur : connexions QUIC, arbre hiérarchique `TopicTree`, fermeture ordonnée (`TopicDelete`), diffusion fan-out
- [x] Messages fiables (streams) et non fiables (datagrammes) avec charges binaires arbitraires
- [x] Wildcards d'abonnement (`+` et `#`) via `TopicFilter`
- [x] Contrôle d'accès (`AccessPolicy`), quotas par client (`ClientQuotas`, `RateLimiter`) et kick progressif sur violations
- [x] Authentification mTLS des clients de confiance par certificats épinglés (`PinnedServiceCertVerifier`)
- [x] Protocole directionnel (`ClientMessage` / `ServerMessage`), `Welcome(Uuid)`, `Ack` / `Error`, `request_id` et flag `ack` optionnel sur `Publish`
- [x] Tests unitaires (codec, `TopicName`, `TopicFilter`, `TopicTree`, `AccessPolicy`, quotas) et test d'intégration mTLS
- [x] Suite de benchmarks (Criterion, histogrammes HDR, émulateur réseau multi-clients)
- [ ] Refuser les `Publish` par datagramme sur un topic fiable
- [ ] `PSServer::publish` non bloquant (`try_send` ou timeout)
- [ ] Arrêt propre du serveur (`shutdown`)
- [ ] Corrélation `request_id` côté client (attendre le `Ack` / `Error` correspondant à une requête)

## Sécurité

`key.der` (et toute clé privée de service) est une **clé privée** : ne la versionnez jamais (ajoutez-la au `.gitignore`)
et ne la distribuez pas aux joueurs. Seul le certificat public `cert.der` se partage.
