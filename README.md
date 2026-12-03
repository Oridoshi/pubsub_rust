# pubsub

Bibliothèque Rust de **publication/abonnement** (pub/sub) asynchrone au-dessus de **QUIC**
([quinn](https://github.com/quinn-rs/quinn)), conçue pour être intégrée comme couche réseau
dans un jeu multijoueur. Un serveur gère des *topics* ; des clients peuvent créer un topic,
s'y abonner, y publier et recevoir des messages.

## Fonctionnalités

- Transport **QUIC chiffré (TLS 1.3)** avec un flux bidirectionnel long par client
- Topics **fiables** (flux ordonné) ou **non fiables** (datagrammes QUIC), choisis à la création du topic
- Chaîne de traitement par topic (`inbox_worker` → `outbox_worker`) via canaux `tokio::sync::mpsc` bornés avec contre-pression
- File d'envoi et tâche d'écriture dédiées par client : un abonné lent ne bloque pas les autres
- Suppression automatique d'un topic lorsqu'il n'a plus d'abonnés
- Réception asynchrone sans attente active côté client (`recv` via `tokio::sync::Notify`, ou `try_recv`)
- Protocole binaire léger avec délimitation par longueur (4 octets big-endian + données)
- Suite de **benchmarks** complète (micro-benchs Criterion, percentiles HDR et émulation de réseaux virtuels multi-clients)

## Structure

```text
pubsub/
├── src/
│   ├── lib.rs             # point d'entrée de la bibliothèque (PSClient, PSServer)
│   ├── common/mod.rs      # protocole (ClientMessage, ServerMessage, TopicName), framing, ALPN ("pubsub/1")
│   ├── server.rs          # PSServer, ServOpt, gestion des topics et diffusion
│   └── client.rs          # PSClient, CliOpt, envoi et réception (flux + datagrammes)
└── benches/
    ├── harness/
    │   ├── mod.rs         # démarrage serveur/client partagé pour les benchs
    │   └── netem.rs       # émulateur réseau UDP multi-clients (latence, gigue, pertes, débit)
    ├── pubsub_bench.rs    # micro-benchs & débit Criterion (rapports HTML)
    ├── latency_report.rs  # distribution de latence (p50, p90, p99, p99.9) en local
    └── netem_report.rs    # benchmarks sur réseaux émulés (LAN, Wi-Fi, WAN, 4G, dégradé)
```

## Prérequis

- Rust (édition **2024**)
- Un certificat et une clé privée au format **DER** ou **PEM** côté serveur
- Le certificat du serveur (`cert.der`) côté client

## Démarrage rapide

> **Fournisseur crypto (`rustls`) :** par défaut, `ring` est installé automatiquement dans `PSServer::start` (`src/server.rs`) et `PSClient::create_and_connect` (`src/client.rs`). Si vous souhaitez utiliser un autre fournisseur crypto, installez-le avant ces appels (ou modifiez la première ligne de ces méthodes).

### 1. Générer un certificat auto-signé (développement)

```rust
let (cert_path, key_path) = PSServer::create_certificate(None, None)?;
```

Les fichiers sont créés dans le dossier local de données de l'application (sous-dossier `tls`).
La fonction ne les écrase jamais s'ils existent déjà. Le certificat généré est valide pour `localhost`.

### 2. Lancer le serveur

```rust
use pubsub::server::ServOpt;
use pubsub::PSServer;

let server = PSServer::new();
server.start(ServOpt {
    key: key_path,
    cert: cert_path.clone(),
    stateless_retry: false,
    listen: "[::]:4433".parse()?,
    block: None,
    connection_limit: None,
}).await?;
```

### 3. Connecter un client et échanger des messages

```rust
use pubsub::client::CliOpt;
use pubsub::common::TopicName;
use pubsub::PSClient;

let mut client = PSClient::new();
client.create_and_connect(CliOpt {
    url_server: "https://localhost:4433".parse()?,
    server_name: None,            // nom vérifié dans le certificat
    cert: Some(cert_path),        // certificat du serveur de confiance
    bind: "[::]:0".parse()?,
}).await?;

// Créer un topic fiable, s'abonner et publier
let chat = TopicName::new("chat").map_err(anyhow::Error::msg)?;
client.create_topic(&chat, true).await?;
client.subscribe(&chat).await?;
// Le 3e argument (`ack`) indique si le serveur doit répondre par un Ack
client.publish(&chat, b"Hello!".to_vec(), false).await?;

// Pour un topic non fiable (datagramme QUIC) :
// let pos = TopicName::new("positions").map_err(anyhow::Error::msg)?;
// client.publish_unreliable(&pos, b"...".to_vec()).await?;

// Lire le message reçu (attente asynchrone sans bloquer le CPU)
let msg = client.recv(&chat).await;

// Ou lecture non bloquante :
// let maybe_msg = client.try_recv(&chat).await;

// Se désabonner puis fermer proprement la connexion
client.unsubscribe(&chat).await?;
client.close();
```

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

Sur le flux fiable, chaque message est encadré ainsi : `[longueur : 4 octets big-endian][contenu]`
(taille maximale : 1 Mo). Le contenu commence par un octet de commande :

### Client → Serveur (`ClientMessage`)

| Octet | Commande    | Charge utile                                                            |
|-------|-------------|-------------------------------------------------------------------------|
| `0`   | CreateTopic | `request_id` (4 o) + nom du topic + `reliable` (`0`/`1`)                |
| `1`   | Subscribe   | `request_id` (4 o) + nom du topic                                       |
| `2`   | Unsubscribe | `request_id` (4 o) + nom du topic                                       |
| `3`   | Publish     | `request_id` (4 o) + `ack` (`0`/`1`) + nom du topic + `\0` + données    |

### Serveur → Client (`ServerMessage`)

| Octet | Message | Charge utile                                        |
|-------|---------|-----------------------------------------------------|
| `0`   | Welcome | `client_id` (`u64` big-endian, 8 o)                 |
| `1`   | Ack     | `request_id` (4 o)                                  |
| `2`   | Error   | `request_id` (4 o) + message d'erreur UTF-8         |
| `3`   | Publish | nom du topic + `\0` + données                       |

- Les `request_id` sont encodés en `u32` big-endian (4 octets).
- Sur `Publish`, si l'octet `ack` vaut `1`, le serveur répond par un `Ack(request_id)` ; s'il vaut `0`, aucun `Ack` n'est envoyé (les erreurs métier renvoient toujours `Error(request_id, ...)`).
- Les noms de topic (`TopicName`) doivent être non vides et ne doivent pas contenir l'octet `\0`.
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

- [x] Serveur : connexions QUIC, gestion des topics, abonnements, diffusion fan-out
- [x] Messages fiables (streams) et non fiables (datagrammes) côté serveur et client
- [x] Client : méthodes dédiées (`create_topic`, `subscribe`, `unsubscribe`, `publish`, `publish_unreliable`), réception (`recv`, `try_recv`), fermeture (`close`)
- [x] Réponses du serveur (`Ack` / `Error`) avec `request_id` et flag `ack` optionnel sur `Publish`
- [x] Suite de benchmarks (Criterion, histogrammes HDR, émulateur réseau multi-clients)
- [ ] Corrélation `request_id` côté client (attendre le `Ack` / `Error` correspondant à une requête)
- [ ] Refuser les `Publish` par datagramme sur un topic fiable
- [ ] Supporter les charges binaires arbitraires côté client (actuellement validation UTF-8)
- [ ] Tests automatisés de bout en bout

## Sécurité

`key.der` est une **clé privée** : ne la versionnez jamais (ajoutez-la au `.gitignore`)
et ne la distribuez pas aux clients. Seul `cert.der` se partage.
