use std::net::SocketAddr;
use uuid::Uuid;
use crate::common::TopicFilter;
use crate::TopicName;

/// Métadonnées publiques d'un client connecté, transmises à [`AccessPolicy`].
pub struct ClientInfo {
    /// Identifiant unique (UUID v4) attribué par le serveur à la connexion.
    pub id: Uuid,
    /// Adresse IP et port distant du client.
    pub remote_addr: SocketAddr,
    /// `true` si le client a présenté un certificat présent dans `ServOpt::trusted_client_certs`.
    pub trusted: bool,
}

/// Politique de contrôle d'accès du serveur.
///
/// Implémentez ce trait pour définir vos règles métier (par exemple en distinguant les joueurs
/// anonymes et les services de confiance via [`ClientInfo::trusted`]).
pub trait AccessPolicy: Send + Sync {
    /// Autorise ou refuse la publication sur `topic`.
    fn can_publish(&self, client: &ClientInfo, topic: &TopicName) -> bool;
    /// Autorise ou refuse l'abonnement au filtre `topic` (exact ou wildcard).
    fn can_subscribe(&self, client: &ClientInfo, topic: &TopicFilter) -> bool;
    /// Autorise ou refuse la création du topic `topic`.
    fn can_create_topic(&self, client: &ClientInfo, topic: &TopicName) -> bool;
    /// Autorise ou refuse la suppression du topic `topic`.
    fn can_delete_topic(&self, client: &ClientInfo, topic: &TopicName) -> bool;
    /// Autorise ou refuse d'abonner un autre client au filtre `topic`.
    fn can_subscribe_client(&self, client: &ClientInfo, topic: &TopicFilter) -> bool;
    /// Autorise ou refuse de désabonner un autre client du filtre `topic`.
    fn can_unsubscribe_client(&self, client: &ClientInfo, topic: &TopicFilter) -> bool;
}

/// Politique permissive autorisant toutes les opérations (pratique en développement / benchmarks).
pub struct AllowAllPolicy;

impl AccessPolicy for AllowAllPolicy {
    fn can_publish(&self, client: &ClientInfo, topic: &TopicName) -> bool { true }
    fn can_subscribe(&self, client: &ClientInfo, topic: &TopicFilter) -> bool { true }
    fn can_create_topic(&self, client: &ClientInfo, topic: &TopicName) -> bool { true }
    fn can_delete_topic(&self, client: &ClientInfo, topic: &TopicName) -> bool { true }
    fn can_subscribe_client(&self, client: &ClientInfo, topic: &TopicFilter) -> bool { true }
    fn can_unsubscribe_client(&self, client: &ClientInfo, topic: &TopicFilter) -> bool { true }
}

/// Politique restrictive refusant toutes les opérations par défaut.
pub struct DenyAllPolicy;

impl AccessPolicy for DenyAllPolicy {
    fn can_publish(&self, client: &ClientInfo, topic: &TopicName) -> bool { false }
    fn can_subscribe(&self, client: &ClientInfo, topic: &TopicFilter) -> bool { false }
    fn can_create_topic(&self, client: &ClientInfo, topic: &TopicName) -> bool { false }
    fn can_delete_topic(&self, client: &ClientInfo, topic: &TopicName) -> bool { false }
    fn can_subscribe_client(&self, client: &ClientInfo, topic: &TopicFilter) -> bool { false }
    fn can_unsubscribe_client(&self, client: &ClientInfo, topic: &TopicFilter) -> bool { false }
}

use std::collections::HashSet;
use rustls::client::danger::HandshakeSignatureValid;
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, DistinguishedName, Error as TlsError, SignatureScheme};

#[derive(Debug)]
pub struct PinnedServiceCertVerifier {
    pub allowed_certs: HashSet<Vec<u8>>,
    pub algorithms: WebPkiSupportedAlgorithms,
}

impl PinnedServiceCertVerifier {
    pub(crate) fn new(allowed_certs: HashSet<Vec<u8>>) -> Self {
        Self {
            allowed_certs,
            algorithms: rustls::crypto::ring::default_provider().signature_verification_algorithms,
        }
    }
}

impl ClientCertVerifier for PinnedServiceCertVerifier {
    fn client_auth_mandatory(&self) -> bool {
        false // un joueur SANS certificat est accepté
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[] // pas de CA : le client envoie son propre certificat
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, TlsError> {
        if self.allowed_certs.contains(end_entity.as_ref()) {
            Ok(ClientCertVerified::assertion())
        } else {
            Err(TlsError::InvalidCertificate(rustls::CertificateError::UnknownIssuer))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

//------------------------//
// TESTS (PAR IA)
//------------------------//
#[cfg(test)]
mod tests {
    use super::*;

    fn sample_client(trusted: bool) -> ClientInfo {
        ClientInfo {
            id: Uuid::new_v4(),
            remote_addr: "127.0.0.1:12345".parse().unwrap(),
            trusted,
        }
    }

    #[test]
    fn deny_all_policy_blocks_everything() {
        let policy = DenyAllPolicy;
        let client = sample_client(false);
        let topic = TopicName::new("client/abc/pos").unwrap();
        let filter = TopicFilter::new("client/#").unwrap();

        assert!(!policy.can_publish(&client, &topic));
        assert!(!policy.can_subscribe(&client, &filter));
        assert!(!policy.can_create_topic(&client, &topic));
        assert!(!policy.can_delete_topic(&client, &topic));
        assert!(!policy.can_subscribe_client(&client, &filter));
        assert!(!policy.can_unsubscribe_client(&client, &filter));
    }

    #[test]
    fn allow_all_policy_allows_everything() {
        let policy = AllowAllPolicy;
        let client = sample_client(true);
        let topic = TopicName::new("client/abc/pos").unwrap();
        let filter = TopicFilter::new("client/#").unwrap();

        assert!(policy.can_publish(&client, &topic));
        assert!(policy.can_subscribe(&client, &filter));
        assert!(policy.can_create_topic(&client, &topic));
        assert!(policy.can_delete_topic(&client, &topic));
        assert!(policy.can_subscribe_client(&client, &filter));
        assert!(policy.can_unsubscribe_client(&client, &filter));
    }

    #[test]
    fn custom_trusted_only_policy() {
        struct TrustedOnlyPolicy;
        impl AccessPolicy for TrustedOnlyPolicy {
            fn can_publish(&self, _client: &ClientInfo, _topic: &TopicName) -> bool { true }
            fn can_subscribe(&self, client: &ClientInfo, _filter: &TopicFilter) -> bool { client.trusted }
            fn can_create_topic(&self, client: &ClientInfo, _topic: &TopicName) -> bool { client.trusted }
            fn can_delete_topic(&self, client: &ClientInfo, _topic: &TopicName) -> bool { client.trusted }
            fn can_subscribe_client(&self, client: &ClientInfo, _filter: &TopicFilter) -> bool { client.trusted }
            fn can_unsubscribe_client(&self, client: &ClientInfo, _filter: &TopicFilter) -> bool { client.trusted }
        }

        let policy = TrustedOnlyPolicy;
        let player = sample_client(false);
        let service = sample_client(true);
        let topic = TopicName::new("world/doors").unwrap();
        let filter = TopicFilter::new("client/+/pos").unwrap();

        assert!(!policy.can_create_topic(&player, &topic));
        assert!(!policy.can_subscribe_client(&player, &filter));
        assert!(policy.can_create_topic(&service, &topic));
        assert!(policy.can_subscribe_client(&service, &filter));
    }

    #[test]
    fn pinned_cert_verifier_accepts_only_listed_certs() {
        let allowed_bytes = vec![1u8, 2, 3, 4];
        let unknown_bytes = vec![9u8, 8, 7, 6];
        let mut set = HashSet::new();
        set.insert(allowed_bytes.clone());

        let verifier = PinnedServiceCertVerifier::new(set);
        assert!(!verifier.client_auth_mandatory());

        let allowed = CertificateDer::from(allowed_bytes);
        let unknown = CertificateDer::from(unknown_bytes);
        assert!(verifier.verify_client_cert(&allowed, &[], UnixTime::now()).is_ok());
        assert!(verifier.verify_client_cert(&unknown, &[], UnixTime::now()).is_err());
    }
}