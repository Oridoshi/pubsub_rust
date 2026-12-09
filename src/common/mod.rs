use anyhow::bail;
use quinn::{Connection, RecvStream};
use bytes::Bytes;
use tracing::error;
use uuid::Uuid;
//------------------------//
// COMMON STRUCTURES
//------------------------//

/// Assure que le nom de topic est valide selon les règles suivantes :
/// - longueur totale <= 256
/// - profondeur <= 16
/// - chaque segment (entre les '/') <= 64
/// - pas de segment vide, ni "." ni ".."
/// - pas de caractères interdits : '\0', '+', '#'
/// 
/// Exemples de noms valides : "chat", "chat/general", "chat/general/annonces"
/// Exemples de noms invalides : "", "chat//general", "chat/../general", "chat/general#", "chat/general/annonces/extra/segment"
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct TopicName(String);
impl TopicName {
    const MAX_TOPIC_LEN: usize = 256;
    const MAX_SEGMENT_LEN: usize = 64;
    const MAX_DEPTH: usize = 16;

    pub fn new(s: impl Into<String>) -> Result<Self, String> {
        let s = s.into();
        if s.is_empty() || s.len() > Self::MAX_TOPIC_LEN {
            return Err("longueur de topic invalide".into());
        }
        if s.contains(['\0', '+', '#']) {
            return Err("caractère interdit dans le topic".into());
        }

        let mut depth = 0;
        for seg in s.split('/') {
            depth += 1;
            if depth > Self::MAX_DEPTH {
                return Err("profondeur maximale dépassée".into());
            }
            if seg.is_empty() || seg.len() > Self::MAX_SEGMENT_LEN || seg == "." || seg == ".." {
                return Err(format!("segment de topic invalide : '{seg}'"));
            }
        }

        Ok(Self(s))
    }

    fn join(&self, other: &Self) -> Self {
        let mut new_topic = self.0.clone();
        if !new_topic.ends_with('/') {
            new_topic.push('/');
        }
        new_topic.push_str(other.as_str());
        TopicName::new(new_topic).expect("topic invalide après concaténation")
    }

    pub(crate) fn segments(&self) -> impl Iterator<Item = &str> {
        self.0.split('/')
    }

    pub fn as_str(&self) -> &str { &self.0 }
    
    pub fn depth(&self) -> usize { self.0.split('/').count() }
}

/// Partagé par les deux directions
#[derive(Debug, Clone)]
pub(crate) struct PublishPayload {
    pub topic: TopicName,
    pub data: Vec<u8>,
}
impl PublishPayload {
    pub fn serialize_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self.topic.as_str().as_bytes());
        out.push(0); // séparateur
        out.extend_from_slice(&self.data);
    }

    pub fn deserialize(buf: &[u8]) -> Result<Self, String> {
        let sep = buf.iter().position(|&x| x == 0).ok_or("Missing separator")?;
        let topic = String::from_utf8(buf[..sep].to_vec()).map_err(|e| e.to_string())?;
        Ok(Self { topic: TopicName::new(topic)?, data: buf[sep + 1..].to_vec() })
    }
}

//------------------------//
// CLIENT MESSAGES
//------------------------//

// version du protocole pub/sub, utilisée dans l'ALPN, utiliser seulement de chiffres entiers pas de 1.X.X
pub(crate) const ALPN_PUBSUB_CLIENT: &[&[u8]] = &[b"pubsub-client/1"];

pub(crate) enum ClientMessage {
    CreateTopic(u32, TopicName, bool),
    Subscribe(u32, TopicName),
    Unsubscribe(u32, TopicName),
    Publish(u32, bool, PublishPayload),
}

pub(crate) trait ClientMessageHandler {
    async fn on_create_topic(&mut self, topic: TopicName, reliable: bool) -> Result<(), String>;
    async fn on_subscribe(&mut self, topic: TopicName) -> Result<(), String>;
    async fn on_unsubscribe(&mut self, topic: TopicName) -> Result<(), String>;
    async fn on_publish(&mut self, topic: TopicName, message: Vec<u8>) -> Result<(), String>;
    async fn on_disconnect(&self) -> Result<(), String> {
        Ok(())
    }
}

const CLIENT_CREATE_TOPIC: u8 = 0;
const CLIENT_SUBSCRIBE: u8 = 1;
const CLIENT_UNSUBSCRIBE: u8 = 2;
const CLIENT_PUBLISH: u8 = 3;

impl ClientMessage {
    pub fn serialize(&self) -> Vec<u8> {
        match self {
            ClientMessage::CreateTopic(request_id, topic, reliable) => {
                let mut data = vec![CLIENT_CREATE_TOPIC];
                data.extend_from_slice(&request_id.to_be_bytes());
                data.extend_from_slice(topic.as_str().as_bytes());
                data.push(if *reliable { 1 } else { 0 }); // 1 for reliable, 0 for unreliable
                data
            }
            ClientMessage::Subscribe(request_id, topic) => {
                let mut data = vec![CLIENT_SUBSCRIBE];
                data.extend_from_slice(&request_id.to_be_bytes());
                data.extend_from_slice(topic.as_str().as_bytes());
                data
            }
            ClientMessage::Unsubscribe(request_id, topic) => {
                let mut data = vec![CLIENT_UNSUBSCRIBE];
                data.extend_from_slice(&request_id.to_be_bytes());
                data.extend_from_slice(topic.as_str().as_bytes());
                data
            }
            ClientMessage::Publish(request_id, ack, payload) => {
                let mut data = vec![CLIENT_PUBLISH];
                data.extend_from_slice(&request_id.to_be_bytes());
                data.push(if *ack { 1 } else { 0 }); // 1 = ack demandé, 0 = pas d'ack
                payload.serialize_into(&mut data);
                data
            }
        }
    }

    pub fn deserialize(data: &[u8]) -> Result<ClientMessage, String> {
        if data.is_empty() {
            return Err("Empty data".to_string());
        }
        match data[0] {
            CLIENT_CREATE_TOPIC => {
                if data.len() < 6 {
                    return Err("Invalid CreateTopic message".to_string());
                }
                let request_id = u32::from_be_bytes(data[1..5].try_into().map_err(|_| "Invalid request_id in CreateTopic message".to_string())?);
                let topic = String::from_utf8(data[5..data.len()-1].to_vec()).map_err(|e| e.to_string())?;
                let reliable = match data.last() {
                    Some(0) => false,
                    Some(1) => true,
                    _ => return Err("Invalid reliability flag in CreateTopic message".to_string()),
                };
                Ok(ClientMessage::CreateTopic(request_id, TopicName::new(topic)?, reliable))
            }
            CLIENT_SUBSCRIBE => {
                if data.len() < 5 {
                    return Err("Invalid Subscribe message".to_string());
                }
                let request_id = u32::from_be_bytes(data[1..5].try_into().map_err(|_| "Invalid request_id in Subscribe message".to_string())?);
                let topic = String::from_utf8(data[5..].to_vec()).map_err(|e| e.to_string())?;
                Ok(ClientMessage::Subscribe(request_id, TopicName::new(topic)?))
            }
            CLIENT_UNSUBSCRIBE => {
                if data.len() < 5 {
                    return Err("Invalid Unsubscribe message".to_string());
                }
                let request_id = u32::from_be_bytes(data[1..5].try_into().map_err(|_| "Invalid request_id in Unsubscribe message".to_string())?);
                let topic = String::from_utf8(data[5..].to_vec()).map_err(|e| e.to_string())?;
                Ok(ClientMessage::Unsubscribe(request_id, TopicName::new(topic)?))
            }
            CLIENT_PUBLISH => {
                // [0]: tag, [1..5]: request_id, [5]: ack (0/1), [6..]: topic + \0 + data
                if data.len() < 7 {
                    return Err("Invalid Publish message".to_string());
                }
                let request_id = u32::from_be_bytes(data[1..5].try_into().map_err(|_| "Invalid request_id in Publish message".to_string())?);
                let ack = match data[5] {
                    0 => false,
                    1 => true,
                    _ => return Err("Invalid ack flag in Publish message".to_string()),
                };
                let payload = PublishPayload::deserialize(&data[6..])?;
                Ok(ClientMessage::Publish(request_id, ack, payload))
            }
            _ => Err("Unknown message type".to_string()),
        }
    }

    pub async fn handle_message<H: ClientMessageHandler>(&self, handler: &mut H) -> Result<(), String> {
        match self {
            ClientMessage::CreateTopic(request_id, topic, reliable) => handler.on_create_topic(topic.clone(), *reliable).await,
            ClientMessage::Subscribe(request_id, topic) => handler.on_subscribe(topic.clone()).await,
            ClientMessage::Unsubscribe(request_id, topic) => handler.on_unsubscribe(topic.clone()).await,
            ClientMessage::Publish(request_id, _, payload) => handler.on_publish(payload.topic.clone(), payload.data.clone()).await,
        }
    }

    pub fn request_id(&self) -> u32 {
        match self {
            ClientMessage::CreateTopic(id, ..)
            | ClientMessage::Subscribe(id, ..)
            | ClientMessage::Unsubscribe(id, ..)
            | ClientMessage::Publish(id, ..) => *id,
        }
    }

    pub fn wants_ack(&self) -> bool {
        match self {
            ClientMessage::Publish(_, ack, _) => *ack,
            _ => true,
        }
    }
}


//------------------------//
// SERVER MESSAGES
//------------------------//

pub(crate) enum ServerMessage {
    Welcome(Uuid, TopicName),
    Ack(u32),
    Error(u32, String),
    Publish(PublishPayload),
    TopicDelete(TopicName),
}

pub(crate) trait ServerMessageHandler {
    async fn on_ack(&self, request_id: u32) -> Result<(), String>;
    async fn on_error(&self, request_id: u32, topic: String) -> Result<(), String>;
    async fn on_publish(&self, topic: TopicName, message: Vec<u8>) -> Result<(), String>;
    async fn on_topic_delete(&self, topic: TopicName) -> Result<(), String>;
}

const SERVER_WELCOME: u8 = 0;
const SERVER_ACK: u8 = 1;
const SERVER_ERROR: u8 = 2;
const SERVER_PUBLISH: u8 = 3;
const SERVER_TOPIC_DELETE: u8 = 4;

impl ServerMessage {
    pub fn serialize(&self) -> Vec<u8> {
        match self {
            ServerMessage::Welcome(id, topic_name) => {
                let mut data = vec![SERVER_WELCOME];
                data.extend_from_slice(id.as_bytes());
                data.extend_from_slice(topic_name.as_str().as_bytes());
                data
            }
            ServerMessage::Ack(request_id) => {
                let mut data = vec![SERVER_ACK];
                data.extend_from_slice(request_id.to_be_bytes().as_ref());
                data
            }
            ServerMessage::Error(request_id, topic) => {
                let mut data = vec![SERVER_ERROR];
                data.extend_from_slice(request_id.to_be_bytes().as_ref());
                data.extend_from_slice(topic.as_bytes());
                data
            }
            ServerMessage::Publish(payload) => {
                let mut data = vec![SERVER_PUBLISH];
                data.extend_from_slice(payload.topic.as_str().as_bytes());
                data.push(0); // separator between topic and message
                data.extend_from_slice(payload.data.as_slice());
                data
            }
            ServerMessage::TopicDelete(topic_name) => {
                let mut data = vec![SERVER_TOPIC_DELETE];
                data.extend_from_slice(topic_name.as_str().as_bytes());
                data
            }
        }
    }

    pub fn deserialize(data: &[u8]) -> Result<ServerMessage, String> {
        if data.is_empty() {
            return Err("Empty data".to_string());
        }
        match data[0] {
            SERVER_WELCOME => {
                if data.len() < 17 {
                    return Err("Invalid Welcome message".to_string());
                }
                let id = Uuid::from_slice(&data[1..17]).map_err(|e| e.to_string())?;
                let topic = String::from_utf8(data[17..].to_vec()).map_err(|e| e.to_string())?;
                let topic_name = TopicName::new(topic).map_err(|e| format!("Invalid topic name in Welcome message: {}", e))?;
                Ok(ServerMessage::Welcome(id, topic_name))
            }
            SERVER_ACK => {
                if data.len() < 5 {
                    return Err("Invalid Ack message".to_string());
                }
                let request_id = u32::from_be_bytes(data[1..5].try_into().map_err(|_| "Invalid request_id in Ack message".to_string())?);
                Ok(ServerMessage::Ack(request_id))
            }
            SERVER_ERROR => {
                if data.len() < 5 {
                    return Err("Invalid Error message".to_string());
                }
                let request_id = u32::from_be_bytes(data[1..5].try_into().map_err(|_| "Invalid request_id in Error message".to_string())?);
                let topic = String::from_utf8(data[5..].to_vec()).map_err(|e| e.to_string())?;
                Ok(ServerMessage::Error(request_id, topic))
            }
            SERVER_PUBLISH => Ok(ServerMessage::Publish(PublishPayload::deserialize(&data[1..])?)),
            SERVER_TOPIC_DELETE => {
                let topic = String::from_utf8(data[1..].to_vec()).map_err(|e| e.to_string())?;
                let topic_name = TopicName::new(topic).map_err(|e| format!("Invalid topic name in TopicDelete message: {}", e))?;
                Ok(ServerMessage::TopicDelete(topic_name))
            }
            _ => Err("Unknown message type".to_string()),
        }
    }

    pub async fn handle_message<H: ServerMessageHandler>(&self, handler: &H)-> Result<(), String> {
        match self {
            ServerMessage::Welcome(id, topic_name) => {
                error!("Received unexpected Welcome message with id {}", id);
                Err("Unexpected Welcome message".to_string())
            },
            ServerMessage::Ack(request_id) => handler.on_ack(*request_id).await,
            ServerMessage::Error(request_id, topic) => handler.on_error(*request_id, topic.clone()).await,
            ServerMessage::Publish(payload) => handler.on_publish(payload.topic.clone(), payload.data.clone()).await,
            ServerMessage::TopicDelete(topic_name) => handler.on_topic_delete(topic_name.clone()).await,
        }
    }
}

///Vérif si le message est bien formé, si oui, le retourne, sinon, retourne une erreur
pub(crate) async fn read_message(recv: &mut RecvStream) -> anyhow::Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 4];
    match recv.read_exact(&mut len_buf).await {
        Ok(()) => {}
        Err(quinn::ReadExactError::FinishedEarly(0)) => return Ok(None), // fermeture propre
        Err(e) => return Err(e.into()),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > 1024 * 1024 {
        bail!("message trop grand : {len} octets");
    }
    let mut data = vec![0u8; len];
    recv.read_exact(&mut data).await?;
    Ok(Some(data))
}

pub(crate) async fn send_message(send: &mut quinn::SendStream, data: &[u8]) -> anyhow::Result<()> {
    let len = data.len() as u32;
    send.write_all(&len.to_be_bytes()).await?;
    send.write_all(data).await?;
    Ok(())
}

pub(crate) fn send_unreliable_message(connection: &Connection, data: Vec<u8>) -> anyhow::Result<()> {
    match connection.max_datagram_size() {
        None => bail!("datagrammes non supportés par le pair"),
        Some(max) if data.len() > max => {
            bail!("message trop gros pour un datagramme ({} > {max})", data.len())
        }
        Some(_) => {}
    }
    connection.send_datagram(Bytes::from(data))?;
    Ok(())
}


//------------------------//
// TESTS (PAR IA)
//------------------------//
#[cfg(test)]
mod tests {
    use super::*;

    fn topic(name: &str) -> TopicName {
        TopicName::new(name).expect("nom de topic valide")
    }

    // --- TopicName ---

    #[test]
    fn topic_name_validation() {
        // Valides
        assert_eq!(TopicName::new("chat").unwrap().as_str(), "chat");
        assert_eq!(TopicName::new("chat/general/annonces").unwrap().as_str(), "chat/general/annonces");

        // Invalides : vide, slash début/fin/double, . et .., caractères interdits
        for bad in [
            "",
            "/a",
            "a/",
            "a//b",
            ".",
            "..",
            "a/./b",
            "a/../b",
            "bad\0topic",
            "meteo/+",
            "meteo/#",
        ] {
            assert!(TopicName::new(bad).is_err(), "devrait être invalide : '{bad}'");
        }

        // Bornes : segment > 64, total > 256, profondeur > 16
        let long_seg = "a".repeat(65);
        assert!(TopicName::new(long_seg).is_err());

        let long_total = format!("{}/{}/{}/{}/{}", "a".repeat(60), "b".repeat(60), "c".repeat(60), "d".repeat(60), "e".repeat(20));
        assert!(TopicName::new(long_total).is_err());

        let too_deep = (0..17).map(|i| format!("s{i}")).collect::<Vec<_>>().join("/");
        assert!(TopicName::new(too_deep).is_err());

        let max_depth = (0..16).map(|i| format!("s{i}")).collect::<Vec<_>>().join("/");
        assert!(TopicName::new(max_depth).is_ok());
    }

    #[test]
    fn topic_name_join_and_segments() {
        let base = topic("client/abc");
        let rel = topic("info/hp");
        let joined = base.join(&rel);
        assert_eq!(joined.as_str(), "client/abc/info/hp");
        let segs: Vec<&str> = joined.segments().collect();
        assert_eq!(segs, vec!["client", "abc", "info", "hp"]);
    }

    // --- ClientMessage round-trips ---

    #[test]
    fn client_create_topic_roundtrip() {
        for reliable in [false, true] {
            let msg = ClientMessage::CreateTopic(42, topic("chat"), reliable);
            assert_eq!(msg.request_id(), 42);
            assert!(msg.wants_ack());

            let decoded = ClientMessage::deserialize(&msg.serialize()).unwrap();
            match decoded {
                ClientMessage::CreateTopic(id, t, rel) => {
                    assert_eq!(id, 42);
                    assert_eq!(t, topic("chat"));
                    assert_eq!(rel, reliable);
                }
                _ => panic!("variante inattendue"),
            }
        }
    }

    #[test]
    fn client_subscribe_and_unsubscribe_roundtrip() {
        let sub = ClientMessage::Subscribe(7, topic("positions"));
        assert_eq!(sub.request_id(), 7);
        assert!(sub.wants_ack());
        match ClientMessage::deserialize(&sub.serialize()).unwrap() {
            ClientMessage::Subscribe(id, t) => {
                assert_eq!(id, 7);
                assert_eq!(t, topic("positions"));
            }
            _ => panic!("variante inattendue"),
        }

        let unsub = ClientMessage::Unsubscribe(8, topic("positions"));
        assert_eq!(unsub.request_id(), 8);
        assert!(unsub.wants_ack());
        match ClientMessage::deserialize(&unsub.serialize()).unwrap() {
            ClientMessage::Unsubscribe(id, t) => {
                assert_eq!(id, 8);
                assert_eq!(t, topic("positions"));
            }
            _ => panic!("variante inattendue"),
        }
    }

    #[test]
    fn client_publish_roundtrip_binary_and_ack_flags() {
        // Charge binaire non-UTF-8 + charge vide, avec ack = true et false
        for (ack, payload_bytes) in [
            (false, vec![0xFF, 0x00, 0xFE, 0x01]),
            (true, vec![]),
        ] {
            let msg = ClientMessage::Publish(
                99,
                ack,
                PublishPayload {
                    topic: topic("bin"),
                    data: payload_bytes.clone(),
                },
            );
            assert_eq!(msg.request_id(), 99);
            assert_eq!(msg.wants_ack(), ack);

            match ClientMessage::deserialize(&msg.serialize()).unwrap() {
                ClientMessage::Publish(id, decoded_ack, payload) => {
                    assert_eq!(id, 99);
                    assert_eq!(decoded_ack, ack);
                    assert_eq!(payload.topic, topic("bin"));
                    assert_eq!(payload.data, payload_bytes);
                }
                _ => panic!("variante inattendue"),
            }
        }
    }

    // --- ClientMessage cas d'erreurs ---

    #[test]
    fn client_deserialize_errors() {
        // Vide ou tag inconnu
        assert!(ClientMessage::deserialize(&[]).is_err());
        assert!(ClientMessage::deserialize(&[255, 0, 0, 0, 1]).is_err());

        // CreateTopic : tronqué, topic vide, flag reliable invalide
        assert!(ClientMessage::deserialize(&[CLIENT_CREATE_TOPIC, 0, 0, 0]).is_err());
        assert!(ClientMessage::deserialize(&[CLIENT_CREATE_TOPIC, 0, 0, 0, 1, 1]).is_err());
        assert!(ClientMessage::deserialize(&[CLIENT_CREATE_TOPIC, 0, 0, 0, 1, b'a', 2]).is_err());

        // Subscribe / Unsubscribe : tronqué ou topic vide
        assert!(ClientMessage::deserialize(&[CLIENT_SUBSCRIBE, 0, 0, 0]).is_err());
        assert!(ClientMessage::deserialize(&[CLIENT_SUBSCRIBE, 0, 0, 0, 1]).is_err());
        assert!(ClientMessage::deserialize(&[CLIENT_UNSUBSCRIBE, 0, 0, 0]).is_err());
        assert!(ClientMessage::deserialize(&[CLIENT_UNSUBSCRIBE, 0, 0, 0, 1]).is_err());

        // Publish : tronqué, flag ack invalide, séparateur manquant
        assert!(ClientMessage::deserialize(&[CLIENT_PUBLISH, 0, 0, 0, 1, 0]).is_err());
        assert!(ClientMessage::deserialize(&[CLIENT_PUBLISH, 0, 0, 0, 1, 2, b'a', 0]).is_err());
        assert!(ClientMessage::deserialize(&[CLIENT_PUBLISH, 0, 0, 0, 1, 0, b'a', b'b']).is_err());
    }

    // --- ServerMessage round-trips ---

    #[test]
    fn server_welcome_roundtrip() {
        let id = Uuid::new_v4();
        let root = topic(&format!("client/{id}"));
        let msg = ServerMessage::Welcome(id, root.clone());
        match ServerMessage::deserialize(&msg.serialize()).unwrap() {
            ServerMessage::Welcome(decoded_id, decoded_topic) => {
                assert_eq!(decoded_id, id);
                assert_eq!(decoded_topic, root);
            }
            _ => panic!("variante inattendue"),
        }
    }

    #[test]
    fn server_topic_delete_roundtrip() {
        let t = topic("client/abc/info");
        let msg = ServerMessage::TopicDelete(t.clone());
        match ServerMessage::deserialize(&msg.serialize()).unwrap() {
            ServerMessage::TopicDelete(decoded) => assert_eq!(decoded, t),
            _ => panic!("variante inattendue"),
        }
    }

    #[test]
    fn server_ack_and_error_roundtrip() {
        let ack = ServerMessage::Ack(123);
        match ServerMessage::deserialize(&ack.serialize()).unwrap() {
            ServerMessage::Ack(id) => assert_eq!(id, 123),
            _ => panic!("variante inattendue"),
        }

        let err = ServerMessage::Error(456, "topic inexistant".into());
        match ServerMessage::deserialize(&err.serialize()).unwrap() {
            ServerMessage::Error(id, text) => {
                assert_eq!(id, 456);
                assert_eq!(text, "topic inexistant");
            }
            _ => panic!("variante inattendue"),
        }
    }

    #[test]
    fn server_publish_roundtrip_binary() {
        let bytes = vec![0x00, 0xFF, 0x42, 0x10];
        let msg = ServerMessage::Publish(PublishPayload {
            topic: topic("state"),
            data: bytes.clone(),
        });
        match ServerMessage::deserialize(&msg.serialize()).unwrap() {
            ServerMessage::Publish(payload) => {
                assert_eq!(payload.topic, topic("state"));
                assert_eq!(payload.data, bytes);
            }
            _ => panic!("variante inattendue"),
        }
    }

    // --- ServerMessage cas d'erreurs ---

    #[test]
    fn server_deserialize_errors() {
        assert!(ServerMessage::deserialize(&[]).is_err());
        assert!(ServerMessage::deserialize(&[255, 0, 0, 0, 1]).is_err());

        // Welcome tronqué (16 octets) ou sans topic (17 octets)
        let mut short_welcome = vec![SERVER_WELCOME];
        short_welcome.extend_from_slice(&[0u8; 15]);
        assert!(ServerMessage::deserialize(&short_welcome).is_err());

        let mut no_topic_welcome = vec![SERVER_WELCOME];
        no_topic_welcome.extend_from_slice(&[0u8; 16]);
        assert!(ServerMessage::deserialize(&no_topic_welcome).is_err());

        // Ack / Error tronqués
        assert!(ServerMessage::deserialize(&[SERVER_ACK, 0, 0, 0]).is_err());
        assert!(ServerMessage::deserialize(&[SERVER_ERROR, 0, 0, 0]).is_err());

        // Publish sans séparateur ou topic vide
        assert!(ServerMessage::deserialize(&[SERVER_PUBLISH, b'a', b'b']).is_err());
        assert!(ServerMessage::deserialize(&[SERVER_PUBLISH, 0, b'x']).is_err());

        // TopicDelete sans topic ou invalide
        assert!(ServerMessage::deserialize(&[SERVER_TOPIC_DELETE]).is_err());
        assert!(ServerMessage::deserialize(&[SERVER_TOPIC_DELETE, b'a', b'/', b'/']).is_err());
    }
}