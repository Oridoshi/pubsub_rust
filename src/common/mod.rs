use anyhow::bail;
use quinn::{Connection, RecvStream};
use bytes::Bytes;

#[allow(unused)]
pub(crate) const ALPN_PUBSUB: &[&[u8]] = &[b"pubsub/1"];

//------------------------//
// COMMON STRUCTURES
//------------------------//

/// Assure que le nom de topic est valide (non vide, pas de caractère nul)
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub struct TopicName(String);
impl TopicName {
    pub fn new(s: impl Into<String>) -> Result<Self, String> {
        let s = s.into();
        if s.is_empty() || s.contains('\0') {
            return Err("nom de topic invalide".into());
        }
        Ok(Self(s))
    }

    pub fn as_str(&self) -> &str { &self.0 }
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

pub(crate) enum ClientMessage {
    CreateTopic(u32, TopicName, bool),
    Subscribe(u32, TopicName),
    Unsubscribe(u32, TopicName),
    Publish(u32, PublishPayload),
}

pub(crate) trait ClientMessageHandler {
    async fn on_create_topic(&self, request_id: u32, topic: TopicName, reliable: bool) -> Result<(), String>;
    async fn on_subscribe(&self, request_id: u32, topic: TopicName) -> Result<(), String>;
    async fn on_unsubscribe(&self, request_id: u32, topic: TopicName) -> Result<(), String>;
    async fn on_publish(&self, request_id: u32, topic: TopicName, message: Vec<u8>) -> Result<(), String>;
    async fn on_disconnect(&self) -> Result<(), String> {
        Ok(())
    }
}

impl ClientMessage {
    pub fn serialize(&self) -> Vec<u8> {
        match self {
            ClientMessage::CreateTopic(request_id, topic, reliable) => {
                let mut data = vec![0u8]; // 0 for CreateTopic
                data.extend_from_slice(&request_id.to_be_bytes());
                data.extend_from_slice(topic.as_str().as_bytes());
                data.push(if *reliable { 1 } else { 0 }); // 1 for reliable, 0 for unreliable
                data
            }
            ClientMessage::Subscribe(request_id, topic) => {
                let mut data = vec![1u8]; // 1 for Subscribe
                data.extend_from_slice(&request_id.to_be_bytes());
                data.extend_from_slice(topic.as_str().as_bytes());
                data
            }
            ClientMessage::Unsubscribe(request_id, topic) => {
                let mut data = vec![2u8]; // 2 for Unsubscribe
                data.extend_from_slice(&request_id.to_be_bytes());
                data.extend_from_slice(topic.as_str().as_bytes());
                data
            }
            ClientMessage::Publish(request_id, payload) => {
                let mut data = vec![3u8]; // 3 for Publish
                data.extend_from_slice(&request_id.to_be_bytes());
                data.extend_from_slice(payload.topic.as_str().as_bytes());
                data.push(0); // separator between topic and message
                data.extend_from_slice(payload.data.as_slice());
                data
            }
        }
    }

    pub fn deserialize(data: &[u8]) -> Result<ClientMessage, String> {
        if data.is_empty() {
            return Err("Empty data".to_string());
        }
        match data[0] {
            0 => {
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
            1 => {
                if data.len() < 5 {
                    return Err("Invalid Subscribe message".to_string());
                }
                let request_id = u32::from_be_bytes(data[1..5].try_into().map_err(|_| "Invalid request_id in Subscribe message".to_string())?);
                let topic = String::from_utf8(data[5..].to_vec()).map_err(|e| e.to_string())?;
                Ok(ClientMessage::Subscribe(request_id, TopicName::new(topic)?))
            }
            2 => {
                if data.len() < 5 {
                    return Err("Invalid Unsubscribe message".to_string());
                }
                let request_id = u32::from_be_bytes(data[1..5].try_into().map_err(|_| "Invalid request_id in Unsubscribe message".to_string())?);
                let topic = String::from_utf8(data[5..].to_vec()).map_err(|e| e.to_string())?;
                Ok(ClientMessage::Unsubscribe(request_id, TopicName::new(topic)?))
            }
            3 => {
                //separate request_id, topic, and message
                if data.len() < 6 {
                    return Err("Invalid Publish message".to_string());
                }
                let request_id = u32::from_be_bytes(data[1..5].try_into().map_err(|_| "Invalid request_id in Publish message".to_string())?);
                let sep = data[5..].iter().position(|&x| x == 0).ok_or("Missing separator")? + 5;
                let topic = String::from_utf8(data[5..sep].to_vec()).map_err(|e| e.to_string())?;
                let message = data[sep + 1..].to_vec();

                let payload = PublishPayload { topic: TopicName::new(topic)?, data: message };
                Ok(ClientMessage::Publish(request_id, payload))
            }
            _ => Err("Unknown message type".to_string()),
        }
    }

    pub async fn handle_message<H: ClientMessageHandler>(&self, handler: &H)-> Result<(), String> {
        match self {
            ClientMessage::CreateTopic(request_id, topic, reliable) => handler.on_create_topic(request_id.clone(), topic.clone(), *reliable).await,
            ClientMessage::Subscribe(request_id, topic) => handler.on_subscribe(request_id.clone(), topic.clone()).await,
            ClientMessage::Unsubscribe(request_id, topic) => handler.on_unsubscribe(request_id.clone(), topic.clone()).await,
            ClientMessage::Publish(request_id, payload) => handler.on_publish(request_id.clone(), payload.topic.clone(), payload.data.clone()).await,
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
}
//TODO: ajouté un bit au début ou a la fin du message pour savoir si veux être acknowledgé ou pas, pour les messages publish. Si le bit est à 1, le serveur répondra par un ack, sinon, il ne répondra pas. Cela permet de ne pas surcharger le serveur avec des acks pour les messages publish qui n'ont pas besoin d'être confirmés.

//------------------------//
// SERVER MESSAGES
//------------------------//

pub(crate) enum ServerMessage {
    Welcome(u64),
    Ack(u32),
    Error(u32, String),
    Publish(PublishPayload),
}

pub(crate) trait ServerMessageHandler {
    async fn on_welcome(&self, client_id: u64) -> Result<(), String>;
    async fn on_ack(&self, request_id: u32) -> Result<(), String>;
    async fn on_error(&self, request_id: u32, topic: String) -> Result<(), String>;
    async fn on_publish(&self, topic: TopicName, message: Vec<u8>) -> Result<(), String>;
}

impl ServerMessage {
    pub fn serialize(&self) -> Vec<u8> {
        match self {
            ServerMessage::Welcome(id) => {
                let mut data = vec![0u8]; // 0 for CreateTopic
                data.extend_from_slice(id.to_be_bytes().as_ref());
                data
            }
            ServerMessage::Ack(request_id) => {
                let mut data = vec![1u8]; // 1 for Subscribe
                data.extend_from_slice(request_id.to_be_bytes().as_ref());
                data
            }
            ServerMessage::Error(request_id, topic) => {
                let mut data = vec![2u8]; // 2 for Unsubscribe
                data.extend_from_slice(request_id.to_be_bytes().as_ref());
                data.extend_from_slice(topic.as_bytes());
                data
            }
            ServerMessage::Publish(payload) => {
                let mut data = vec![3u8]; // 3 for Publish
                data.extend_from_slice(payload.topic.as_str().as_bytes());
                data.push(0); // separator between topic and message
                data.extend_from_slice(payload.data.as_slice());
                data
            }
        }
    }

    pub fn deserialize(data: &[u8]) -> Result<ServerMessage, String> {
        if data.is_empty() {
            return Err("Empty data".to_string());
        }
        match data[0] {
            0 => {
                if data.len() < 9 {
                    return Err("Invalid Welcome message".to_string());
                }
                let id = u64::from_be_bytes(data[1..9].try_into().map_err(|_| "Invalid id in Welcome message".to_string())?);
                Ok(ServerMessage::Welcome(id))
            }
            1 => {
                if data.len() < 5 {
                    return Err("Invalid Ack message".to_string());
                }
                let request_id = u32::from_be_bytes(data[1..5].try_into().map_err(|_| "Invalid request_id in Ack message".to_string())?);
                Ok(ServerMessage::Ack(request_id))
            }
            2 => {
                if data.len() < 5 {
                    return Err("Invalid Error message".to_string());
                }
                let request_id = u32::from_be_bytes(data[1..5].try_into().map_err(|_| "Invalid request_id in Error message".to_string())?);
                let topic = String::from_utf8(data[5..].to_vec()).map_err(|e| e.to_string())?;
                Ok(ServerMessage::Error(request_id, topic))
            }
            3 => {
                //separate request_id, topic, and message
                if data.len() < 6 {
                    return Err("Invalid Publish message".to_string());
                }
                let sep = data[1..].iter().position(|&x| x == 0).ok_or("Missing separator")? + 5;
                let topic = String::from_utf8(data[1..sep].to_vec()).map_err(|e| e.to_string())?;
                let message = data[sep + 1..].to_vec();

                let payload = PublishPayload { topic: TopicName::new(topic)?, data: message };
                Ok(ServerMessage::Publish(payload))
            }
            _ => Err("Unknown message type".to_string()),
        }
    }

    pub async fn handle_message<H: ServerMessageHandler>(&self, handler: &H)-> Result<(), String> {
        match self {
            ServerMessage::Welcome(id) => handler.on_welcome(*id).await,
            ServerMessage::Ack(request_id) => handler.on_ack(*request_id).await,
            ServerMessage::Error(request_id, topic) => handler.on_error(*request_id, topic.clone()).await,
            ServerMessage::Publish(payload) => handler.on_publish(payload.topic.clone(), payload.data.clone()).await,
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