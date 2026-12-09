use std::net::SocketAddr;
use uuid::Uuid;
use crate::TopicName;

pub struct ClientInfo {
    pub id: Uuid,
    pub client_root_path: TopicName,
    pub remote_addr: SocketAddr,
}

pub trait AccessPolicy: Send + Sync {
    fn can_publish(&self, client: &ClientInfo, topic: &TopicName) -> bool;
    fn can_subscribe(&self, client: &ClientInfo, topic: &TopicName) -> bool;
    fn can_create_topic(&self, client: &ClientInfo, topic: &TopicName) -> bool;
}

pub struct AllowAllPolicy;

impl AccessPolicy for AllowAllPolicy {
    fn can_publish(&self, client: &ClientInfo, topic: &TopicName) -> bool {
        true
    }

    fn can_subscribe(&self, client: &ClientInfo, topic: &TopicName) -> bool {
        true
    }

    fn can_create_topic(&self, client: &ClientInfo, topic: &TopicName) -> bool {
        true
    }
}

pub struct DenyAllPolicy;

impl AccessPolicy for DenyAllPolicy {
    fn can_publish(&self, client: &ClientInfo, topic: &TopicName) -> bool {
        false
    }

    fn can_subscribe(&self, client: &ClientInfo, topic: &TopicName) -> bool {
        false
    }

    fn can_create_topic(&self, client: &ClientInfo, topic: &TopicName) -> bool {
        false
    }
}