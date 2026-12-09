use std::net::SocketAddr;
use uuid::Uuid;
use crate::common::TopicFilter;
use crate::TopicName;

pub struct ClientInfo {
    pub id: Uuid,
    pub client_root_path: TopicName,
    pub remote_addr: SocketAddr,
}

pub trait AccessPolicy: Send + Sync {
    fn can_publish(&self, client: &ClientInfo, topic: &TopicName) -> bool;
    fn can_subscribe(&self, client: &ClientInfo, topic: &TopicFilter) -> bool;
    fn can_create_topic(&self, client: &ClientInfo, topic: &TopicName) -> bool;
}

pub struct AllowAllPolicy;

impl AccessPolicy for AllowAllPolicy {
    fn can_publish(&self, client: &ClientInfo, topic: &TopicName) -> bool {
        true
    }

    fn can_subscribe(&self, client: &ClientInfo, topic: &TopicFilter) -> bool {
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

    fn can_subscribe(&self, client: &ClientInfo, topic: &TopicFilter) -> bool {
        false
    }

    fn can_create_topic(&self, client: &ClientInfo, topic: &TopicName) -> bool {
        false
    }
}

//------------------------//
// TESTS (PAR IA)
//------------------------//
#[cfg(test)]
mod tests {
    use super::*;

    fn sample_client() -> ClientInfo {
        let id = Uuid::new_v4();
        ClientInfo {
            id,
            client_root_path: TopicName::new(format!("client/{id}")).unwrap(),
            remote_addr: "127.0.0.1:12345".parse().unwrap(),
        }
    }

    #[test]
    fn deny_all_policy_blocks_everything() {
        let policy = DenyAllPolicy;
        let client = sample_client();
        let topic = TopicName::new("client/abc/pos").unwrap();
        let filter = TopicFilter::new("client/#").unwrap();

        assert!(!policy.can_publish(&client, &topic));
        assert!(!policy.can_subscribe(&client, &filter));
        assert!(!policy.can_create_topic(&client, &topic));
    }

    #[test]
    fn allow_all_policy_allows_everything() {
        let policy = AllowAllPolicy;
        let client = sample_client();
        let topic = TopicName::new("client/abc/pos").unwrap();
        let filter = TopicFilter::new("client/#").unwrap();

        assert!(policy.can_publish(&client, &topic));
        assert!(policy.can_subscribe(&client, &filter));
        assert!(policy.can_create_topic(&client, &topic));
    }

    #[test]
    fn custom_own_subtree_policy() {
        struct OwnSubtreePolicy;
        impl AccessPolicy for OwnSubtreePolicy {
            fn can_publish(&self, client: &ClientInfo, topic: &TopicName) -> bool {
                topic.as_str().starts_with(client.client_root_path.as_str())
            }
            fn can_subscribe(&self, client: &ClientInfo, filter: &TopicFilter) -> bool {
                filter.as_str().starts_with(client.client_root_path.as_str())
            }
            fn can_create_topic(&self, client: &ClientInfo, topic: &TopicName) -> bool {
                topic.as_str().starts_with(client.client_root_path.as_str())
            }
        }

        let policy = OwnSubtreePolicy;
        let client = sample_client();
        let own_topic = TopicName::new(format!("{}/hp", client.client_root_path.as_str())).unwrap();
        let other_topic = TopicName::new("client/other/hp").unwrap();
        let own_filter = TopicFilter::new(format!("{}/#", client.client_root_path.as_str())).unwrap();
        let global_filter = TopicFilter::new("#").unwrap();
        let service_filter = TopicFilter::new("service/#").unwrap();

        assert!(policy.can_publish(&client, &own_topic));
        assert!(policy.can_create_topic(&client, &own_topic));
        assert!(policy.can_subscribe(&client, &own_filter));

        assert!(!policy.can_publish(&client, &other_topic));
        assert!(!policy.can_subscribe(&client, &global_filter));
        assert!(!policy.can_subscribe(&client, &service_filter));
    }
}