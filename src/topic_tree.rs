use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::mpsc;
use crate::TopicName;

struct Topic {
    name: TopicName,
    subscribers: Vec<Arc<crate::server::Client>>,
    reliable: bool, // true if the topic is reliable, false if it is not

    tx_in: mpsc::Sender<Vec<u8>>,
}

struct TopicNode {
    topic: Option<Topic>,
    children: HashMap<String, TopicNode>,
}

struct TopicTree {
    root_node: TopicNode,
    create_parent: bool,
}

impl TopicTree {
    fn new(create_parent: bool) -> Self {
        let root_node = TopicNode {
            topic: None,
            children: HashMap::new(),
        };

        TopicTree {
            root_node,
            create_parent,
        }
    }

    fn insert(&mut self, topic: &TopicName, reliable: bool) -> Result<Vec<(TopicName, mpsc::Receiver<Vec<u8>>)>, String> {
        let segments: Vec<&str> = topic.as_str().split('/').collect();
        let mut current_node = &mut self.root_node;

        let mut created_topics = Vec::new();
        let mut path_so_far = String::new();
        for (i, segment) in segments.iter().enumerate() {
            if !path_so_far.is_empty() {
                path_so_far.push('/');
            }
            path_so_far.push_str(segment);
            let topic_name = TopicName::new(path_so_far.clone()).map_err(|e| format!("Nom de topic invalide '{}': {}", path_so_far, e))?;

            let is_last = i == segments.len() - 1;
            if !is_last && !self.create_parent && !current_node.children.contains_key(*segment) {
                return Err(format!("Le topic parent '{}' n'existe pas", path_so_far.as_str()));
            }

            current_node = current_node.children.entry(segment.to_string())
            .or_insert_with(|| TopicNode {
                topic: None,
                children: HashMap::new(),
            });

            if is_last && current_node.topic.is_some() {
                return Err(format!("Le topic '{}' existe déjà", topic_name.as_str()));
            }

            if current_node.topic.is_none() {
                let (tx_in, rx_in) = mpsc::channel::<Vec<u8>>(1024);
                let new_topic = Topic {
                    name: topic_name.clone(),
                    subscribers: Vec::new(),
                    reliable,
                    tx_in,
                };
                current_node.topic = Some(new_topic);
                created_topics.push((topic_name, rx_in));
            }
        }

        Ok(created_topics)
    }
}