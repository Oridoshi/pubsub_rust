use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::mpsc;
use uuid::Uuid;
use crate::TopicName;
use crate::server::Client;

pub(crate) enum TopicEvent {
    Message(Vec<u8>),
    Delete(),
}

#[derive(Clone)]
pub(crate) struct Topic {
    pub name: TopicName,
    pub subscribers: HashMap<Uuid, Arc<Client>>,
    pub reliable: bool, // true if the topic is reliable, false if it is not

    pub tx_in: mpsc::Sender<TopicEvent>,
    pub closing: bool,
}

#[derive(Clone)]
struct TopicNode {
    topic: Option<Topic>,
    children: HashMap<String, TopicNode>,
}

#[derive(Clone)]
pub(crate) struct TopicTree {
    root_node: TopicNode,
    create_parent: bool,
}

impl TopicTree {
    pub fn new(create_parent: Option<bool>) -> Self {
        let root_node = TopicNode {
            topic: None,
            children: HashMap::new(),
        };
        
        let need_create_parent = create_parent.unwrap_or(false);

        TopicTree {
            root_node,
            create_parent: need_create_parent,
        }
    }
    
    pub fn set_create_parent(&mut self, create_parent: bool) {
        self.create_parent = create_parent;
    }

//-----------------------------//
//Insert/Get Section
//-----------------------------//

    pub fn insert(&mut self, topic: &TopicName, reliable: bool) -> Result<Vec<(TopicName, mpsc::Receiver<TopicEvent>)>, String> {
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
                let (tx_in, rx_in) = mpsc::channel::<TopicEvent>(1024);
                let new_topic = Topic {
                    name: topic_name.clone(),
                    subscribers: HashMap::new(),
                    reliable,
                    tx_in,
                    closing: false,
                };
                current_node.topic = Some(new_topic);
                created_topics.push((topic_name, rx_in));
            }
        }

        Ok(created_topics)
    }

    pub fn get(&self, topic: &TopicName) -> Option<&Topic> {
        let segments: Vec<&str> = topic.as_str().split('/').collect();
        let mut current_node = &self.root_node;

        for segment in segments {
            match current_node.children.get(segment) {
                Some(node) => current_node = node,
                None => return None,
            }
        }

        current_node.topic.as_ref()
    }

    pub fn get_mut(&mut self, topic: &TopicName) -> Option<&mut Topic> {
        let segments: Vec<&str> = topic.as_str().split('/').collect();
        let mut current_node = &mut self.root_node;

        for segment in segments {
            match current_node.children.get_mut(segment) {
                Some(node) => current_node = node,
                None => return None,
            }
        }

        current_node.topic.as_mut()
    }

    fn get_node(&self, topic: &TopicName) -> Option<&TopicNode> {
        let segments: Vec<&str> = topic.as_str().split('/').collect();
        let mut current_node = &self.root_node;

        for segment in segments {
            match current_node.children.get(segment) {
                Some(node) => current_node = node,
                None => return None,
            }
        }

        Some(current_node)
    }

    fn get_node_mut(&mut self, topic: &TopicName) -> Option<&mut TopicNode> {
        let segments: Vec<&str> = topic.as_str().split('/').collect();
        let mut current_node = &mut self.root_node;

        for segment in segments {
            match current_node.children.get_mut(segment) {
                Some(node) => current_node = node,
                None => return None,
            }
        }

        Some(current_node)
    }
    
    pub fn is_topic_exist(&self, topic: &TopicName) -> bool {
        let segments: Vec<&str> = topic.as_str().split('/').collect();
        let mut current_node = &self.root_node;

        for segment in segments {
            match current_node.children.get(segment) {
                Some(node) => current_node = node,
                None => return false,
            }
        }
        
        current_node.topic.is_some()
    }

//-----------------------------//
//Closing/Delete Section
//-----------------------------//

    pub fn start_closing(&mut self, path: &TopicName) -> Result<Vec<mpsc::Sender<TopicEvent>>, String> {
        let node = self.get_node_mut(path).ok_or_else(|| format!("Le topic '{}' n'existe pas", path.as_str()))?;
        let mut tx_list = Vec::new();
        

        fn recursive_collect(node: &mut TopicNode, tx_list: &mut Vec<mpsc::Sender<TopicEvent>>) {
            if let Some(topic) = &mut node.topic {
                topic.closing = true;
                tx_list.push(topic.tx_in.clone());
            }
            for child in node.children.values_mut() {
                recursive_collect(child, tx_list);
            }
        }
        
        recursive_collect(node, &mut tx_list);
        Ok(tx_list)
    }

    pub fn finish_closing(&mut self, path: &TopicName) -> Result<(), String> {
        fn helper(node: &mut TopicNode, segments: &[&str]) -> Result<bool, String> {
            let Some((&first, rest)) = segments.split_first() else {
                node.topic = None;
                return Ok(node.children.is_empty());
            };
            let child = node.children.get_mut(first)
                .ok_or_else(|| format!("segment '{first}' introuvable"))?;
            if helper(child, rest)? {
                node.children.remove(first);
            }
            Ok(node.topic.is_none() && node.children.is_empty())
        }

        let segments: Vec<&str> = path.as_str().split('/').collect();
        helper(&mut self.root_node, &segments)?;
        Ok(())
    }

//-----------------------------//
//Subscribe/Unsubscribe Section
//-----------------------------//

    pub fn subscribe(&mut self, topic: &TopicName, client: Arc<Client>) -> Result<(), String> {
        if let Some(topic) = self.get_mut(topic) {
            if topic.closing {
                return Err(format!("Le topic '{}' est en cours de fermeture", topic.name.as_str()));
            }

            if topic.subscribers.contains_key(&client.id) {
                return Err(format!("Le client '{}' est déjà abonné au topic '{}'", client.id, topic.name.as_str()));
            }
        } else {
            return Err(format!("Le topic '{}' n'existe pas", topic.as_str()));
        }

        let topic = self.get_mut(topic).ok_or_else(|| format!("Le topic '{}' n'existe pas", topic.as_str()))?;
        topic.subscribers.insert(client.id, client);

        Ok(())
    }

    pub fn unsubscribe(&mut self, topic: &TopicName, client_id: Uuid) -> Result<(), String> {
        let topic = self.get_mut(topic).ok_or_else(|| format!("Le topic '{}' n'existe pas", topic.as_str()))?;
        topic.subscribers.remove(&client_id).ok_or_else(|| format!("Le client '{}' n'était pas abonné au topic '{}'", client_id, topic.name.as_str()))?;
        
        Ok(())
    }

    pub fn unsubscribe_all(&mut self, client_id: Uuid) -> Result<(), String>{
        fn recursive_unsubscribe(node: &mut TopicNode, client_id: Uuid) {
            if let Some(topic) = &mut node.topic {
                topic.subscribers.remove(&client_id);
            }
            for child in node.children.values_mut() {
                recursive_unsubscribe(child, client_id);
            }
        }

        recursive_unsubscribe(&mut self.root_node, client_id);
        Ok(())
    }
}