use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::mpsc;
use uuid::Uuid;
use crate::common::TopicFilter;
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

impl Topic {
    pub fn has_subscribers(&self) -> bool {
        !self.subscribers.is_empty()
    }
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
    wildcard_subs: HashMap<TopicFilter, HashMap<Uuid, Arc<Client>>>,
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
            wildcard_subs: HashMap::new(),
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

    pub fn count_childrens_topics(&self, topic: &TopicName) -> usize {
        let node = self.get_node(topic);
        if let Some(node) = node {
            fn count_children(node: &TopicNode) -> usize {
                let mut count = 0;
                if node.topic.is_some() {
                    count += 1;
                }
                for child in node.children.values() {
                    count += count_children(child);
                }
                count
            }
            count_children(node)
        } else {
            0
        }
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

            if topic.subscribers.contains_key(&client.info.id) {
                return Err(format!("Le client '{}' est déjà abonné au topic '{}'", client.info.id, topic.name.as_str()));
            }
        } else {
            return Err(format!("Le topic '{}' n'existe pas", topic.as_str()));
        }

        let topic = self.get_mut(topic).ok_or_else(|| format!("Le topic '{}' n'existe pas", topic.as_str()))?;
        topic.subscribers.insert(client.info.id, client);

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

        self.wildcard_subs.retain(|_, subs| {
            subs.remove(&client_id);
            !subs.is_empty()
        });

        Ok(())
    }

//-----------------------------//
//Wildcard Subscription Section
//-----------------------------//
    pub fn add_wildcard_subscription(&mut self, topic_filter: TopicFilter, client: Arc<Client>) -> Result<(), String> {
        let subs = self.wildcard_subs.entry(topic_filter).or_insert_with(HashMap::new);
        subs.insert(client.info.id, client);
        Ok(())
    }

    pub fn remove_wildcard_subscription(&mut self, topic_filter: &TopicFilter, client_id: Uuid) -> Result<(), String> {
        if let Some(subs) = self.wildcard_subs.get_mut(topic_filter) {
            subs.remove(&client_id);
            if subs.is_empty() {
                self.wildcard_subs.remove(topic_filter);
            }
            Ok(())
        } else {
            Err(format!("Aucune souscription pour le filtre de topic '{}'", topic_filter.as_str()))
        }
    }

    pub fn get_wildcard_subscribers(&self, topic_name: &TopicName) -> Vec<Arc<Client>> {
        let mut matching_clients = Vec::new();
        for (filter, clients) in &self.wildcard_subs {
            if filter.matches(topic_name) {
                matching_clients.extend(clients.values().cloned());
            }
        }
        matching_clients
    }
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

    #[test]
    fn insert_without_create_parent() {
        let mut tree = TopicTree::new(Some(false));

        // Parent manquant -> erreur et l'arbre reste propre
        assert!(tree.insert(&topic("meteo/info"), true).is_err());
        assert!(!tree.is_topic_exist(&topic("meteo")));

        // Création du parent puis de l'enfant
        let created_root = tree.insert(&topic("meteo"), true).unwrap();
        assert_eq!(created_root.len(), 1);
        assert_eq!(created_root[0].0, topic("meteo"));

        let created_child = tree.insert(&topic("meteo/info"), false).unwrap();
        assert_eq!(created_child.len(), 1);
        assert_eq!(created_child[0].0, topic("meteo/info"));
        assert!(!tree.get(&topic("meteo/info")).unwrap().reliable);

        // Doublon refusé
        assert!(tree.insert(&topic("meteo/info"), true).is_err());
    }

    #[test]
    fn insert_with_create_parent() {
        let mut tree = TopicTree::new(Some(true));

        let created = tree.insert(&topic("a/b/c"), true).unwrap();
        let names: Vec<&str> = created.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, vec!["a", "a/b", "a/b/c"]);

        assert!(tree.is_topic_exist(&topic("a")));
        assert!(tree.is_topic_exist(&topic("a/b")));
        assert!(tree.is_topic_exist(&topic("a/b/c")));

        // Ajouter un frère ne recrée pas les parents existants
        let sibling = tree.insert(&topic("a/b/d"), false).unwrap();
        assert_eq!(sibling.len(), 1);
        assert_eq!(sibling[0].0, topic("a/b/d"));
    }

    #[test]
    fn start_and_finish_closing_child_then_parent() {
        let mut tree = TopicTree::new(Some(true));
        tree.insert(&topic("client/u1/info/hp"), true).unwrap();

        let txs = tree.start_closing(&topic("client/u1")).unwrap();
        assert_eq!(txs.len(), 3); // client/u1, client/u1/info, client/u1/info/hp
        assert!(tree.get(&topic("client/u1")).unwrap().closing);
        assert!(tree.get(&topic("client/u1/info")).unwrap().closing);
        assert!(tree.get(&topic("client/u1/info/hp")).unwrap().closing);

        // Ordre enfant -> parent
        tree.finish_closing(&topic("client/u1/info/hp")).unwrap();
        assert!(!tree.is_topic_exist(&topic("client/u1/info/hp")));
        assert!(tree.is_topic_exist(&topic("client/u1/info")));

        tree.finish_closing(&topic("client/u1/info")).unwrap();
        tree.finish_closing(&topic("client/u1")).unwrap();

        assert!(!tree.is_topic_exist(&topic("client/u1")));
        assert!(tree.is_topic_exist(&topic("client"))); // le parent non fermé reste intact
        assert!(tree.get_node(&topic("client/u1")).is_none());
    }

    #[test]
    fn start_and_finish_closing_parent_then_child() {
        let mut tree = TopicTree::new(Some(true));
        tree.insert(&topic("client/u1/info/hp"), true).unwrap();
        tree.start_closing(&topic("client/u1")).unwrap();

        // Parent finit en premier : son topic disparaît, mais la branche reste pour l'enfant
        tree.finish_closing(&topic("client/u1")).unwrap();
        assert!(!tree.is_topic_exist(&topic("client/u1")));
        assert!(tree.is_topic_exist(&topic("client/u1/info/hp")));

        tree.finish_closing(&topic("client/u1/info")).unwrap();
        assert!(tree.is_topic_exist(&topic("client/u1/info/hp")));

        // Quand le dernier enfant finit, toute la branche vide est nettoyée en remontant
        tree.finish_closing(&topic("client/u1/info/hp")).unwrap();
        assert!(!tree.is_topic_exist(&topic("client/u1/info/hp")));
        assert!(tree.get_node(&topic("client/u1")).is_none());
        assert!(tree.is_topic_exist(&topic("client")));
    }

    #[test]
    fn start_closing_nonexistent_returns_err() {
        let mut tree = TopicTree::new(Some(true));
        assert!(tree.start_closing(&topic("inexistant")).is_err());
    }
}