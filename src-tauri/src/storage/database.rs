use super::*;
use rusqlite::{params, Connection, TransactionBehavior};
use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Mutex;

const SCHEMA: i64 = 1;
const TABLES: &[&str] = &[
  "state", "accounts", "groups", "group_members", "conversations", "topics", "proxy_pools",
  "proxy_nodes", "external_agents", "custom_providers", "prompt_templates", "notes",
];
const GROUP_WINDOW: usize = 120;
const DIRECT_WINDOW: usize = 80;

type DbResult<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;
type Key = (&'static str, String, String);
type Fingerprint = (usize, [u8; 32]);

#[derive(Clone, Copy)]
pub enum MessageWrites<'a> {
  All,
  Only(&'a str),
  Unchanged,
}

#[derive(Default)]
struct Index {
  rows: HashMap<Key, Fingerprint>,
  starts: HashMap<String, usize>,
}

struct Database {
  connection: Connection,
  index: Index,
  // Last successfully persisted store, used for record-level dirty checks:
  // records equal to their saved counterpart skip JSON serialization and
  // SHA-256 entirely. Updated incrementally after each save (only changed
  // domains are re-cloned), so this does not add a full clone per save.
  saved: Option<AccountsStoreFile>,
}

pub struct AccountStorage {
  database: Option<Mutex<Database>>,
  legacy: Option<PathBuf>,
  error: Option<String>,
}

fn account_id(provider: &ProviderId, uuid: &str) -> String {
  format!("{}:{uuid}", provider.as_str())
}

fn chat_id(chat: &CueDirectChatRecord) -> String {
  account_id(chat.provider_id.as_ref().unwrap_or(&ProviderId::cue()), &chat.account_uuid)
}

fn direct_owner(id: &str, topic: Option<&str>) -> String {
  format!("direct:{id}:{}", topic.unwrap_or_default())
}

fn create_schema(connection: &Connection) -> DbResult<()> {
  for table in TABLES {
    connection.execute_batch(&format!(
      "CREATE TABLE {table} (
        owner TEXT NOT NULL, id TEXT NOT NULL, position INTEGER NOT NULL,
        payload TEXT NOT NULL, PRIMARY KEY(owner, id)
      ) WITHOUT ROWID;"
    ))?;
  }
  connection.execute_batch(
    "CREATE TABLE threads (
       owner TEXT PRIMARY KEY NOT NULL, first_live INTEGER NOT NULL
     );
     CREATE TABLE messages (
       owner TEXT NOT NULL REFERENCES threads(owner) ON DELETE CASCADE,
       id TEXT NOT NULL, position INTEGER NOT NULL, payload TEXT NOT NULL,
       PRIMARY KEY(owner, id)
     );
     CREATE INDEX message_order ON messages(owner, position);
     CREATE TABLE tasks (
       owner TEXT NOT NULL, id TEXT NOT NULL, payload TEXT NOT NULL,
       PRIMARY KEY(owner, id),
       FOREIGN KEY(owner, id) REFERENCES messages(owner, id) ON DELETE CASCADE
     ) WITHOUT ROWID;"
  )?;
  connection.pragma_update(None, "user_version", SCHEMA)?;
  Ok(())
}

fn cache_start(messages: &[GroupChatMessage], limit: usize) -> usize {
  let mut start = messages.len().saturating_sub(limit);
  if start == 0 {
    return 0;
  }
  for (position, message) in messages.iter().enumerate() {
    if matches!(message.status, GroupReplyStatus::Queued | GroupReplyStatus::Sending
      | GroupReplyStatus::Streaming | GroupReplyStatus::WaitingApproval)
      || message.task.as_ref().is_some_and(|task| task.submission_unconfirmed)
    {
      let parent = message.task.as_ref().and_then(|task| {
        messages[..position].iter().position(|item| item.id == task.user_msg_id)
      }).or_else(|| messages[..position].iter().rposition(|item| item.role == "user"));
      start = start.min(parent.unwrap_or(position));
    }
  }
  start
}

struct Writer<'a> {
  connection: &'a Connection,
  old: &'a Index,
  next: Index,
  messages: MessageWrites<'a>,
  prev: Option<&'a AccountsStoreFile>,
  changed: bool,
  // Owners whose archived rows were explicitly purged for a clear
  // watermark advance: their surviving messages must be rewritten
  // even when the fingerprint matches, because the row is gone.
  force_owners: HashSet<String>,
}

fn group_head(group: &GroupChatRecord) -> GroupChatRecord {
  GroupChatRecord {
    id: group.id.clone(), name: group.name.clone(), created_at_ms: group.created_at_ms,
    shared_context: group.shared_context.clone(), shared_skills: group.shared_skills.clone(),
    member_roles: group.member_roles.clone(), workflow_mode: group.workflow_mode,
    max_relay_hops: group.max_relay_hops, commander: group.commander.clone(),
    thread_bindings: group.thread_bindings.clone(), cross_member_context: group.cross_member_context,
    allow_relay_return: group.allow_relay_return,
    max_revisits_per_member: group.max_revisits_per_member,
    task_cards: group.task_cards.clone(),
    relay_templates: group.relay_templates.clone(),
    automation: group.automation.clone(),
    metadata_updated_at_ms: group.metadata_updated_at_ms,
    messages_cleared_at_ms: group.messages_cleared_at_ms,
    extra: group.extra.clone(),
    members: Vec::new(), messages: Vec::new(),
  }
}

fn chat_head(chat: &CueDirectChatRecord) -> CueDirectChatRecord {
  CueDirectChatRecord {
    provider_id: chat.provider_id.clone(), account_uuid: chat.account_uuid.clone(),
    thread_url: chat.thread_url.clone(), last_remote_event_id: chat.last_remote_event_id.clone(),
    active_topic_id: chat.active_topic_id.clone(), active_topic_title: chat.active_topic_title.clone(),
    extra: chat.extra.clone(),
    archived_topics: Vec::new(), messages: Vec::new(),
  }
}

fn topic_head(topic: &DirectChatTopic) -> DirectChatTopic {
  DirectChatTopic {
    id: topic.id.clone(), title: topic.title.clone(), thread_url: topic.thread_url.clone(),
    last_remote_event_id: topic.last_remote_event_id.clone(), updated_at_ms: topic.updated_at_ms,
    extra: topic.extra.clone(),
    messages: Vec::new(),
  }
}

impl Writer<'_> {
  fn put(
    &mut self, table: &'static str, owner: &str, id: &str, position: usize, record: &impl Serialize,
  ) -> DbResult<()> {
    let payload = serde_json::to_string(record)?;
    let key = (table, owner.to_owned(), id.to_owned());
    let stamp = (position, Sha256::digest(payload.as_bytes()).into());
    if self.force_owners.contains(owner) || self.old.rows.get(&key) != Some(&stamp) {
      self.changed = true;
      // Name the table/owner/id on failure: a bare FOREIGN KEY
      // error gives no hint which of messages/tasks (the only FK
      // tables) or which conversation orphaned.
      let written = if table == "tasks" {
        self.connection.prepare_cached(
          "INSERT INTO tasks(owner,id,payload) VALUES(?1,?2,?3)
           ON CONFLICT(owner,id) DO UPDATE SET payload=excluded.payload"
        ).and_then(|mut stmt| stmt.execute(params![owner, id, payload]))
      } else {
        self.connection.prepare_cached(&format!(
          "INSERT INTO {table}(owner,id,position,payload) VALUES(?1,?2,?3,?4)
           ON CONFLICT(owner,id) DO UPDATE SET position=excluded.position,payload=excluded.payload"
        )).and_then(|mut stmt| stmt.execute(params![owner, id, position, payload]))
      };
      written.map_err(|error| format!("{table} 表写入失败（owner={owner} id={id}）：{error}"))?;
    }
    if self.next.rows.insert(key, stamp).is_some() {
      return Err(format!("{table} 中有重复记录，已取消保存").into());
    }
    Ok(())
  }

  // Dirty-marking fast path: if the record is unchanged versus the last
  // persisted store and still at the same position, reuse the old
  // fingerprint without serializing or hashing. Equality of the typed
  // record implies equality of its deterministic JSON payload, so this is
  // exactly equivalent to the serialize+hash comparison in put().
  fn put_eq<T: Serialize + PartialEq>(
    &mut self, table: &'static str, owner: &str, id: &str, position: usize,
    record: &T, prev: Option<&T>,
  ) -> DbResult<()> {
    if prev == Some(record) {
      let key = (table, owner.to_owned(), id.to_owned());
      if let Some(stamp) = self.old.rows.get(&key).filter(|stamp| stamp.0 == position) {
        if self.next.rows.insert(key, *stamp).is_some() {
          return Err(format!("{table} 中有重复记录，已取消保存").into());
        }
        return Ok(());
      }
    }
    self.put(table, owner, id, position, record)
  }

  fn collection_eq<T: Serialize + PartialEq>(
    &mut self, table: &'static str, owner: &str, items: &[T],
    prev_items: &[T], id: impl Fn(&T) -> String,
  ) -> DbResult<()> {
    let prev_by_id: HashMap<String, &T> = prev_items.iter().map(|item| (id(item), item)).collect();
    for (position, item) in items.iter().enumerate() {
      let item_id = id(item);
      self.put_eq(table, owner, &item_id, position, item, prev_by_id.get(&item_id).copied())?;
    }
    Ok(())
  }

  fn messages(
    &mut self, owner: String, messages: &[GroupChatMessage], limit: usize,
    prev_by_id: Option<&HashMap<&str, &GroupChatMessage>>, reset_history: bool,
  ) -> DbResult<()> {
    if reset_history {
      // Clear watermark advanced since the last persisted store:
      // explicitly purge every row for this owner, including the
      // archived window (position < first_live) that the in-memory
      // index does not track and the row-deletion sweep below can
      // therefore never reach. Without this, history pagination /
      // include_history export would resurrect cleared messages
      // whenever some post-clear messages survive the prune (the
      // empty case is covered by the thread sweep). Scoped to this
      // owner only; other groups and direct chats are untouched.
      // Surviving messages are rewritten from position 0.
      self.changed = true;
      self.force_owners.insert(owner.clone());
      self.connection.prepare_cached("DELETE FROM tasks WHERE owner=?1")?.execute([&owner])?;
      self.connection.prepare_cached("DELETE FROM messages WHERE owner=?1")?.execute([&owner])?;
      self.connection.prepare_cached("DELETE FROM threads WHERE owner=?1")?.execute([&owner])?;
    }
    if messages.is_empty() {
      return Ok(());
    }
    let base = if reset_history {
      0
    } else {
      self.old.starts.get(&owner).copied().unwrap_or_default()
    };
    let start = base + cache_start(messages, limit);
    if self.next.starts.insert(owner.clone(), start).is_some() {
      return Err("会话标识重复，已取消保存".into());
    }
    // reset_history deleted the threads row above, so it must be
    // re-inserted unconditionally: when the new start equals the
    // old one (the common small-group case, both 0) the start
    // comparison alone skips the insert and every surviving
    // message insert then fails messages.owner -> threads FK,
    // rolling back the whole save (bundle merge included) and
    // repeating on every later save.
    if reset_history || self.old.starts.get(&owner) != Some(&start) {
      self.changed = true;
      self.connection.prepare_cached(
        "INSERT INTO threads(owner,first_live) VALUES(?1,?2)
         ON CONFLICT(owner) DO UPDATE SET first_live=excluded.first_live"
      )?.execute(params![owner, start])
        .map_err(|error| format!("threads 表写入失败（owner={owner}）：{error}"))?;
    }
    for (offset, message) in messages.iter().enumerate() {
      let position = base + offset;
      // Record-level dirty check against the last persisted store: an
      // unchanged message (body + task) at the same position reuses its
      // fingerprints without serialization, even under MessageWrites::All.
      if !reset_history
        && prev_by_id.and_then(|map| map.get(message.id.as_str()).copied()) == Some(message)
      {
        let key = ("messages", owner.clone(), message.id.clone());
        if let Some(stamp) = self.old.rows.get(&key).filter(|stamp| stamp.0 == position) {
          if self.next.rows.insert(key, *stamp).is_some() {
            return Err("消息标识重复，已取消保存".into());
          }
          let task_key = ("tasks", owner.clone(), message.id.clone());
          if let Some(task_stamp) = self.old.rows.get(&task_key) {
            self.next.rows.insert(task_key, *task_stamp);
          }
          continue;
        }
      }
      let unchanged = match self.messages {
        MessageWrites::All => false,
        MessageWrites::Only(id) => message.id != id,
        MessageWrites::Unchanged => true,
      };
      if !reset_history && unchanged && position >= start {
        let key = ("messages", owner.clone(), message.id.clone());
        if let Some(stamp) = self.old.rows.get(&key).filter(|stamp| stamp.0 == position) {
          if self.next.rows.insert(key, *stamp).is_some() {
            return Err("消息标识重复，已取消保存".into());
          }
          let task_key = ("tasks", owner.clone(), message.id.clone());
          if let Some(task_stamp) = self.old.rows.get(&task_key) {
            self.next.rows.insert(task_key, *task_stamp);
          }
          continue;
        }
      }
      if let Some(task) = &message.task {
        let mut body = message.clone();
        body.task = None;
        self.put("messages", &owner, &message.id, position, &body)?;
        self.put("tasks", &owner, &message.id, position, task)?;
      } else {
        self.put("messages", &owner, &message.id, position, message)?;
      }
    }
    Ok(())
  }

  fn write(mut self, store: &AccountsStoreFile) -> DbResult<(Index, bool)> {
    let prev = self.prev;
    // Previous messages by owner/id for record-level dirty checks.
    let mut prev_messages: HashMap<String, HashMap<&str, &GroupChatMessage>> = HashMap::new();
    if let Some(prev) = prev {
      for group in &prev.group_chats {
        prev_messages.insert(
          format!("group:{}", group.id),
          group.messages.iter().map(|m| (m.id.as_str(), m)).collect(),
        );
      }
      for chat in &prev.cue_direct_chats {
        let id = chat_id(chat);
        prev_messages.insert(
          direct_owner(&id, chat.active_topic_id.as_deref()),
          chat.messages.iter().map(|m| (m.id.as_str(), m)).collect(),
        );
        for topic in &chat.archived_topics {
          prev_messages.insert(
            direct_owner(&id, Some(&topic.id)),
            topic.messages.iter().map(|m| (m.id.as_str(), m)).collect(),
          );
        }
      }
    }
    let prev_groups: HashMap<&str, &GroupChatRecord> = prev
      .map(|p| p.group_chats.iter().map(|g| (g.id.as_str(), g)).collect())
      .unwrap_or_default();
    let prev_chats: HashMap<String, &CueDirectChatRecord> = prev
      .map(|p| p.cue_direct_chats.iter().map(|c| (chat_id(c), c)).collect())
      .unwrap_or_default();
    let prev_pools: HashMap<&str, &ProxyPool> = prev
      .map(|p| p.proxy_pools.iter().map(|pool| (pool.id.as_str(), pool)).collect())
      .unwrap_or_default();

    self.put_eq("state", "", "settings", 0, &store.settings, prev.map(|p| &p.settings))?;
    let session = (store.version, &store.last_committed, &store.pending_cleanup);
    let prev_session = prev.map(|p| (p.version, &p.last_committed, &p.pending_cleanup));
    self.put_eq("state", "", "session", 1, &session, prev_session.as_ref())?;
    self.put_eq("state", "", "cloud_account", 2, &store.cloud_account, prev.map(|p| &p.cloud_account))?;
    self.put_eq("state", "", "deleted_groups", 3, &store.deleted_group_chats,
      prev.map(|p| &p.deleted_group_chats))?;
    self.put_eq("state", "", "deleted_accounts", 4, &store.deleted_accounts,
      prev.map(|p| &p.deleted_accounts))?;
    self.put_eq("state", "", "prompt_templates_updated_at_ms", 5,
      &store.prompt_templates_updated_at_ms,
      prev.map(|p| &p.prompt_templates_updated_at_ms))?;
    self.collection_eq("accounts", "", &store.accounts,
      prev.map(|p| p.accounts.as_slice()).unwrap_or(&[]),
      |account| account_id(&account.provider_id, &account.uuid))?;
    self.collection_eq("external_agents", "", &store.external_agents,
      prev.map(|p| p.external_agents.as_slice()).unwrap_or(&[]),
      |agent| agent.id.clone())?;
    self.collection_eq("custom_providers", "", &store.custom_providers,
      prev.map(|p| p.custom_providers.as_slice()).unwrap_or(&[]),
      |provider| provider.id.clone())?;
    self.collection_eq("prompt_templates", "", &store.prompt_templates,
      prev.map(|p| p.prompt_templates.as_slice()).unwrap_or(&[]),
      |template| template.id.clone())?;
    self.collection_eq("notes", "", &store.notes,
      prev.map(|p| p.notes.as_slice()).unwrap_or(&[]),
      |note| note.id.clone())?;
    for (position, pool) in store.proxy_pools.iter().enumerate() {
      let mut head = pool.clone();
      head.subscription_nodes.clear();
      let prev_pool = prev_pools.get(pool.id.as_str()).copied();
      let prev_head = prev_pool.map(|p| {
        let mut h = p.clone();
        h.subscription_nodes.clear();
        h
      });
      self.put_eq("proxy_pools", "", &pool.id, position, &head, prev_head.as_ref())?;
      self.collection_eq("proxy_nodes", &pool.id, &pool.subscription_nodes,
        prev_pool.map(|p| p.subscription_nodes.as_slice()).unwrap_or(&[]),
        |node| node.id.clone())?;
    }
    for (position, group) in store.group_chats.iter().enumerate() {
      let head = group_head(group);
      let prev_group = prev_groups.get(group.id.as_str()).copied();
      let prev_head = prev_group.map(group_head);
      self.put_eq("groups", "", &group.id, position, &head, prev_head.as_ref())?;
      self.collection_eq("group_members", &group.id, &group.members,
        prev_group.map(|g| g.members.as_slice()).unwrap_or(&[]),
        |member| account_id(&member.provider_id, &member.uuid))?;
      let owner = format!("group:{}", group.id);
      let prev_msgs = prev_messages.get(&owner);
      let reset_history = group.messages_cleared_at_ms
        > prev_group.map_or(0, |g| g.messages_cleared_at_ms);
      self.messages(owner, &group.messages, GROUP_WINDOW, prev_msgs, reset_history)?;
    }
    for (position, chat) in store.cue_direct_chats.iter().enumerate() {
      let id = chat_id(chat);
      let head = chat_head(chat);
      let prev_chat = prev_chats.get(&id).copied();
      let prev_head = prev_chat.map(chat_head);
      self.put_eq("conversations", "", &id, position, &head, prev_head.as_ref())?;
      let owner = direct_owner(&id, chat.active_topic_id.as_deref());
      let prev_msgs = prev_messages.get(&owner);
      self.messages(owner, &chat.messages, DIRECT_WINDOW, prev_msgs, false)?;
      let prev_topics: HashMap<&str, &DirectChatTopic> = prev_chat
        .map(|c| c.archived_topics.iter().map(|t| (t.id.as_str(), t)).collect())
        .unwrap_or_default();
      for (topic_position, topic) in chat.archived_topics.iter().enumerate() {
        let head = topic_head(topic);
        let prev_topic = prev_topics.get(topic.id.as_str()).copied();
        let prev_head = prev_topic.map(topic_head);
        self.put_eq("topics", &id, &topic.id, topic_position, &head, prev_head.as_ref())?;
        let owner = direct_owner(&id, Some(&topic.id));
        let prev_msgs = prev_messages.get(&owner);
        self.messages(owner, &topic.messages, DIRECT_WINDOW, prev_msgs, false)?;
      }
    }

    // Deletions can only exist if something changed or the key sets differ
    // in size; otherwise next is a subset of old with equal cardinality.
    if self.changed || self.next.starts.len() != self.old.starts.len() {
      for owner in self.old.starts.keys() {
        if !self.next.starts.contains_key(owner) {
          self.changed = true;
          // Explicit child deletes (incl. archived rows) instead of
          // relying on FK cascade, which depends on the connection
          // pragma. Owner-scoped: other conversations keep theirs.
          self.connection.prepare_cached("DELETE FROM tasks WHERE owner=?1")?.execute([owner])?;
          self.connection.prepare_cached("DELETE FROM messages WHERE owner=?1")?.execute([owner])?;
          self.connection.prepare_cached("DELETE FROM threads WHERE owner=?1")?.execute([owner])?;
        }
      }
    }
    if self.changed || self.next.rows.len() != self.old.rows.len() {
      for key @ (table, owner, id) in self.old.rows.keys() {
        if !self.next.rows.contains_key(key) {
          self.changed = true;
          self.connection.prepare_cached(&format!("DELETE FROM {table} WHERE owner=?1 AND id=?2"))?
            .execute(params![owner, id])?;
        }
      }
    }
    self.next.rows.retain(|(table, owner, _), (position, _)| {
      !matches!(*table, "messages" | "tasks") || *position >= self.next.starts[owner]
    });
    Ok((self.next, self.changed))
  }
}

struct Reader<'a> {
  connection: &'a Connection,
  index: Index,
  full: bool,
}

impl Reader<'_> {
  fn collection<T: DeserializeOwned>(&mut self, table: &'static str, owner: &str) -> DbResult<Vec<T>> {
    let mut statement = self.connection.prepare_cached(&format!(
      "SELECT id,position,payload FROM {table} WHERE owner=?1 ORDER BY position"
    ))?;
    let mut rows = statement.query([owner])?;
    let mut items = Vec::new();
    while let Some(row) = rows.next()? {
      let id = row.get(0)?;
      let position = row.get(1)?;
      let payload: String = row.get(2)?;
      self.index.rows.insert((table, owner.to_owned(), id), (position, Sha256::digest(payload.as_bytes()).into()));
      items.push(serde_json::from_str(&payload)?);
    }
    Ok(items)
  }

  fn messages(&mut self, owner: String) -> DbResult<Vec<GroupChatMessage>> {
    let Some(&start) = self.index.starts.get(&owner) else {
      return Ok(Vec::new());
    };
    let mut statement = self.connection.prepare_cached(
      "SELECT m.id,m.position,m.payload,t.payload FROM messages m
       LEFT JOIN tasks t ON m.owner=t.owner AND m.id=t.id
       WHERE m.owner=?1 AND m.position>=?2 ORDER BY m.position"
    )?;
    let first = if self.full { 0 } else { start };
    let mut rows = statement.query(params![&owner, first])?;
    let mut messages = Vec::new();
    while let Some(row) = rows.next()? {
      let id: String = row.get(0)?;
      let position: usize = row.get(1)?;
      let payload: String = row.get(2)?;
      let mut message: GroupChatMessage = serde_json::from_str(&payload)?;
      if message.id != id || position != first + messages.len() {
        return Err("消息标识或顺序不匹配".into());
      }
      if position >= start {
        self.index.rows.insert(("messages", owner.clone(), id.clone()), (position, Sha256::digest(payload.as_bytes()).into()));
      }
      if let Some(task) = row.get::<_, Option<String>>(3)? {
        message.task = Some(serde_json::from_str(&task)?);
        if position >= start {
          self.index.rows.insert(("tasks", owner.clone(), id), (position, Sha256::digest(task.as_bytes()).into()));
        }
      }
      messages.push(message);
    }
    if messages.is_empty() || first + messages.len() <= start {
      return Err("数据库缺少会话消息".into());
    }
    Ok(messages)
  }

  fn load(connection: &Connection, full: bool) -> DbResult<(AccountsStoreFile, Index)> {
    let mut reader = Reader { connection, full, index: Index::default() };
    let mut statement = connection.prepare("SELECT owner,first_live FROM threads")?;
    reader.index.starts = statement.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
      .collect::<rusqlite::Result<_>>()?;
    let mut state: Vec<Value> = reader.collection("state", "")?;
    if state.len() < 2 || state.len() > 6 {
      return Err("数据库缺少应用配置".into());
    }
    let prompt_templates_updated_at_ms: u64 = if state.len() == 6 {
      serde_json::from_value(state.remove(5))?
    } else {
      0
    };
    let deleted_accounts: Vec<DeletedAccountTombstone> = if state.len() == 5 {
      serde_json::from_value(state.remove(4))?
    } else {
      Vec::new()
    };
    let deleted_group_chats: Vec<GroupChatTombstone> = if state.len() == 4 {
      serde_json::from_value(state.remove(3))?
    } else {
      Vec::new()
    };
    let cloud_account: CloudAccountSession = if state.len() == 3 {
      serde_json::from_value(state.remove(2))?
    } else {
      CloudAccountSession::default()
    };
    let (version, last_committed, pending_cleanup) = serde_json::from_value(state.remove(1))?;
    if version != STORE_VERSION {
      return Err("不支持此账号数据版本".into());
    }
    let mut store = AccountsStoreFile {
      version, last_committed, pending_cleanup, settings: serde_json::from_value(state.remove(0))?,
      accounts: reader.collection("accounts", "")?,
      group_chats: reader.collection("groups", "")?,
      deleted_group_chats,
      deleted_accounts,
      cue_direct_chats: reader.collection("conversations", "")?,
      external_agents: reader.collection("external_agents", "")?,
      proxy_pools: reader.collection("proxy_pools", "")?,
      custom_providers: reader.collection("custom_providers", "")?,
      prompt_templates: reader.collection("prompt_templates", "")?,
      prompt_templates_updated_at_ms,
      notes: reader.collection("notes", "")?,
      cloud_account,
    };
    for pool in &mut store.proxy_pools {
      pool.subscription_nodes = reader.collection("proxy_nodes", &pool.id)?;
    }
    for group in &mut store.group_chats {
      group.members = reader.collection("group_members", &group.id)?;
      group.messages = reader.messages(format!("group:{}", group.id))?;
    }
    for chat in &mut store.cue_direct_chats {
      let id = chat_id(chat);
      chat.messages = reader.messages(direct_owner(&id, chat.active_topic_id.as_deref()))?;
      chat.archived_topics = reader.collection("topics", &id)?;
      for topic in &mut chat.archived_topics {
        topic.messages = reader.messages(direct_owner(&id, Some(&topic.id)))?;
      }
    }
    Ok((store, reader.index))
  }
}

fn conversations<'a>(
  groups: &'a mut [GroupChatRecord],
  chats: &'a mut [CueDirectChatRecord],
) -> impl Iterator<Item = (String, &'a mut Vec<GroupChatMessage>, usize)> {
  let groups = groups.iter_mut().map(|group| {
    (format!("group:{}", group.id), &mut group.messages, GROUP_WINDOW)
  });
  let direct = chats.iter_mut().flat_map(|chat| {
    let id = chat_id(chat);
    let active = direct_owner(&id, chat.active_topic_id.as_deref());
    std::iter::once((active, &mut chat.messages, DIRECT_WINDOW))
      .chain(chat.archived_topics.iter_mut().map(move |topic| {
        (direct_owner(&id, Some(&topic.id)), &mut topic.messages, DIRECT_WINDOW)
      }))
  });
  groups.chain(direct)
}

fn trim_cache(store: &mut AccountsStoreFile) {
  for (_, messages, limit) in conversations(&mut store.group_chats, &mut store.cue_direct_chats) {
    let start = cache_start(messages, limit);
    messages.drain(..start);
  }
}

fn prepare_topics(store: &mut AccountsStoreFile) {
  for chat in &mut store.cue_direct_chats {
    if chat.active_topic_id.is_none() && chat.messages.len() > DIRECT_WINDOW {
      chat.active_topic_id = Some(format!("topic-{}", Uuid::new_v4().simple()));
    }
  }
}

fn recover_interrupted(store: &mut AccountsStoreFile) -> bool {
  let mut changed = false;
  let groups = store.group_chats.iter_mut().flat_map(|group| &mut group.messages);
  let direct = store.cue_direct_chats.iter_mut().flat_map(|chat| {
    chat.messages.iter_mut().chain(chat.archived_topics.iter_mut().flat_map(|topic| &mut topic.messages))
  });
  for message in groups.chain(direct) {
    if matches!(message.status, GroupReplyStatus::Queued | GroupReplyStatus::Sending | GroupReplyStatus::Streaming) {
      changed = true;
      if let Some(task) = &mut message.task {
        task.submission_unconfirmed |= message.status == GroupReplyStatus::Streaming;
      }
      if message.task.is_some() || message.content.trim().is_empty() {
        message.status = GroupReplyStatus::Error;
        message.error.get_or_insert_with(|| "上次应用退出时未完成生成".to_string());
      } else {
        message.status = GroupReplyStatus::Done;
      }
    } else if message.status == GroupReplyStatus::WaitingApproval {
      let in_mem_only = message.pending_approval.as_ref().is_none_or(|ap| {
        matches!(ap.provider.as_str(), "desktop" | "webview_input" | "webview_click")
      });
      if in_mem_only {
        changed = true;
        let had_req = message.pending_approval.take().is_some();
        message.status = GroupReplyStatus::Error;
        message.error.get_or_insert_with(|| {
          if had_req {
            "上次应用退出导致待确认操作已中断，请重试".to_string()
          } else {
            "上次授权请求状态不完整".to_string()
          }
        });
      }
    }
  }
  changed
}

impl Database {
  fn filter_history(&self, store: &mut AccountsStoreFile) -> DbResult<()> {
    let mut query = self.connection.prepare_cached(
      "SELECT EXISTS(SELECT 1 FROM messages WHERE owner=?1 AND id=?2 AND position<?3)"
    )?;
    for (owner, messages, _) in conversations(&mut store.group_chats, &mut store.cue_direct_chats) {
      let Some(&start) = self.index.starts.get(&owner).filter(|start| **start > 0) else {
        continue;
      };
      let mut duplicates = HashSet::new();
      for message in messages.iter() {
        if !self.index.rows.contains_key(&("messages", owner.clone(), message.id.clone()))
          && query.query_row(params![owner, &message.id, start], |row| row.get::<_, bool>(0))?
        {
          duplicates.insert(message.id.clone());
        }
      }
      if !duplicates.is_empty() {
        messages.retain(|message| !duplicates.contains(&message.id));
      }
    }
    Ok(())
  }

  fn open(directory: &Path) -> DbResult<(Self, AccountsStoreFile)> {
    fs::create_dir_all(directory)?;
    let path = directory.join("accounts.db");
    let legacy = directory.join("accounts.json");
    let backup = directory.join("accounts.json.bak");
    let mut connection = Connection::open(path)?;
    connection.busy_timeout(std::time::Duration::from_secs(5))?;
    connection.execute_batch("PRAGMA foreign_keys=ON; PRAGMA synchronous=NORMAL;")?;
    let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let version: i64 = transaction.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    let mut migrated = false;
    let (mut store, index) = match version {
      0 => {
        let nonempty: bool = transaction.query_row(
          "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table')", [], |row| row.get(0)
        )?;
        if nonempty || backup.try_exists()? {
          return Err("账号数据库未初始化且存在旧数据，已停止写入".into());
        }
        migrated = legacy.try_exists()?;
        let mut source = if migrated { read_legacy(&legacy)? } else { AccountsStoreFile::default() };
        prepare_topics(&mut source);
        create_schema(&transaction)?;
        let writer = Writer { connection: &transaction, old: &Index::default(), next: Index::default(), messages: MessageWrites::All, prev: None, changed: false, force_owners: HashSet::new() };
        writer.write(&source)?;
        let (copy, index) = Reader::load(&transaction, true)?;
        if copy != source {
          return Err("账号数据导入校验失败".into());
        }
        let check: String = transaction.query_row("PRAGMA quick_check", [], |row| row.get(0))?;
        if check != "ok" {
          return Err("数据库完整性校验失败".into());
        }
        (copy, index)
      }
      SCHEMA => Reader::load(&transaction, false)?,
      _ => return Err("数据库版本不兼容，请使用更新版本的智能组织引擎".into()),
    };
    transaction.commit()?;
    connection.execute_batch("PRAGMA journal_mode=WAL;")?;
    if migrated {
      if let Err(error) = fs::rename(&legacy, &backup) {
        eprintln!("旧数据保留在原路径，备份重命名失败：{error}");
      }
      trim_cache(&mut store);
    }
    let mut database = Self { connection, index, saved: None };
    if recover_interrupted(&mut store) {
      database.save(&mut store, MessageWrites::All)?;
    }
    if database.saved.is_none() {
      database.saved = Some(store.clone());
    }
    Ok((database, store))
  }

  fn save(&mut self, store: &mut AccountsStoreFile, messages: MessageWrites<'_>) -> DbResult<()> {
    prepare_topics(store);
    if matches!(messages, MessageWrites::All) {
      self.filter_history(store)?;
    }
    match self.save_once(store, messages) {
      Ok(()) => Ok(()),
      Err(error) if error.to_string().contains("FOREIGN KEY constraint failed") => {
        // A pre-existing orphan (message rows whose threads row is
        // gone, task rows whose message is gone) must not fail the
        // whole save/merge forever: repair the references and
        // retry once. The failed attempt rolled back, so the store
        // and index are exactly as before it.
        let repair = self.repair_foreign_key_orphans()?;
        eprintln!("[storage] foreign-key repair before retry: {repair}");
        self.save_once(store, messages).map_err(|retry| {
          format!("{retry}（外键自愈后重试仍失败；首次错误：{error}；自愈：{repair}）").into()
        })
      }
      Err(error) => Err(error),
    }
  }

  /// Restore FK references without dropping conversation data:
  /// re-create missing threads rows (index first_live wins, then
  /// the earliest surviving message position) and delete task
  /// rows whose message no longer exists (unreachable orphans).
  /// Returns a summary naming the violating tables.
  fn repair_foreign_key_orphans(&mut self) -> DbResult<String> {
    let violations = |connection: &Connection| -> DbResult<Vec<String>> {
      let mut stmt = connection.prepare("PRAGMA foreign_key_check")?;
      let rows = stmt.query_map([], |row| {
        Ok(format!(
          "{} -> {}",
          row.get::<_, String>(0)?,
          row.get::<_, String>(2)?
        ))
      })?;
      let mut tables: Vec<String> = Vec::new();
      for row in rows {
        let entry = row?;
        if !tables.contains(&entry) {
          tables.push(entry);
        }
      }
      Ok(tables)
    };
    let before = violations(&self.connection)?;
    let transaction = self.connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let mut threads_inserted = 0usize;
    for (owner, start) in &self.index.starts {
      threads_inserted += transaction.execute(
        "INSERT OR IGNORE INTO threads(owner,first_live) VALUES(?1,?2)",
        params![owner, start],
      )?;
    }
    threads_inserted += transaction.execute(
      "INSERT OR IGNORE INTO threads(owner,first_live)
       SELECT owner, MIN(position) FROM messages GROUP BY owner",
      [],
    )?;
    let orphan_tasks_deleted = transaction.execute(
      "DELETE FROM tasks WHERE NOT EXISTS (
         SELECT 1 FROM messages
         WHERE messages.owner = tasks.owner AND messages.id = tasks.id
       )",
      [],
    )?;
    let after = violations(&transaction)?;
    transaction.commit()?;
    Ok(format!(
      "违规表 [{}]，补齐 threads {threads_inserted} 行，隔离孤儿 tasks {orphan_tasks_deleted} 行，修复后违规 [{}]",
      before.join(", "),
      after.join(", ")
    ))
  }

  fn save_once(&mut self, store: &mut AccountsStoreFile, messages: MessageWrites<'_>) -> DbResult<()> {
    let transaction = self.connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let writer = Writer {
      connection: &transaction, old: &self.index, next: Index::default(), messages,
      prev: self.saved.as_ref(), changed: false, force_owners: HashSet::new(),
    };
    let (next, changed) = writer.write(store)?;
    if changed {
      transaction.commit()?;
    } else {
      // Nothing dirty: skip the commit (and its WAL write) entirely.
      transaction.rollback()?;
    }
    self.index = next;
    trim_cache(store);
    self.sync_saved(store);
    Ok(())
  }

  // Refresh the dirty-check baseline after a successful save, re-cloning
  // only the domains that actually changed.
  fn sync_saved(&mut self, store: &AccountsStoreFile) {
    let Some(saved) = &mut self.saved else {
      self.saved = Some(store.clone());
      return;
    };
    if saved.settings != store.settings {
      saved.settings = store.settings.clone();
    }
    if saved.version != store.version
      || saved.last_committed != store.last_committed
      || saved.pending_cleanup != store.pending_cleanup
    {
      saved.version = store.version;
      saved.last_committed = store.last_committed.clone();
      saved.pending_cleanup = store.pending_cleanup.clone();
    }
    if saved.cloud_account != store.cloud_account {
      saved.cloud_account = store.cloud_account.clone();
    }
    if saved.accounts != store.accounts {
      saved.accounts = store.accounts.clone();
    }
    if saved.external_agents != store.external_agents {
      saved.external_agents = store.external_agents.clone();
    }
    if saved.custom_providers != store.custom_providers {
      saved.custom_providers = store.custom_providers.clone();
    }
    if saved.prompt_templates != store.prompt_templates {
      saved.prompt_templates = store.prompt_templates.clone();
    }
    if saved.prompt_templates_updated_at_ms != store.prompt_templates_updated_at_ms {
      saved.prompt_templates_updated_at_ms = store.prompt_templates_updated_at_ms;
    }
    if saved.notes != store.notes {
      saved.notes = store.notes.clone();
    }
    if saved.deleted_group_chats != store.deleted_group_chats {
      saved.deleted_group_chats = store.deleted_group_chats.clone();
    }
    if saved.deleted_accounts != store.deleted_accounts {
      saved.deleted_accounts = store.deleted_accounts.clone();
    }
    if saved.proxy_pools != store.proxy_pools {
      saved.proxy_pools = store.proxy_pools.clone();
    }
    if saved.group_chats != store.group_chats {
      // Replace only the groups that changed (messages included); unchanged
      // groups are moved, not cloned.
      let mut old_by_id: HashMap<String, GroupChatRecord> = std::mem::take(&mut saved.group_chats)
        .into_iter().map(|g| (g.id.clone(), g)).collect();
      saved.group_chats = store.group_chats.iter().map(|group| {
        match old_by_id.remove(&group.id) {
          Some(old) if &old == group => old,
          _ => group.clone(),
        }
      }).collect();
    }
    if saved.cue_direct_chats != store.cue_direct_chats {
      let mut old_by_id: HashMap<String, CueDirectChatRecord> =
        std::mem::take(&mut saved.cue_direct_chats)
          .into_iter().map(|c| (chat_id(&c), c)).collect();
      saved.cue_direct_chats = store.cue_direct_chats.iter().map(|chat| {
        match old_by_id.remove(&chat_id(chat)) {
          Some(old) if &old == chat => old,
          _ => chat.clone(),
        }
      }).collect();
    }
  }
}

impl AccountStorage {
  pub(super) fn open(legacy: &Path) -> (Self, AccountsStoreFile, Option<String>) {
    let directory = legacy.parent().unwrap_or_else(|| Path::new("."));
    match Database::open(directory) {
      Ok((database, store)) => (
        Self { database: Some(Mutex::new(database)), legacy: None, error: None }, store, None
      ),
      Err(error) => {
        let database = directory.join("accounts.db");
        let uninitialized = match database.try_exists() {
          Ok(false) => true,
          Ok(true) => Connection::open_with_flags(&database, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .and_then(|connection| connection.query_row(
              "SELECT (SELECT user_version FROM pragma_user_version)=0 AND NOT EXISTS(SELECT 1 FROM sqlite_master)",
              [], |row| row.get::<_, bool>(0)
            )).unwrap_or(false),
          Err(_) => false,
        };
        if uninitialized && matches!(directory.join("accounts.json.bak").try_exists(), Ok(false)) {
          if let Ok(mut store) = read_legacy(legacy) {
            recover_interrupted(&mut store);
            return (
              Self { database: None, legacy: Some(legacy.to_path_buf()), error: None }, store,
              Some(format!("数据迁移未完成，暂用原存储，下次启动自动重试：{error}")),
            );
          }
        }
        let notice = format!("无法加载本地账号数据，已停止写入并保留原文件：{error}");
        (
          Self { database: None, legacy: None, error: Some(notice.clone()) },
          AccountsStoreFile::default(), Some(notice),
        )
      }
    }
  }

  pub fn error(&self) -> Option<&str> {
    self.error.as_deref()
  }

  pub fn history_starts(&self) -> HashMap<String, usize> {
    let Some(database) = self.database.as_ref().and_then(|database| database.lock().ok()) else {
      return HashMap::new();
    };
    database.index.starts.iter().filter(|(_, start)| **start > 0)
      .map(|(key, start)| (key.clone(), *start)).collect()
  }

  pub fn include_history(
    &self, groups: &mut [GroupChatRecord], chats: &mut [CueDirectChatRecord],
  ) -> Result<(), String> {
    let Some(database) = &self.database else {
      return Ok(());
    };
    let database = database.lock().map_err(|_| "数据库状态异常")?;
    for (owner, messages, _) in conversations(groups, chats) {
      let start = database.index.starts.get(&owner).copied().unwrap_or_default();
      if start == 0 {
        continue;
      }
      let mut history = Self::read_history(&database.connection, &owner, start, start)?;
      history.append(messages);
      *messages = history;
    }
    Ok(())
  }

  pub fn find_sync_blob_sha256(&self, safe_name: &str) -> Option<String> {
    let database = self.database.as_ref()?.lock().ok()?;
    let mut statement = database
      .connection
      .prepare_cached("SELECT payload FROM messages WHERE instr(payload, ?1) > 0")
      .ok()?;
    let mut rows = statement.query([safe_name]).ok()?;
    while let Ok(Some(row)) = rows.next() {
      let Ok(payload) = row.get::<_, String>(0) else {
        continue;
      };
      let Ok(message) = serde_json::from_str::<GroupChatMessage>(&payload) else {
        continue;
      };
      if let Some(sha) = message.media.into_iter().find_map(|m| {
        if m.local_path.as_deref().map(str::trim) == Some(safe_name) {
          m.sync_blob_sha256
        } else {
          None
        }
      }) {
        return Some(sha);
      }
    }
    None
  }

  pub fn history(directory: &Path, owner: &str, before: usize) -> Result<Vec<GroupChatMessage>, String> {
    let mut connection = Connection::open_with_flags(
      directory.join("accounts.db"), rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY
    ).map_err(|error| error.to_string())?;
    connection
      .busy_timeout(std::time::Duration::from_secs(5))
      .map_err(|error| error.to_string())?;
    let transaction = connection.transaction().map_err(|error| error.to_string())?;
    let start: usize = transaction.query_row(
      "SELECT COALESCE((SELECT first_live FROM threads WHERE owner=?1), 0)", [owner], |row| row.get(0)
    ).map_err(|error| error.to_string())?;
    if before == 0 || before > start {
      return Err("当前会话已变更，请重新加载".into());
    }
    Self::read_history(&transaction, owner, before, 40)
  }

  fn read_history(
    connection: &Connection, owner: &str, before: usize, limit: usize,
  ) -> Result<Vec<GroupChatMessage>, String> {
    let mut statement = connection.prepare_cached(
      "SELECT m.payload,t.payload FROM messages m
       LEFT JOIN tasks t ON m.owner=t.owner AND m.id=t.id
       WHERE m.owner=?1 AND m.position<?2 ORDER BY m.position DESC LIMIT ?3"
    ).map_err(|error| error.to_string())?;
    let rows = statement.query_map(params![owner, before, limit], |row| {
      Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?))
    })
      .map_err(|error| error.to_string())?;
    let mut messages = Vec::new();
    for row in rows {
      let (payload, task) = row.map_err(|error| error.to_string())?;
      let mut message: GroupChatMessage = serde_json::from_str(&payload).map_err(|error| error.to_string())?;
      message.task = task.as_deref().map(serde_json::from_str).transpose().map_err(|error| error.to_string())?;
      messages.push(message);
    }
    if messages.len() != limit.min(before) {
      return Err("历史消息读取不完整".to_string());
    }
    messages.reverse();
    Ok(messages)
  }

  pub fn save(&mut self, store: &mut AccountsStoreFile, messages: MessageWrites<'_>) -> Result<(), String> {
    if let Some(database) = &mut self.database {
      return database.get_mut().map_err(|_| "数据库状态异常".to_string())?
        .save(store, messages).map_err(|error| format!("保存本地数据失败：{error}"));
    }
    if let Some(legacy) = &self.legacy {
      return save_store_atomic(legacy, store);
    }
    Err(self.error.clone().unwrap_or_else(|| "本地存储不可用".to_string()))
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  struct TempDir(PathBuf);

  impl TempDir {
    fn new(prefix: &str) -> Self {
      let path = std::env::temp_dir().join(format!("diehao-db-{prefix}-{}", Uuid::new_v4().simple()));
      fs::create_dir_all(&path).unwrap();
      Self(path)
    }
  }

  impl Drop for TempDir {
    fn drop(&mut self) {
      let _ = fs::remove_dir_all(&self.0);
    }
  }

  fn make_msg(id: &str, role: &str, content: &str, status: GroupReplyStatus) -> GroupChatMessage {
    GroupChatMessage {
      id: id.to_string(),
      role: role.to_string(),
      sender: None,
      sender_name: if role == "user" { "我".to_string() } else { "AI".to_string() },
      content: content.to_string(),
      created_at_ms: 1_700_000_000_000,
      status,
      targets: Vec::new(),
      error: None,
      stage_label: None,
      hop_depth: 0,
      auto_routed_channel: None,
      media: Vec::new(),
      pending_approval: None,
      remote_id: None,
      remote_ids: Vec::new(),
      note_actions: Vec::new(),
      reply_to_id: None,
      task: None,
      extra: Default::default(),
    }
  }

  fn make_group(id: &str, messages: Vec<GroupChatMessage>) -> GroupChatRecord {
    GroupChatRecord {
      id: id.to_string(),
      name: "Test Group".to_string(),
      members: Vec::new(),
      created_at_ms: 1_700_000_000_000,
      messages,
      shared_context: String::new(),
      shared_skills: Vec::new(),
      member_roles: Vec::new(),
      workflow_mode: GroupWorkflowMode::Parallel,
      max_relay_hops: 2,
      commander: None,
      thread_bindings: Vec::new(),
      cross_member_context: true,
      allow_relay_return: true,
      max_revisits_per_member: 3,
      task_cards: Vec::new(),
      relay_templates: Vec::new(),
      automation: Default::default(),
      metadata_updated_at_ms: 0,
      messages_cleared_at_ms: 0,
      extra: Default::default(),
    }
  }

  #[test]
  fn legacy_json_migrates_to_sqlite_and_creates_backup() {
    let dir = TempDir::new("migrate");
    let legacy = dir.0.join("accounts.json");
    let mut initial = AccountsStoreFile::default();
    initial.group_chats.push(make_group(
      "g1",
      vec![
        make_msg("m1", "user", "hello", GroupReplyStatus::Done),
        make_msg("m2", "assistant", "world", GroupReplyStatus::Done),
      ],
    ));
    save_store_atomic(&legacy, &initial).unwrap();

    let (storage, store, notice) = AccountStorage::open(&legacy);
    assert!(notice.is_none());
    assert!(storage.error().is_none());
    assert!(dir.0.join("accounts.db").exists());
    assert!(dir.0.join("accounts.json.bak").exists());
    assert!(!legacy.exists());
    assert_eq!(store.group_chats.len(), 1);
    assert_eq!(store.group_chats[0].messages.len(), 2);

    drop(storage);
    let (reopened, restored, notice2) = AccountStorage::open(&legacy);
    assert!(notice2.is_none());
    assert!(reopened.error().is_none());
    assert_eq!(restored, store);
  }

  #[test]
  fn sliding_window_history_pagination_and_include_history() {
    let dir = TempDir::new("window");
    let legacy = dir.0.join("accounts.json");
    let (mut storage, mut store, notice) = AccountStorage::open(&legacy);
    assert!(notice.is_none());

    let msgs: Vec<GroupChatMessage> = (0..135)
      .map(|i| make_msg(&format!("m{i}"), "user", &format!("msg-{i}"), GroupReplyStatus::Done))
      .collect();
    store.group_chats.push(make_group("g1", msgs));
    storage.save(&mut store, MessageWrites::All).unwrap();

    assert_eq!(store.group_chats[0].messages.len(), GROUP_WINDOW);
    assert_eq!(store.group_chats[0].messages[0].id, "m15");
    assert_eq!(storage.history_starts().get("group:g1").copied(), Some(15));

    let page = AccountStorage::history(&dir.0, "group:g1", 15).unwrap();
    assert_eq!(page.len(), 15);
    assert_eq!(page[0].id, "m0");
    assert_eq!(page[14].id, "m14");

    let mut groups_copy = store.group_chats.clone();
    let mut chats_copy = store.cue_direct_chats.clone();
    storage.include_history(&mut groups_copy, &mut chats_copy).unwrap();
    assert_eq!(groups_copy[0].messages.len(), 135);
    assert_eq!(groups_copy[0].messages[0].id, "m0");
    assert_eq!(groups_copy[0].messages[134].id, "m134");
  }

  #[test]
  fn filter_history_deduplicates_already_archived_messages_on_sync() {
    let dir = TempDir::new("dedup");
    let legacy = dir.0.join("accounts.json");
    let (mut storage, mut store, _) = AccountStorage::open(&legacy);

    let msgs: Vec<GroupChatMessage> = (0..130)
      .map(|i| make_msg(&format!("m{i}"), "user", &format!("msg-{i}"), GroupReplyStatus::Done))
      .collect();
    store.group_chats.push(make_group("g1", msgs));
    storage.save(&mut store, MessageWrites::All).unwrap();
    assert_eq!(storage.history_starts().get("group:g1").copied(), Some(10));

    store.group_chats[0]
      .messages
      .insert(0, make_msg("m2", "user", "msg-2", GroupReplyStatus::Done));
    store.group_chats[0]
      .messages
      .push(make_msg("m130", "user", "msg-130", GroupReplyStatus::Done));
    storage.save(&mut store, MessageWrites::All).unwrap();

    assert_eq!(storage.history_starts().get("group:g1").copied(), Some(11));
    assert_eq!(store.group_chats[0].messages.len(), GROUP_WINDOW);
    assert_eq!(store.group_chats[0].messages.last().unwrap().id, "m130");
  }

  #[test]
  fn interrupted_streaming_task_recovers_and_pins_cache_window() {
    let dir = TempDir::new("recover");
    let legacy = dir.0.join("accounts.json");
    let (mut storage, mut store, _) = AccountStorage::open(&legacy);

    let mut msgs: Vec<GroupChatMessage> = (0..130)
      .map(|i| make_msg(&format!("m{i}"), "user", &format!("msg-{i}"), GroupReplyStatus::Done))
      .collect();
    let mut streaming = make_msg("m6", "assistant", "partial", GroupReplyStatus::Streaming);
    streaming.task = Some(Box::new(GroupReplyTask::new("m5", "prompt", GroupTaskKind::CommanderPlan)));
    msgs[6] = streaming;

    store.group_chats.push(make_group("g1", msgs));
    storage.save(&mut store, MessageWrites::All).unwrap();
    drop(storage);

    let (reopened, restored, notice) = AccountStorage::open(&legacy);
    assert!(notice.is_none());
    assert_eq!(reopened.history_starts().get("group:g1").copied(), Some(5));
    let recovered = restored.group_chats[0]
      .messages
      .iter()
      .find(|m| m.id == "m6")
      .expect("streaming task should remain in live window");
    assert_eq!(recovered.status, GroupReplyStatus::Error);
    assert!(recovered.task.as_ref().unwrap().submission_unconfirmed);
  }

  #[test]
  fn find_sync_blob_sha256_locates_media_in_cold_history() {
    let dir = TempDir::new("cold-media");
    let legacy = dir.0.join("accounts.json");
    let (mut storage, mut store, _) = AccountStorage::open(&legacy);

    let mut msgs: Vec<GroupChatMessage> = (0..130)
      .map(|i| make_msg(&format!("m{i}"), "user", &format!("msg-{i}"), GroupReplyStatus::Done))
      .collect();
    msgs[0].media.push(GroupMediaAttachment {
      kind: "image".to_string(),
      url: "https://example.invalid/a.png".to_string(),
      mime_type: Some("image/png".to_string()),
      name: Some("a.png".to_string()),
      local_path: Some("cold_shot_1.png".to_string()),
      text_preview: None,
      size_bytes: Some(1024),
      sync_blob_sha256: Some("deadbeef1234".to_string()),
    });
    store.group_chats.push(make_group("g1", msgs));
    storage.save(&mut store, MessageWrites::All).unwrap();

    assert!(store.group_chats[0].messages.iter().all(|m| m.id != "m0"));
    assert_eq!(
      storage.find_sync_blob_sha256("cold_shot_1.png").as_deref(),
      Some("deadbeef1234")
    );
    assert!(storage.find_sync_blob_sha256("missing.png").is_none());
  }

  #[test]
  fn dirty_record_skip_preserves_changes_deletes_and_reorder() {
    let dir = TempDir::new("dirty");
    let legacy = dir.0.join("accounts.json");
    let (mut storage, mut store, _) = AccountStorage::open(&legacy);
    store.group_chats.push(make_group(
      "g1",
      vec![
        make_msg("m1", "user", "hello", GroupReplyStatus::Done),
        make_msg("m2", "assistant", "world", GroupReplyStatus::Done),
      ],
    ));
    store.group_chats.push(make_group("g2", vec![
      make_msg("m3", "user", "other", GroupReplyStatus::Done),
    ]));
    store.notes.push(NoteRecord {
      id: "n1".into(), title: "t".into(), content: "body".into(),
      tags: Vec::new(), pinned: false, source_label: None,
      created_at_ms: 1, updated_at_ms: 1,
    });
    storage.save(&mut store, MessageWrites::All).unwrap();
    // No-change save (dirty-skip + no-commit path) must be a no-op.
    storage.save(&mut store, MessageWrites::All).unwrap();
    // Change one message + one note, delete a group, reorder groups.
    store.group_chats[0].messages[1].content = "changed".into();
    store.notes[0].content = "edited".into();
    store.group_chats.remove(1);
    storage.save(&mut store, MessageWrites::All).unwrap();
    drop(storage);

    let (reopened, restored, notice) = AccountStorage::open(&legacy);
    assert!(notice.is_none());
    assert!(reopened.error().is_none());
    assert_eq!(restored.group_chats.len(), 1);
    assert_eq!(restored.group_chats[0].messages[1].content, "changed");
    assert_eq!(restored.notes[0].content, "edited");
  }


  fn raw_count(dir: &Path, sql: &str, owner: &str) -> i64 {
    let connection = Connection::open(dir.join("accounts.db")).unwrap();
    connection.query_row(sql, [owner], |row| row.get(0)).unwrap()
  }

  #[test]
  fn clear_watermark_purges_archived_rows_beyond_window() {
    let dir = TempDir::new("clear-archive");
    let legacy = dir.0.join("accounts.json");
    let (mut storage, mut store, _) = AccountStorage::open(&legacy);
    let msgs: Vec<GroupChatMessage> = (0..135)
      .map(|i| {
        let mut m = make_msg(&format!("m{i}"), "user", "x", GroupReplyStatus::Done);
        m.created_at_ms = 1_000 + i as u64;
        m
      })
      .collect();
    store.group_chats.push(make_group("g1", msgs));
    store.group_chats.push(make_group(
      "g2",
      (0..5)
        .map(|i| make_msg(&format!("o{i}"), "user", "y", GroupReplyStatus::Done))
        .collect(),
    ));
    storage.save(&mut store, MessageWrites::All).unwrap();
    assert_eq!(storage.history_starts().get("group:g1").copied(), Some(15));

    // Incoming clear watermark prunes all but the last 3 live
    // messages; the 15 archived rows must be purged too, and the
    // other group must keep every row.
    let watermark = 1_000 + 131;
    store.group_chats[0].messages_cleared_at_ms = watermark;
    store.group_chats[0]
      .messages
      .retain(|m| m.created_at_ms > watermark);
    assert_eq!(store.group_chats[0].messages.len(), 3);
    storage.save(&mut store, MessageWrites::All).unwrap();
    assert_eq!(
      raw_count(&dir.0, "SELECT COUNT(*) FROM messages WHERE owner=?1", "group:g1"),
      3
    );
    assert_eq!(
      raw_count(&dir.0, "SELECT COUNT(*) FROM messages WHERE owner=?1", "group:g2"),
      5
    );
    assert!(!storage.history_starts().contains_key("group:g1"));

    drop(storage);
    let (reopened, restored, _) = AccountStorage::open(&legacy);
    assert_eq!(restored.group_chats[0].messages.len(), 3);
    assert_eq!(restored.group_chats[0].messages[0].id, "m132");
    assert_eq!(restored.group_chats[0].messages_cleared_at_ms, watermark);
    assert_eq!(restored.group_chats[1].messages.len(), 5);
    // include_history must not resurrect the archived window.
    let mut groups_copy = restored.group_chats.clone();
    let mut chats_copy = restored.cue_direct_chats.clone();
    reopened.include_history(&mut groups_copy, &mut chats_copy).unwrap();
    assert_eq!(groups_copy[0].messages.len(), 3);
  }

  #[test]
  fn clear_to_empty_purges_all_rows_including_archive() {
    let dir = TempDir::new("clear-empty");
    let legacy = dir.0.join("accounts.json");
    let (mut storage, mut store, _) = AccountStorage::open(&legacy);
    let msgs: Vec<GroupChatMessage> = (0..135)
      .map(|i| {
        let mut m = make_msg(&format!("m{i}"), "user", "x", GroupReplyStatus::Done);
        m.created_at_ms = 1_000 + i as u64;
        m
      })
      .collect();
    store.group_chats.push(make_group("g1", msgs));
    storage.save(&mut store, MessageWrites::All).unwrap();
    assert_eq!(storage.history_starts().get("group:g1").copied(), Some(15));

    store.group_chats[0].messages.clear();
    store.group_chats[0].messages_cleared_at_ms = 2_000;
    storage.save(&mut store, MessageWrites::Unchanged).unwrap();
    assert_eq!(
      raw_count(&dir.0, "SELECT COUNT(*) FROM messages WHERE owner=?1", "group:g1"),
      0
    );
    assert_eq!(
      raw_count(&dir.0, "SELECT COUNT(*) FROM tasks WHERE owner=?1", "group:g1"),
      0
    );
    assert_eq!(
      raw_count(&dir.0, "SELECT COUNT(*) FROM threads WHERE owner=?1", "group:g1"),
      0
    );

    // A post-clear message starts a fresh thread at position 0.
    let mut fresh = make_msg("fresh", "user", "hi", GroupReplyStatus::Done);
    fresh.created_at_ms = 2_001;
    store.group_chats[0].messages.push(fresh);
    storage.save(&mut store, MessageWrites::All).unwrap();
    drop(storage);
    let (_reopened, restored, _) = AccountStorage::open(&legacy);
    assert_eq!(restored.group_chats[0].messages.len(), 1);
    assert_eq!(restored.group_chats[0].messages[0].id, "fresh");
    assert_eq!(restored.group_chats[0].messages_cleared_at_ms, 2_000);
  }


  #[test]
  fn clear_watermark_small_group_survivors_keep_thread_row() {
    // Regression: a group inside the live window has start 0 both
    // before and after a clear. The reset purge deletes the
    // threads row; without re-inserting it, surviving post-clear
    // messages fail messages.owner -> threads FK and the whole
    // save (bundle merge included) rolls back on every retry.
    let dir = TempDir::new("clear-small");
    let legacy = dir.0.join("accounts.json");
    let (mut storage, mut store, _) = AccountStorage::open(&legacy);
    let msgs: Vec<GroupChatMessage> = (0..5)
      .map(|i| {
        let mut m = make_msg(&format!("m{i}"), "assistant", "x", GroupReplyStatus::Done);
        m.created_at_ms = 1_000 + i as u64;
        m
      })
      .collect();
    store.group_chats.push(make_group("g1", msgs));
    storage.save(&mut store, MessageWrites::All).unwrap();

    // Clear watermark arrives (e.g. via bundle merge) with two
    // post-clear survivors, one carrying a task row.
    let watermark = 1_002;
    store.group_chats[0].messages_cleared_at_ms = watermark;
    store.group_chats[0]
      .messages
      .retain(|m| m.created_at_ms > watermark);
    assert_eq!(store.group_chats[0].messages.len(), 2);
    store.group_chats[0].messages[1].task =
      Some(Box::new(GroupReplyTask::new("m3", "prompt", GroupTaskKind::CommanderPlan)));
    storage.save(&mut store, MessageWrites::All).unwrap();
    assert_eq!(
      raw_count(&dir.0, "SELECT COUNT(*) FROM threads WHERE owner=?1", "group:g1"),
      1
    );
    assert_eq!(
      raw_count(&dir.0, "SELECT COUNT(*) FROM messages WHERE owner=?1", "group:g1"),
      2
    );
    assert_eq!(
      raw_count(&dir.0, "SELECT COUNT(*) FROM tasks WHERE owner=?1", "group:g1"),
      1
    );

    // And the next ordinary save keeps working (no poisoned retry).
    let mut fresh = make_msg("fresh", "user", "hi", GroupReplyStatus::Done);
    fresh.created_at_ms = 2_001;
    store.group_chats[0].messages.push(fresh);
    storage.save(&mut store, MessageWrites::All).unwrap();
    drop(storage);
    let (_reopened, restored, _) = AccountStorage::open(&legacy);
    assert_eq!(restored.group_chats[0].messages.len(), 3);
    assert_eq!(restored.group_chats[0].messages_cleared_at_ms, watermark);
  }

  #[test]
  fn foreign_key_orphans_repair_and_retry_save() {
    // Pre-existing orphans (threads row gone under live messages,
    // a task row with no message) must not fail every save: the
    // save repairs references and retries once.
    let dir = TempDir::new("fk-orphan");
    let legacy = dir.0.join("accounts.json");
    let (mut storage, mut store, _) = AccountStorage::open(&legacy);
    store.group_chats.push(make_group(
      "g1",
      vec![
        make_msg("m1", "user", "hello", GroupReplyStatus::Done),
        make_msg("m2", "assistant", "world", GroupReplyStatus::Done),
      ],
    ));
    storage.save(&mut store, MessageWrites::All).unwrap();

    {
      let raw = Connection::open(dir.0.join("accounts.db")).unwrap();
      raw.execute_batch("PRAGMA foreign_keys=OFF").unwrap();
      raw.execute("DELETE FROM threads WHERE owner='group:g1'", []).unwrap();
      raw.execute(
        "INSERT INTO tasks(owner,id,payload) VALUES('group:g1','ghost','{}')",
        [],
      ).unwrap();
    }

    let mut fresh = make_msg("m3", "user", "again", GroupReplyStatus::Done);
    fresh.created_at_ms = 1_700_000_000_001;
    store.group_chats[0].messages.push(fresh);
    storage.save(&mut store, MessageWrites::All).unwrap();
    assert_eq!(
      raw_count(&dir.0, "SELECT COUNT(*) FROM threads WHERE owner=?1", "group:g1"),
      1
    );
    assert_eq!(
      raw_count(&dir.0, "SELECT COUNT(*) FROM messages WHERE owner=?1", "group:g1"),
      3
    );
    // Orphan task isolated, no ghost row left.
    assert_eq!(
      raw_count(&dir.0, "SELECT COUNT(*) FROM tasks WHERE owner=?1", "group:g1"),
      0
    );
    drop(storage);
    let (_reopened, restored, _) = AccountStorage::open(&legacy);
    assert_eq!(restored.group_chats[0].messages.len(), 3);
  }

  #[test]
  fn corrupt_database_stops_writes_and_reports_error() {
    let dir = TempDir::new("corrupt");
    let legacy = dir.0.join("accounts.json");
    fs::write(dir.0.join("accounts.db"), b"not-a-sqlite-file").unwrap();
    fs::write(dir.0.join("accounts.json.bak"), b"{}").unwrap();

    let (mut storage, mut store, notice) = AccountStorage::open(&legacy);
    assert!(notice.is_some());
    assert!(storage.error().is_some());
    assert!(storage.save(&mut store, MessageWrites::All).is_err());
  }
}
