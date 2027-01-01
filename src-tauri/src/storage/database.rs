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
  // Rows whose payload failed to parse on load, keyed like `rows`
  // with their DB position. They stay in the database untouched:
  // the writer never overwrites or sweep-deletes them and reserves
  // their positions so surviving records keep their original order.
  // Carried across saves in-process and re-derived on every open,
  // so a quarantined row is retained until it is repaired by hand
  // or its whole conversation is deliberately cleared/deleted.
  quarantined: HashMap<Key, usize>,
  // Thread owners that could not be consumed on load (parent record
  // quarantined, or a thread row with no message rows): the owner
  // sweep must not delete their messages/tasks/threads rows.
  quarantined_owners: HashSet<String>,
  // Owners whose threads.first_live was repaired on load and must
  // be rewritten on the next save even if the value now matches.
  dirty_starts: HashSet<String>,
}

/// Records isolated on load because their payload was corrupt.
/// Surfaced to the user as a startup notice with the count; the
/// rows themselves are retained in the database (see
/// `Index::quarantined`).
#[derive(Default, Clone)]
pub struct QuarantineReport {
  pub count: usize,
  pub details: Vec<String>,
}

impl QuarantineReport {
  fn push(&mut self, detail: String) {
    self.count += 1;
    self.details.push(detail);
  }
}

/// Duplicate records removed before a save. `conflicts` counts the
/// removals where the duplicate's content differed from the kept
/// record (never dropped silently: each one is logged with the
/// table, id and the basis for keeping the winner).
#[derive(Default, Clone)]
pub struct DedupReport {
  pub removed: usize,
  pub conflicts: usize,
  pub details: Vec<String>,
}

impl DedupReport {
  fn record(&mut self, table: &str, id: &str, identical: bool, basis: &str) {
    self.removed += 1;
    if !identical {
      self.conflicts += 1;
    }
    let detail = format!(
      "{table} id={id} 重复记录已去重（{}，{basis}）",
      if identical { "内容相同" } else { "内容冲突" }
    );
    eprintln!("保存前去重：{detail}");
    self.details.push(detail);
  }
}

struct Database {
  connection: Connection,
  index: Index,
  quarantine: QuarantineReport,
  last_dedup: DedupReport,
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

fn cache_start(messages: &[impl std::borrow::Borrow<GroupChatMessage>], limit: usize) -> usize {
  let mut start = messages.len().saturating_sub(limit);
  if start == 0 {
    return 0;
  }
  for (position, message) in messages.iter().enumerate() {
    let message = message.borrow();
    if matches!(message.status, GroupReplyStatus::Queued | GroupReplyStatus::Sending
      | GroupReplyStatus::Streaming | GroupReplyStatus::WaitingApproval)
      || message.task.as_ref().is_some_and(|task| task.submission_unconfirmed)
    {
      let parent = message.task.as_ref().and_then(|task| {
        messages[..position].iter().position(|item| item.borrow().id == task.user_msg_id)
      }).or_else(|| messages[..position].iter().rposition(|item| item.borrow().role == "user"));
      start = start.min(parent.unwrap_or(position));
    }
  }
  start
}

fn payload_of<T: Serialize>(record: &T) -> String {
  serde_json::to_string(record).unwrap_or_default()
}

/// Deterministic duplicate removal for one collection, run before
/// writing so a repeated key can never cancel the whole save
/// transaction. The winner is the record with the higher score
/// (callers encode "newer, then more complete"); ties keep the
/// first occurrence, so the result depends only on the input.
/// `merge` folds the loser's unique content into the winner where
/// the record type supports it (group/chat/topic messages, pool
/// nodes); every removal is counted and logged, conflicts included.
/// The fast path is a key scan only: no serialization happens
/// unless a duplicate actually exists.
fn dedupe_by<T, S: Ord>(
  items: &mut Vec<T>, table: &str, report: &mut DedupReport,
  key: impl Fn(&T) -> String, score: impl Fn(&T) -> S,
  mut merge: impl FnMut(&mut T, T, &mut DedupReport),
) where
  T: Serialize,
{
  let mut seen: HashSet<String> = HashSet::with_capacity(items.len());
  if items.iter().all(|item| seen.insert(key(item))) {
    return;
  }
  let mut index_by_key: HashMap<String, usize> = HashMap::with_capacity(items.len());
  let mut out: Vec<T> = Vec::with_capacity(items.len());
  for item in items.drain(..) {
    let item_key = key(&item);
    let Some(&winner_index) = index_by_key.get(&item_key) else {
      index_by_key.insert(item_key, out.len());
      out.push(item);
      continue;
    };
    let identical = payload_of(&out[winner_index]) == payload_of(&item);
    if score(&item) > score(&out[winner_index]) {
      let loser = std::mem::replace(&mut out[winner_index], item);
      merge(&mut out[winner_index], loser, report);
      report.record(table, &item_key, identical, "保留较新/较完整的一条");
    } else {
      merge(&mut out[winner_index], item, report);
      report.record(table, &item_key, identical, "保留先出现且不旧于重复项的一条");
    }
  }
  *items = out;
}

fn message_score(message: &GroupChatMessage) -> (u8, usize, bool, usize, u64) {
  // A finished reply beats an in-flight placeholder even when the
  // placeholder already carries more streamed text; within the
  // same status the longer body is the more complete copy.
  let status_rank = match message.status {
    GroupReplyStatus::Done => 3,
    GroupReplyStatus::Error | GroupReplyStatus::NeedsAuth => 2,
    GroupReplyStatus::WaitingApproval => 1,
    GroupReplyStatus::Queued | GroupReplyStatus::Sending | GroupReplyStatus::Streaming => 0,
  };
  (
    status_rank,
    message.content.trim().len(),
    message.task.is_some(),
    message.media.len() + message.remote_ids.len(),
    message.created_at_ms,
  )
}

fn dedupe_messages(messages: &mut Vec<GroupChatMessage>, report: &mut DedupReport) {
  dedupe_by(messages, "messages", report, |m| m.id.clone(), message_score, |winner, loser, _| {
    if winner.task.is_none() {
      winner.task = loser.task;
    }
    for id in &loser.remote_ids {
      if !winner.remote_ids.contains(id) {
        winner.remote_ids.push(id.clone());
      }
    }
    if let Some(remote_id) = &loser.remote_id {
      if winner.remote_id.is_none() {
        winner.remote_id = Some(remote_id.clone());
      }
    }
    for media in loser.media {
      if !winner.media.iter().any(|m| m.url == media.url && m.local_path == media.local_path) {
        winner.media.push(media);
      }
    }
  });
}

/// Remove every duplicate key in the store before writing. Runs on
/// each save; with no duplicates it is only key scans, comparable
/// to the writer's own index work.
fn dedupe_store(store: &mut AccountsStoreFile) -> DedupReport {
  let mut report = DedupReport::default();
  dedupe_by(&mut store.accounts, "accounts", &mut report,
    |a| account_id(&a.provider_id, &a.uuid),
    // Newer incarnation first (recreated account), then the
    // freshest update stamp, then completeness. created_at_ms
    // must not be max()ed into the update stamps: it would
    // dominate and hide real auth/profile freshness differences.
    |a| (
      a.created_at_ms,
      a.auth_updated_at_ms.max(a.profile_updated_at_ms).max(a.mode_updated_at_ms)
        .max(a.cue_agents_updated_at_ms).max(a.last_session_verified_at_ms),
      payload_of(a).len(),
    ),
    |winner, loser, _| {
      // Fill-empty only: identity/auth fields always come from the
      // winner, but a newer sparse copy must not erase profile
      // data the older copy still carries.
      if winner.alias.is_empty() { winner.alias = loser.alias; }
      if winner.avatar_url.is_none() { winner.avatar_url = loser.avatar_url; }
      if winner.custom_avatar_url.is_none() {
        winner.custom_avatar_url = loser.custom_avatar_url;
      }
      if winner.proxy_url.is_none() { winner.proxy_url = loser.proxy_url; }
      if winner.proxy_pool_id.is_none() { winner.proxy_pool_id = loser.proxy_pool_id; }
      if winner.timezone.is_none() { winner.timezone = loser.timezone; }
      if winner.cue_agents.is_empty() { winner.cue_agents = loser.cue_agents; }
      if winner.bound_identity_email.is_none() {
        winner.bound_identity_email = loser.bound_identity_email;
      }
    });
  dedupe_by(&mut store.external_agents, "external_agents", &mut report,
    |a| a.id.clone(),
    |a| (a.created_at_ms, a.updated_at_ms, payload_of(a).len()),
    |winner, loser, _| {
      if winner.base_url.is_empty() { winner.base_url = loser.base_url; }
      if winner.api_key.is_empty() { winner.api_key = loser.api_key; }
      if winner.model.is_empty() { winner.model = loser.model; }
      if winner.command.is_empty() { winner.command = loser.command; }
    });
  dedupe_by(&mut store.custom_providers, "custom_providers", &mut report,
    |p| p.id.clone(),
    |p| (p.created_at_ms, payload_of(p).len()),
    |_, _, _| {});
  dedupe_by(&mut store.prompt_templates, "prompt_templates", &mut report,
    |t| t.id.clone(),
    |t| (t.updated_at_ms, payload_of(t).len()),
    |_, _, _| {});
  dedupe_by(&mut store.notes, "notes", &mut report,
    |n| n.id.clone(),
    |n| (n.created_at_ms, n.updated_at_ms, payload_of(n).len()),
    |_, _, _| {});
  dedupe_by(&mut store.deleted_group_chats, "deleted_groups", &mut report,
    |t| t.id.clone(), |t| t.deleted_at_ms, |_, _, _| {});
  dedupe_by(&mut store.deleted_accounts, "deleted_accounts", &mut report,
    |t| account_id(&t.provider_id, &t.uuid), |t| t.deleted_at_ms, |_, _, _| {});
  dedupe_by(&mut store.proxy_pools, "proxy_pools", &mut report,
    |p| p.id.clone(),
    |p| (
      p.updated_at_ms.max(p.subscription_updated_at_ms.unwrap_or_default()),
      p.subscription_nodes.len(),
    ),
    |winner, loser, _| winner.subscription_nodes.extend(loser.subscription_nodes));
  for pool in &mut store.proxy_pools {
    dedupe_by(&mut pool.subscription_nodes, "proxy_nodes", &mut report,
      |n| n.id.clone(), |n| (n.enabled, payload_of(n).len()), |_, _, _| {});
  }
  dedupe_by(&mut store.group_chats, "groups", &mut report,
    |g| g.id.clone(),
    |g| (g.metadata_updated_at_ms, g.messages_cleared_at_ms, g.messages.len() + g.members.len()),
    |winner, loser, _| {
      // Union the loser's members/messages/task cards so merging
      // two copies of one group never drops conversation content.
      for member in loser.members {
        if !winner.members.contains(&member) {
          winner.members.push(member);
        }
      }
      winner.messages.extend(loser.messages);
      winner.messages.sort_by_key(|m| m.created_at_ms);
      for card in loser.task_cards {
        if !winner.task_cards.iter().any(|c| c.id == card.id) {
          winner.task_cards.push(card);
        }
      }
      winner.messages_cleared_at_ms =
        winner.messages_cleared_at_ms.max(loser.messages_cleared_at_ms);
    });
  for group in &mut store.group_chats {
    dedupe_by(&mut group.members, "group_members", &mut report,
      |m| account_id(&m.provider_id, &m.uuid), |_| 0u8, |_, _, _| {});
    dedupe_messages(&mut group.messages, &mut report);
  }
  dedupe_by(&mut store.cue_direct_chats, "conversations", &mut report,
    |c| chat_id(c),
    |c| (c.thread_url.is_some(), c.messages.len() + c.archived_topics.len()),
    |winner, loser, _| {
      winner.messages.extend(loser.messages);
      winner.messages.sort_by_key(|m| m.created_at_ms);
      winner.archived_topics.extend(loser.archived_topics);
    });
  for chat in &mut store.cue_direct_chats {
    dedupe_messages(&mut chat.messages, &mut report);
    dedupe_by(&mut chat.archived_topics, "topics", &mut report,
      |t| t.id.clone(),
      |t| (t.updated_at_ms, t.messages.len()),
      |winner, loser, _| {
        winner.messages.extend(loser.messages);
        winner.messages.sort_by_key(|m| m.created_at_ms);
      });
    for topic in &mut chat.archived_topics {
      dedupe_messages(&mut topic.messages, &mut report);
    }
  }
  if report.removed > 0 {
    eprintln!(
      "保存前去重完成：移除 {} 条重复记录（其中 {} 条与保留记录内容冲突）",
      report.removed, report.conflicts
    );
  }
  report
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
  // Quarantined positions per (table, owner), sorted, with the row
  // id: surviving records are shifted around them so positions in
  // the database stay unique and ordered as originally written.
  reserved: HashMap<(&'static str, String), Vec<(usize, String)>>,
  // Quarantined keys that are present again in the store being
  // saved (re-added record, or a defaulted state row): their slot
  // is already counted in the requested positions, so reservation
  // must not shift survivors a second time.
  accounted: HashSet<Key>,
  // Backstop counters: store-level dedupe should make duplicate
  // keys unreachable, but a repeated key must never cancel the
  // whole save again.
  deduped: usize,
  quarantined_skips: usize,
}

impl<'a> Writer<'a> {
  fn new(
    connection: &'a Connection, old: &'a Index, messages: MessageWrites<'a>,
    prev: Option<&'a AccountsStoreFile>,
  ) -> Self {
    let mut reserved: HashMap<(&'static str, String), Vec<(usize, String)>> = HashMap::new();
    for ((table, owner, id), position) in &old.quarantined {
      reserved.entry((*table, owner.clone())).or_default().push((*position, id.clone()));
    }
    for positions in reserved.values_mut() {
      positions.sort();
    }
    let mut next = Index::default();
    next.quarantined = old.quarantined.clone();
    next.quarantined_owners = old.quarantined_owners.clone();
    Self {
      connection, old, next, messages, prev, changed: false,
      force_owners: HashSet::new(), reserved, accounted: HashSet::new(),
      deduped: 0, quarantined_skips: 0,
    }
  }

  // Map a requested position (index within the surviving records)
  // to the database position, skipping quarantined slots that are
  // not already counted in the requested sequence.
  fn reserve(&self, table: &'static str, owner: &str, requested: usize) -> usize {
    let Some(positions) = self.reserved.get(&(table, owner.to_owned())) else {
      return requested;
    };
    let mut candidate = requested;
    for (position, id) in positions {
      if *position > candidate {
        break;
      }
      if !self.accounted.contains(&(table, owner.to_owned(), id.clone())) {
        candidate += 1;
      }
    }
    candidate
  }

  fn is_quarantined(&mut self, table: &'static str, owner: &str, id: &str) -> bool {
    let key = (table, owner.to_owned(), id.to_owned());
    if self.next.quarantined.contains_key(&key) {
      self.accounted.insert(key);
      self.quarantined_skips += 1;
      true
    } else {
      false
    }
  }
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
  // `position` is already the database position (callers map it
  // around quarantined slots via `reserve`).
  fn put(
    &mut self, table: &'static str, owner: &str, id: &str, position: usize, record: &impl Serialize,
  ) -> DbResult<()> {
    // A quarantined row is never overwritten: the in-memory record
    // with the same key (re-added, or a defaulted state row) does
    // not persist until the corrupt row is repaired by hand.
    if self.is_quarantined(table, owner, id) {
      return Ok(());
    }
    let payload = serde_json::to_string(record)?;
    let key = (table, owner.to_owned(), id.to_owned());
    let stamp = (position, Sha256::digest(payload.as_bytes()).into());
    if let Some(existing) = self.next.rows.get(&key) {
      // Backstop only: dedupe_store removes duplicates before the
      // writer runs. Keep the first copy and log instead of
      // cancelling the whole save transaction.
      self.deduped += 1;
      eprintln!(
        "保存时跳过重复记录 {table} owner={owner} id={id}（{}，保留先写入的一条）",
        if existing.1 == stamp.1 { "内容相同" } else { "内容冲突" }
      );
      return Ok(());
    }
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
    self.next.rows.insert(key, stamp);
    Ok(())
  }

  // Dirty-marking fast path: if the record is unchanged versus the last
  // persisted store and still at the same position, reuse the old
  // fingerprint without serializing or hashing. Equality of the typed
  // record implies equality of its deterministic JSON payload, so this is
  // exactly equivalent to the serialize+hash comparison in put().
  // `position` is the index within the surviving records; it is
  // mapped around quarantined slots before any comparison.
  fn put_eq<T: Serialize + PartialEq>(
    &mut self, table: &'static str, owner: &str, id: &str, position: usize,
    record: &T, prev: Option<&T>,
  ) -> DbResult<()> {
    if self.is_quarantined(table, owner, id) {
      return Ok(());
    }
    let key = (table, owner.to_owned(), id.to_owned());
    if self.next.rows.contains_key(&key) {
      self.deduped += 1;
      eprintln!("保存时跳过重复记录 {table} owner={owner} id={id}（保留先写入的一条）");
      return Ok(());
    }
    let position = self.reserve(table, owner, position);
    if prev == Some(record) {
      if let Some(stamp) = self.old.rows.get(&key).filter(|stamp| stamp.0 == position) {
        self.next.rows.insert(key, *stamp);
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
      // Surviving messages are rewritten from position 0. This is
      // a deliberate user clear, so quarantined rows of this owner
      // are purged with the rest and their reservations dropped.
      self.changed = true;
      self.force_owners.insert(owner.clone());
      self.connection.prepare_cached("DELETE FROM tasks WHERE owner=?1")?.execute([&owner])?;
      self.connection.prepare_cached("DELETE FROM messages WHERE owner=?1")?.execute([&owner])?;
      self.connection.prepare_cached("DELETE FROM threads WHERE owner=?1")?.execute([&owner])?;
      self.next.quarantined.retain(|(table, row_owner, _), _| {
        !(row_owner == &owner && matches!(*table, "messages" | "tasks"))
      });
      self.next.quarantined_owners.remove(&owner);
      self.reserved.remove(&("messages", owner.clone()));
      self.reserved.remove(&("tasks", owner.clone()));
    }
    // Backstop dedupe by id (dedupe_store already ran): keep the
    // more complete copy, never cancel the save. Positions below
    // enumerate the deduped list, so they stay contiguous apart
    // from quarantined slots.
    let mut deduped: Vec<&GroupChatMessage> = Vec::with_capacity(messages.len());
    let mut index_by_id: HashMap<&str, usize> = HashMap::with_capacity(messages.len());
    for message in messages {
      match index_by_id.get(message.id.as_str()) {
        Some(&index) => {
          self.deduped += 1;
          eprintln!(
            "保存时跳过重复消息 owner={owner} id={}（保留较完整的一条）",
            message.id
          );
          if message_score(message) > message_score(deduped[index]) {
            deduped[index] = message;
          }
        }
        None => {
          index_by_id.insert(message.id.as_str(), deduped.len());
          deduped.push(message);
        }
      }
    }
    if deduped.is_empty() {
      // No usable messages in memory. If the database still holds
      // quarantined rows (or an unconsumed thread) for this owner,
      // carry the thread start forward so the owner sweep cannot
      // delete them; a genuinely emptied conversation has no
      // quarantined rows and is swept as before.
      let has_quarantined = self.next.quarantined.keys().any(|(table, row_owner, _)| {
        row_owner == &owner && matches!(*table, "messages" | "tasks")
      }) || self.next.quarantined_owners.contains(&owner);
      if has_quarantined {
        if let Some(&start) = self.old.starts.get(&owner) {
          self.next.starts.insert(owner, start);
        }
      }
      return Ok(());
    }
    // Quarantined messages present again in the store already
    // occupy a slot in the requested sequence; account for them
    // before mapping positions so survivors are not shifted twice.
    for message in &deduped {
      let key = ("messages", owner.clone(), message.id.clone());
      if self.next.quarantined.contains_key(&key) {
        self.accounted.insert(key);
      }
    }
    let base = if reset_history {
      0
    } else {
      self.old.starts.get(&owner).copied().unwrap_or_default()
    };
    let start = self.reserve("messages", &owner, base + cache_start(&deduped, limit));
    if self.next.starts.insert(owner.clone(), start).is_some() {
      // Duplicate conversation owner (backstop; dedupe_store
      // merges duplicate groups/chats/topics first): keep the
      // first copy's thread, skip this one, never cancel the save.
      self.deduped += 1;
      eprintln!("保存时跳过重复会话 owner={owner}（保留先写入的一条）");
      return Ok(());
    }
    // The conversation is present and being written again, so it
    // is no longer an unconsumed owner: a later deliberate
    // deletion must be able to sweep it.
    self.next.quarantined_owners.remove(&owner);
    // reset_history deleted the threads row above, so it must be
    // rebuilt whenever messages survive, even when the window
    // start is unchanged (a group within the cache window has
    // start 0 before and after a clear): otherwise the first
    // message insert violates the messages -> threads foreign
    // key and the whole save rolls back on every retry.
    if reset_history
      || self.old.starts.get(&owner) != Some(&start)
      || self.old.dirty_starts.contains(&owner)
    {
      self.changed = true;
      self.connection.prepare_cached(
        "INSERT INTO threads(owner,first_live) VALUES(?1,?2)
         ON CONFLICT(owner) DO UPDATE SET first_live=excluded.first_live"
      )?.execute(params![owner, start])
        .map_err(|error| format!("threads 表写入失败（owner={owner}）：{error}"))?;
    }
    for (offset, message) in deduped.iter().enumerate() {
      let message = *message;
      // A quarantined message row (and its task) stays untouched;
      // the in-memory copy does not overwrite it.
      if self.is_quarantined("messages", &owner, &message.id) {
        continue;
      }
      let position = self.reserve("messages", &owner, base + offset);
      // Record-level dirty check against the last persisted store: an
      // unchanged message (body + task) at the same position reuses its
      // fingerprints without serialization, even under MessageWrites::All.
      if !reset_history
        && prev_by_id.and_then(|map| map.get(message.id.as_str()).copied()) == Some(message)
      {
        let key = ("messages", owner.clone(), message.id.clone());
        if let Some(stamp) = self.old.rows.get(&key).filter(|stamp| stamp.0 == position) {
          self.next.rows.insert(key, *stamp);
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
          self.next.rows.insert(key, *stamp);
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

    // Carry unconsumed thread owners (parent record quarantined)
    // forward before the sweep: their rows were never loaded, so
    // their absence from the store is not a deletion.
    for owner in &self.old.quarantined_owners {
      if let Some(&start) = self.old.starts.get(owner) {
        self.next.starts.entry(owner.clone()).or_insert(start);
      }
    }
    // Deletions can only exist if something changed or the key sets differ
    // in size; otherwise next is a subset of old with equal cardinality.
    // The sweep only ever deletes rows this process loaded into
    // `old.rows`/`old.starts` and then saw removed from the store:
    // quarantined rows are in neither, and quarantined owners are
    // carried above, so isolated corrupt data cannot be swept.
    if self.changed || self.next.starts.len() != self.old.starts.len() {
      for owner in self.old.starts.keys() {
        if !self.next.starts.contains_key(owner) {
          self.changed = true;
          // Explicit child deletes (incl. archived rows) instead of
          // relying on FK cascade, which depends on the connection
          // pragma. Owner-scoped: other conversations keep theirs.
          // Reaching here means the conversation was loaded and
          // deliberately removed, so its quarantined message rows
          // go with it and their protection is dropped.
          self.connection.prepare_cached("DELETE FROM tasks WHERE owner=?1")?.execute([owner])?;
          self.connection.prepare_cached("DELETE FROM messages WHERE owner=?1")?.execute([owner])?;
          self.connection.prepare_cached("DELETE FROM threads WHERE owner=?1")?.execute([owner])?;
          self.next.quarantined.retain(|(table, row_owner, _), _| {
            !(row_owner == owner && matches!(*table, "messages" | "tasks"))
          });
          self.next.quarantined_owners.remove(owner);
        }
      }
    }
    if self.changed || self.next.rows.len() != self.old.rows.len() {
      for key @ (table, owner, id) in self.old.rows.keys() {
        if !self.next.rows.contains_key(key) && !self.next.quarantined.contains_key(key) {
          self.changed = true;
          self.connection.prepare_cached(&format!("DELETE FROM {table} WHERE owner=?1 AND id=?2"))?
            .execute(params![owner, id])?;
        }
      }
    }
    let starts = self.next.starts.clone();
    self.next.rows.retain(|(table, owner, _), (position, _)| {
      !matches!(*table, "messages" | "tasks")
        || *position >= starts.get(owner).copied().unwrap_or_default()
    });
    if self.deduped > 0 {
      eprintln!("保存完成：跳过 {} 条重复记录", self.deduped);
    }
    let _ = self.quarantined_skips;
    // quarantined_skips is intentionally not logged per save:
    // isolation was already logged and noticed at load, and saves
    // are frequent while a quarantine exists.
    Ok((self.next, self.changed))
  }
}

struct Reader<'a> {
  connection: &'a Connection,
  index: Index,
  full: bool,
  report: QuarantineReport,
  // Thread owners actually read for a loaded group/chat/topic.
  // Any other owner in `threads` belongs to a record that could
  // not be loaded and must be protected from the owner sweep.
  consumed_owners: HashSet<String>,
}

impl Reader<'_> {
  fn quarantine(&mut self, table: &'static str, owner: &str, id: &str, position: usize, error: String) {
    self.index.quarantined.insert((table, owner.to_owned(), id.to_owned()), position);
    eprintln!("隔离损坏记录 {table} owner={owner} id={id}：{error}（原行保留在库中）");
    self.report.push(format!("{table} owner={owner} id={id}: {error}"));
  }

  // Raw rows of one collection with per-row type tolerance: a row
  // whose id/position/payload has the wrong SQLite type is
  // quarantined (when its id is readable) instead of failing the
  // whole load. Rows without a readable id cannot be keyed, but
  // they are also never indexed, so the writer's sweep can never
  // reach them either.
  fn raw_rows(&mut self, table: &'static str, owner: &str) -> DbResult<Vec<(String, usize, String)>> {
    let mut statement = self.connection.prepare_cached(&format!(
      "SELECT id,position,payload FROM {table} WHERE owner=?1 ORDER BY position"
    ))?;
    let mut rows = statement.query([owner])?;
    let mut items = Vec::new();
    while let Some(row) = rows.next()? {
      let id = row.get::<_, String>(0);
      let position = row.get::<_, i64>(1);
      let payload = row.get::<_, String>(2);
      match (id, position, payload) {
        (Ok(id), Ok(position), Ok(payload)) if position >= 0 => {
          items.push((id, position as usize, payload));
        }
        (Ok(id), position, _) => {
          let position = position.ok().filter(|p| *p >= 0).map(|p| p as usize).unwrap_or(0);
          self.quarantine(table, owner, &id, position, "记录字段类型损坏".to_string());
        }
        _ => {
          eprintln!("隔离损坏记录 {table} owner={owner}：标识不可读（原行保留在库中）");
          self.report.push(format!("{table} owner={owner}: 标识不可读"));
        }
      }
    }
    Ok(items)
  }

  fn collection<T: DeserializeOwned>(&mut self, table: &'static str, owner: &str) -> DbResult<Vec<T>> {
    let mut items = Vec::new();
    for (id, position, payload) in self.raw_rows(table, owner)? {
      match serde_json::from_str::<T>(&payload) {
        Ok(item) => {
          self.index.rows.insert(
            (table, owner.to_owned(), id),
            (position, Sha256::digest(payload.as_bytes()).into()),
          );
          items.push(item);
        }
        Err(error) => self.quarantine(table, owner, &id, position, error.to_string()),
      }
    }
    Ok(items)
  }

  // State rows are read by id, not by position, so one corrupt
  // singleton cannot shift the others. Unknown ids (written by a
  // newer version) are quarantined/retained, never swept.
  fn state_rows(&mut self) -> DbResult<HashMap<String, (usize, Value)>> {
    const KNOWN: &[&str] = &[
      "settings", "session", "cloud_account", "deleted_groups",
      "deleted_accounts", "prompt_templates_updated_at_ms",
    ];
    let mut state = HashMap::new();
    for (id, position, payload) in self.raw_rows("state", "")? {
      if !KNOWN.contains(&id.as_str()) {
        self.quarantine("state", "", &id, position, "未知配置记录，已保留".to_string());
        continue;
      }
      match serde_json::from_str::<Value>(&payload) {
        Ok(value) => {
          self.index.rows.insert(
            ("state", String::new(), id.clone()),
            (position, Sha256::digest(payload.as_bytes()).into()),
          );
          state.insert(id, (position, value));
        }
        Err(error) => self.quarantine("state", "", &id, position, error.to_string()),
      }
    }
    Ok(state)
  }

  // Take one typed state value; a schema-mismatched payload is
  // quarantined and replaced by the default in memory only (the
  // writer will not overwrite the quarantined row). A missing
  // optional row is a legacy database and defaults silently;
  // a missing required row is reported.
  fn take_state<T: DeserializeOwned + Default>(
    &mut self, state: &mut HashMap<String, (usize, Value)>, id: &'static str, required: bool,
  ) -> T {
    match state.remove(id) {
      Some((position, value)) => match serde_json::from_value::<T>(value) {
        Ok(value) => value,
        Err(error) => {
          self.index.rows.remove(&("state", String::new(), id.to_owned()));
          self.quarantine("state", "", id, position, error.to_string());
          T::default()
        }
      },
      None => {
        if required && !self.index.quarantined.contains_key(&("state", String::new(), id.to_owned())) {
          eprintln!("隔离损坏记录 state id={id}：记录缺失，使用默认值");
          self.report.push(format!("state id={id}: 记录缺失"));
        }
        T::default()
      }
    }
  }

  fn messages_from(
    &mut self, owner: &str, first: usize, start: usize,
  ) -> DbResult<Vec<GroupChatMessage>> {
    let mut statement = self.connection.prepare_cached(
      "SELECT m.id,m.position,m.payload,t.payload FROM messages m
       LEFT JOIN tasks t ON m.owner=t.owner AND m.id=t.id
       WHERE m.owner=?1 AND m.position>=?2 ORDER BY m.position,m.id"
    )?;
    let mut rows = statement.query(params![owner, first])?;
    let mut messages = Vec::new();
    let mut expected = first;
    let mut missing = 0usize;
    while let Some(row) = rows.next()? {
      let id = row.get::<_, String>(0);
      let position = row.get::<_, i64>(1);
      let payload = row.get::<_, String>(2);
      let task = row.get::<_, Option<String>>(3);
      let (id, position, payload) = match (id, position, payload) {
        (Ok(id), Ok(position), Ok(payload)) if position >= 0 => (id, position as usize, payload),
        (Ok(id), position, _) => {
          let position = position.ok().filter(|p| *p >= 0).map(|p| p as usize).unwrap_or(first);
          self.quarantine("messages", owner, &id, position, "记录字段类型损坏".to_string());
          expected = expected.max(position + 1);
          continue;
        }
        _ => {
          eprintln!("隔离损坏记录 messages owner={owner}：标识不可读（原行保留在库中）");
          self.report.push(format!("messages owner={owner}: 标识不可读"));
          continue;
        }
      };
      if position > expected {
        missing += position - expected;
      }
      expected = expected.max(position + 1);
      let mut message: GroupChatMessage = match serde_json::from_str(&payload) {
        Ok(message) => message,
        Err(error) => {
          self.quarantine("messages", owner, &id, position, error.to_string());
          if matches!(task, Ok(Some(_))) {
            self.quarantine("tasks", owner, &id, position, "所属消息已隔离".to_string());
          }
          continue;
        }
      };
      if message.id != id {
        self.quarantine(
          "messages", owner, &id, position,
          format!("消息标识不匹配（payload id={}）", message.id),
        );
        if matches!(task, Ok(Some(_))) {
          self.quarantine("tasks", owner, &id, position, "所属消息已隔离".to_string());
        }
        continue;
      }
      if position >= start {
        self.index.rows.insert(
          ("messages", owner.to_owned(), id.clone()),
          (position, Sha256::digest(payload.as_bytes()).into()),
        );
      }
      match task {
        Ok(Some(task_payload)) => match serde_json::from_str(&task_payload) {
          Ok(task) => {
            message.task = Some(task);
            if position >= start {
              self.index.rows.insert(
                ("tasks", owner.to_owned(), id.clone()),
                (position, Sha256::digest(task_payload.as_bytes()).into()),
              );
            }
          }
          // Keep the message, isolate only the corrupt task row.
          Err(error) => self.quarantine("tasks", owner, &id, position, error.to_string()),
        },
        Ok(None) => {}
        Err(error) => self.quarantine("tasks", owner, &id, position, error.to_string()),
      }
      messages.push(message);
    }
    if missing > 0 {
      eprintln!("会话 {owner} 有 {missing} 条消息记录缺失，已跳过缺口继续加载");
      self.report.push(format!("messages owner={owner}: {missing} 条记录缺失"));
    }
    Ok(messages)
  }

  fn messages(&mut self, owner: String) -> DbResult<Vec<GroupChatMessage>> {
    let Some(&start) = self.index.starts.get(&owner) else {
      return Ok(Vec::new());
    };
    self.consumed_owners.insert(owner.clone());
    let first = if self.full { 0 } else { start };
    let messages = self.messages_from(&owner, first, start)?;
    if !messages.is_empty() || first == 0 {
      if messages.is_empty() {
        // Thread row exists but no usable message rows: protect
        // the owner so the sweep cannot delete whatever remains.
        let total: i64 = self.connection.query_row(
          "SELECT COUNT(*) FROM messages WHERE owner=?1", [&owner], |row| row.get(0),
        )?;
        if total == 0 {
          self.index.quarantined_owners.insert(owner.clone());
          eprintln!("隔离损坏会话 {owner}：有会话记录但无消息行，已保留");
          self.report.push(format!("threads owner={owner}: 无消息行"));
        }
      }
      return Ok(messages);
    }
    // Nothing usable at or after first_live. If rows only exist
    // below it, first_live itself is corrupt: reload from 0 and
    // have the writer repair the thread row on the next save.
    let (total, live): (i64, i64) = self.connection.query_row(
      "SELECT COUNT(*), COALESCE(SUM(position>=?2),0) FROM messages WHERE owner=?1",
      params![owner, first],
      |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    if total > 0 && live == 0 {
      eprintln!("会话 {owner} 的 first_live={first} 超出全部消息，已从头加载并待修复");
      self.report.push(format!("threads owner={owner}: first_live 超出范围"));
      self.index.starts.insert(owner.clone(), 0);
      self.index.dirty_starts.insert(owner.clone());
      return self.messages_from(&owner, 0, 0);
    }
    if total == 0 {
      self.index.quarantined_owners.insert(owner.clone());
      eprintln!("隔离损坏会话 {owner}：有会话记录但无消息行，已保留");
      self.report.push(format!("threads owner={owner}: 无消息行"));
    }
    Ok(messages)
  }

  fn load(
    connection: &Connection, full: bool,
  ) -> DbResult<(AccountsStoreFile, Index, QuarantineReport)> {
    let mut reader = Reader {
      connection, full, index: Index::default(),
      report: QuarantineReport::default(), consumed_owners: HashSet::new(),
    };
    {
      let mut statement = connection.prepare("SELECT owner,first_live FROM threads")?;
      let mut rows = statement.query([])?;
      while let Some(row) = rows.next()? {
        match (row.get::<_, String>(0), row.get::<_, i64>(1)) {
          (Ok(owner), Ok(first_live)) if first_live >= 0 => {
            reader.index.starts.insert(owner, first_live as usize);
          }
          (Ok(owner), _) => {
            // Corrupt first_live: load from the beginning and let
            // the writer repair the row on the next save.
            eprintln!("隔离损坏记录 threads owner={owner}：first_live 损坏，已从头加载");
            reader.report.push(format!("threads owner={owner}: first_live 损坏"));
            reader.index.dirty_starts.insert(owner.clone());
            reader.index.starts.insert(owner, 0);
          }
          _ => {
            eprintln!("隔离损坏记录 threads：标识不可读（原行保留在库中）");
            reader.report.push("threads: 标识不可读".to_string());
          }
        }
      }
    }
    {
      let mut statement = connection.prepare(
        "SELECT DISTINCT owner FROM messages
         WHERE owner NOT IN (SELECT owner FROM threads)"
      )?;
      let mut rows = statement.query([])?;
      while let Some(row) = rows.next()? {
        if let Ok(owner) = row.get::<_, String>(0) {
          eprintln!("会话 {owner} 有消息行但缺 threads 记录，已从头加载并待补齐");
          reader.report.push(format!("threads owner={owner}: 记录缺失，已补齐"));
          reader.index.dirty_starts.insert(owner.clone());
          reader.index.starts.insert(owner, 0);
        }
      }
    }
    let mut state = reader.state_rows()?;
    let settings: AppSettings = reader.take_state(&mut state, "settings", true);
    let (version, last_committed, pending_cleanup): (
      u32, Option<AccountKey>, Vec<AccountKey>,
    ) = match state.remove("session") {
      Some((position, value)) => match serde_json::from_value(value) {
        Ok(session) => session,
        Err(error) => {
          reader.index.rows.remove(&("state", String::new(), "session".to_owned()));
          reader.quarantine("state", "", "session", position, error.to_string());
          (STORE_VERSION, None, Vec::new())
        }
      },
      None => {
        if !reader.index.quarantined
          .contains_key(&("state", String::new(), "session".to_owned()))
        {
          eprintln!("隔离损坏记录 state id=session：记录缺失，使用默认值");
          reader.report.push("state id=session: 记录缺失".to_string());
        }
        (STORE_VERSION, None, Vec::new())
      }
    };
    if version != STORE_VERSION {
      return Err("不支持此账号数据版本".into());
    }
    let cloud_account: CloudAccountSession = reader.take_state(&mut state, "cloud_account", false);
    let deleted_group_chats: Vec<GroupChatTombstone> =
      reader.take_state(&mut state, "deleted_groups", false);
    let deleted_accounts: Vec<DeletedAccountTombstone> =
      reader.take_state(&mut state, "deleted_accounts", false);
    let prompt_templates_updated_at_ms: u64 =
      reader.take_state(&mut state, "prompt_templates_updated_at_ms", false);
    let mut store = AccountsStoreFile {
      version, last_committed, pending_cleanup, settings,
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
    // Thread owners never consumed belong to records that could
    // not be loaded (e.g. a quarantined group head): protect
    // their messages/tasks/threads rows from the owner sweep.
    // Their child collection rows (members/topics/nodes) were
    // never indexed, so the row sweep cannot reach them either.
    for owner in reader.index.starts.keys() {
      if !reader.consumed_owners.contains(owner) {
        reader.index.quarantined_owners.insert(owner.clone());
      }
    }
    Ok((store, reader.index, reader.report))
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
    let start = cache_start(&messages[..], limit);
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
    let (mut store, index, quarantine) = match version {
      0 => {
        let nonempty: bool = transaction.query_row(
          "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table')", [], |row| row.get(0)
        )?;
        if nonempty || backup.try_exists()? {
          return Err("账号数据库未初始化且存在旧数据，已停止写入".into());
        }
        migrated = legacy.try_exists()?;
        let mut source = if migrated { read_legacy(&legacy)? } else { AccountsStoreFile::default() };
        // Legacy JSON can carry duplicate keys; dedupe before the
        // import write so verification compares like with like.
        dedupe_store(&mut source);
        prepare_topics(&mut source);
        create_schema(&transaction)?;
        let empty_index = Index::default();
        let writer = Writer::new(&transaction, &empty_index, MessageWrites::All, None);
        writer.write(&source)?;
        let (copy, index, quarantine) = Reader::load(&transaction, true)?;
        if copy != source || quarantine.count > 0 {
          return Err("账号数据导入校验失败".into());
        }
        let check: String = transaction.query_row("PRAGMA quick_check", [], |row| row.get(0))?;
        if check != "ok" {
          return Err("数据库完整性校验失败".into());
        }
        (copy, index, quarantine)
      }
      // A single corrupt row no longer fails the load: Reader
      // quarantines it, loads everything else, and writes stay
      // enabled with the corrupt row retained untouched.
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
    let mut database = Self {
      connection, index, quarantine, last_dedup: DedupReport::default(), saved: None,
    };
    if recover_interrupted(&mut store) {
      database.save(&mut store, MessageWrites::All)?;
    }
    if database.saved.is_none() {
      database.saved = Some(store.clone());
    }
    Ok((database, store))
  }

  fn save(&mut self, store: &mut AccountsStoreFile, messages: MessageWrites<'_>) -> DbResult<()> {
    // Deterministic dedupe first: a repeated key must never
    // cancel the whole save. The in-memory store is deduped too,
    // so memory, disk and the dirty-check baseline agree.
    let dedup = dedupe_store(store);
    if dedup.removed > 0 {
      self.last_dedup = dedup;
    }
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
    let writer = Writer::new(&transaction, &self.index, messages, self.saved.as_ref());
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
      Ok((database, store)) => {
        // Isolated corrupt rows: everything else loaded and
        // writes stay enabled; tell the user how many records
        // were quarantined and that they are retained untouched.
        let notice = (database.quarantine.count > 0).then(|| format!(
          "检测到 {} 条本地记录损坏，已隔离保留在原数据库中，其余数据已正常加载，可继续使用；\
           隔离记录修复前不会显示，也不会被覆盖或删除。",
          database.quarantine.count
        ));
        (
          Self { database: Some(Mutex::new(database)), legacy: None, error: None }, store, notice
        )
      }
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

  /// Corrupt rows isolated on load (retained in the database,
  /// excluded from the loaded store).
  pub fn quarantine_report(&self) -> QuarantineReport {
    self.database.as_ref()
      .and_then(|database| database.lock().ok())
      .map(|database| database.quarantine.clone())
      .unwrap_or_default()
  }

  /// Duplicates removed by the most recent save that had any.
  pub fn last_dedup_report(&self) -> DedupReport {
    self.database.as_ref()
      .and_then(|database| database.lock().ok())
      .map(|database| database.last_dedup.clone())
      .unwrap_or_default()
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
    let mut rows = statement.query(params![owner, before, limit])
      .map_err(|error| error.to_string())?;
    let mut messages = Vec::new();
    let mut quarantined = 0usize;
    while let Some(row) = rows.next().map_err(|error| error.to_string())? {
      // Archived rows are only read here, so this is where a
      // corrupt archived row surfaces: skip it (the row itself
      // stays in the database) instead of failing all history.
      let Ok(payload) = row.get::<_, String>(0) else {
        quarantined += 1;
        continue;
      };
      let Ok(mut message) = serde_json::from_str::<GroupChatMessage>(&payload) else {
        quarantined += 1;
        continue;
      };
      match row.get::<_, Option<String>>(1) {
        Ok(Some(task)) => match serde_json::from_str(&task) {
          Ok(task) => message.task = Some(task),
          Err(_) => quarantined += 1,
        },
        Ok(None) => {}
        Err(_) => quarantined += 1,
      }
      messages.push(message);
    }
    if quarantined > 0 {
      eprintln!("历史消息读取跳过 {quarantined} 条损坏记录 owner={owner}（原行保留在库中）");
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
      content_sha256: None,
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

  fn make_account(uuid: &str, alias: &str, auth_updated_at_ms: u64) -> AccountRecord {
    serde_json::from_value(serde_json::json!({
      "providerId": "muse",
      "uuid": uuid,
      "alias": alias,
      "createdAtMs": 1_700_000_000_000u64,
      "authUpdatedAtMs": auth_updated_at_ms,
    })).unwrap()
  }

  fn raw_payload(dir: &Path, sql: &str, id: &str) -> Option<String> {
    let connection = Connection::open(dir.join("accounts.db")).unwrap();
    connection.query_row(sql, [id], |row| row.get::<_, String>(0)).ok()
  }

  fn raw_execute(dir: &Path, sql: &str, id: &str) {
    let connection = Connection::open(dir.join("accounts.db")).unwrap();
    connection.execute(sql, [id]).unwrap();
  }

  #[test]
  fn duplicate_records_are_deduped_before_save_instead_of_cancelling_it() {
    let dir = TempDir::new("dedup-save");
    let legacy = dir.0.join("accounts.json");
    let (mut storage, mut store, _) = AccountStorage::open(&legacy);
    // Same account twice: the newer auth stamp must win.
    store.accounts.push(make_account("u1", "old-alias", 100));
    store.accounts.push(make_account("u2", "other", 100));
    store.accounts.push(make_account("u1", "new-alias", 200));
    // Same note twice: newer updated_at wins.
    store.notes.push(NoteRecord {
      id: "n1".into(), title: "t".into(), content: "old".into(),
      tags: Vec::new(), pinned: false, source_label: None,
      created_at_ms: 1, updated_at_ms: 10,
    });
    store.notes.push(NoteRecord {
      id: "n1".into(), title: "t".into(), content: "new".into(),
      tags: Vec::new(), pinned: false, source_label: None,
      created_at_ms: 1, updated_at_ms: 20,
    });
    // Same message twice: the finished, longer copy must win.
    store.group_chats.push(make_group("g1", vec![
      make_msg("m1", "assistant", "partial", GroupReplyStatus::Streaming),
      make_msg("m1", "assistant", "partial and complete", GroupReplyStatus::Done),
      make_msg("m2", "user", "hi", GroupReplyStatus::Done),
    ]));
    storage.save(&mut store, MessageWrites::All).unwrap();
    assert_eq!(store.accounts.len(), 2);
    assert_eq!(store.accounts[0].alias, "new-alias");
    assert_eq!(store.notes.len(), 1);
    assert_eq!(store.notes[0].content, "new");
    assert_eq!(store.group_chats[0].messages.len(), 2);
    assert_eq!(store.group_chats[0].messages[0].content, "partial and complete");
    let report = storage.last_dedup_report();
    assert_eq!(report.removed, 3);
    assert_eq!(report.conflicts, 3);
    drop(storage);

    let (reopened, restored, notice) = AccountStorage::open(&legacy);
    assert!(notice.is_none());
    assert!(reopened.error().is_none());
    assert_eq!(restored.accounts.len(), 2);
    assert_eq!(restored.accounts[0].alias, "new-alias");
    assert_eq!(restored.notes[0].content, "new");
    assert_eq!(restored.group_chats[0].messages.len(), 2);
  }

  #[test]
  fn duplicate_groups_merge_messages_and_members() {
    let dir = TempDir::new("dedup-group");
    let legacy = dir.0.join("accounts.json");
    let (mut storage, mut store, _) = AccountStorage::open(&legacy);
    let mut first = make_group("g1", vec![
      make_msg("m1", "user", "one", GroupReplyStatus::Done),
    ]);
    first.members.push(AccountKey { provider_id: ProviderId::muse(), uuid: "u1".into() });
    first.metadata_updated_at_ms = 100;
    let mut second = make_group("g1", vec![
      make_msg("m2", "user", "two", GroupReplyStatus::Done),
    ]);
    second.name = "Renamed".into();
    second.members.push(AccountKey { provider_id: ProviderId::muse(), uuid: "u2".into() });
    second.metadata_updated_at_ms = 200;
    store.group_chats.push(first);
    store.group_chats.push(second);
    storage.save(&mut store, MessageWrites::All).unwrap();
    assert_eq!(store.group_chats.len(), 1);
    assert_eq!(store.group_chats[0].name, "Renamed");
    assert_eq!(store.group_chats[0].members.len(), 2);
    assert_eq!(store.group_chats[0].messages.len(), 2);
    drop(storage);

    let (_reopened, restored, notice) = AccountStorage::open(&legacy);
    assert!(notice.is_none());
    assert_eq!(restored.group_chats.len(), 1);
    assert_eq!(restored.group_chats[0].messages.len(), 2);
    assert_eq!(restored.group_chats[0].members.len(), 2);
  }

  #[test]
  fn corrupt_account_row_is_isolated_and_never_swept_or_overwritten() {
    let dir = TempDir::new("quarantine-account");
    let legacy = dir.0.join("accounts.json");
    let (mut storage, mut store, _) = AccountStorage::open(&legacy);
    store.accounts.push(make_account("u1", "keep", 100));
    store.accounts.push(make_account("u2", "corrupt", 100));
    store.accounts.push(make_account("u3", "also-keep", 100));
    store.notes.push(NoteRecord {
      id: "n1".into(), title: "t".into(), content: "body".into(),
      tags: Vec::new(), pinned: false, source_label: None,
      created_at_ms: 1, updated_at_ms: 1,
    });
    storage.save(&mut store, MessageWrites::All).unwrap();
    drop(storage);
    raw_execute(&dir.0, "UPDATE accounts SET payload='not-json' WHERE id=?1", "muse:u2");

    let (mut storage, mut store, notice) = AccountStorage::open(&legacy);
    assert!(storage.error().is_none(), "writes must stay enabled");
    let notice = notice.expect("quarantine must be noticed");
    assert!(notice.contains('1'), "notice carries the count: {notice}");
    assert_eq!(storage.quarantine_report().count, 1);
    assert_eq!(store.accounts.len(), 2);
    assert_eq!(store.accounts[0].uuid, "u1");
    assert_eq!(store.accounts[1].uuid, "u3");
    assert_eq!(store.notes.len(), 1);

    // A later save (which runs the deletion sweep) must neither
    // delete nor overwrite the quarantined row, while other
    // changes persist normally.
    store.notes[0].content = "edited".into();
    store.accounts.push(make_account("u4", "added", 100));
    storage.save(&mut store, MessageWrites::All).unwrap();
    storage.save(&mut store, MessageWrites::All).unwrap();
    assert_eq!(
      raw_payload(&dir.0, "SELECT payload FROM accounts WHERE id=?1", "muse:u2").as_deref(),
      Some("not-json")
    );
    drop(storage);

    let (reopened, restored, notice) = AccountStorage::open(&legacy);
    assert!(reopened.error().is_none());
    assert!(notice.is_some());
    assert_eq!(restored.accounts.len(), 3);
    assert_eq!(restored.notes[0].content, "edited");
    assert_eq!(
      raw_payload(&dir.0, "SELECT payload FROM accounts WHERE id=?1", "muse:u2").as_deref(),
      Some("not-json")
    );
  }

  #[test]
  fn corrupt_message_and_group_rows_are_isolated_without_losing_the_rest() {
    let dir = TempDir::new("quarantine-message");
    let legacy = dir.0.join("accounts.json");
    let (mut storage, mut store, _) = AccountStorage::open(&legacy);
    store.group_chats.push(make_group("g1", vec![
      make_msg("m1", "user", "one", GroupReplyStatus::Done),
      make_msg("m2", "assistant", "two", GroupReplyStatus::Done),
      make_msg("m3", "user", "three", GroupReplyStatus::Done),
    ]));
    store.group_chats.push(make_group("g2", vec![
      make_msg("x1", "user", "other group", GroupReplyStatus::Done),
    ]));
    storage.save(&mut store, MessageWrites::All).unwrap();
    drop(storage);
    // One corrupt message in g1, and g2's whole head row corrupt.
    raw_execute(&dir.0, "UPDATE messages SET payload='{broken' WHERE id=?1", "m2");
    raw_execute(&dir.0, "UPDATE groups SET payload='{broken' WHERE id=?1", "g2");

    let (mut storage, mut store, notice) = AccountStorage::open(&legacy);
    assert!(storage.error().is_none());
    assert!(notice.is_some());
    assert_eq!(storage.quarantine_report().count, 2);
    assert_eq!(store.group_chats.len(), 1);
    assert_eq!(store.group_chats[0].id, "g1");
    let ids: Vec<&str> = store.group_chats[0].messages.iter().map(|m| m.id.as_str()).collect();
    assert_eq!(ids, ["m1", "m3"]);

    // Saving again must not sweep the quarantined message, the
    // quarantined group head, or g2's orphaned message/thread.
    store.group_chats[0].messages.push(make_msg("m4", "user", "four", GroupReplyStatus::Done));
    storage.save(&mut store, MessageWrites::All).unwrap();
    storage.save(&mut store, MessageWrites::All).unwrap();
    assert_eq!(
      raw_payload(&dir.0, "SELECT payload FROM messages WHERE id=?1", "m2").as_deref(),
      Some("{broken")
    );
    assert_eq!(
      raw_payload(&dir.0, "SELECT payload FROM groups WHERE id=?1", "g2").as_deref(),
      Some("{broken")
    );
    assert_eq!(
      raw_count(&dir.0, "SELECT COUNT(*) FROM messages WHERE owner=?1", "group:g2"),
      1
    );
    assert_eq!(
      raw_count(&dir.0, "SELECT COUNT(*) FROM threads WHERE owner=?1", "group:g2"),
      1
    );
    drop(storage);

    let (reopened, restored, _) = AccountStorage::open(&legacy);
    assert!(reopened.error().is_none());
    assert_eq!(restored.group_chats.len(), 1);
    let ids: Vec<&str> = restored.group_chats[0].messages.iter().map(|m| m.id.as_str()).collect();
    assert_eq!(ids, ["m1", "m3", "m4"]);
  }

  #[test]
  fn corrupt_state_row_defaults_in_memory_and_is_retained() {
    let dir = TempDir::new("quarantine-state");
    let legacy = dir.0.join("accounts.json");
    let (mut storage, mut store, _) = AccountStorage::open(&legacy);
    store.accounts.push(make_account("u1", "keep", 100));
    store.settings.ui_zoom_percent = 150;
    storage.save(&mut store, MessageWrites::All).unwrap();
    drop(storage);
    raw_execute(&dir.0, "UPDATE state SET payload='{broken' WHERE id=?1", "settings");

    let (mut storage, mut store, notice) = AccountStorage::open(&legacy);
    assert!(storage.error().is_none());
    assert!(notice.is_some());
    assert_eq!(store.accounts.len(), 1);
    // Other state rows still load by id despite the corrupt one.
    assert_eq!(store.version, STORE_VERSION);
    store.accounts[0].alias = "renamed".into();
    storage.save(&mut store, MessageWrites::All).unwrap();
    assert_eq!(
      raw_payload(&dir.0, "SELECT payload FROM state WHERE id=?1", "settings").as_deref(),
      Some("{broken")
    );
    drop(storage);
    let (_reopened, restored, _) = AccountStorage::open(&legacy);
    assert_eq!(restored.accounts[0].alias, "renamed");
  }

  fn foreign_key_violations(dir: &Path) -> i64 {
    let connection = Connection::open(dir.join("accounts.db")).unwrap();
    let mut statement = connection.prepare("PRAGMA foreign_key_check").unwrap();
    let mut rows = statement.query([]).unwrap();
    let mut count = 0;
    while rows.next().unwrap().is_some() {
      count += 1;
    }
    count
  }

  #[test]
  fn clear_within_cache_window_rebuilds_thread_row_for_survivors() {
    // Regression: reset_history deletes tasks/messages/threads,
    // and the thread row was only rebuilt when the window start
    // changed. A group within the 120-message window has start 0
    // before and after a clear, so surviving messages were
    // inserted without a threads parent and every save failed
    // with FOREIGN KEY constraint failed (the receiving device
    // in a sync merge, which gets watermark + survivors together).
    let dir = TempDir::new("clear-window");
    let legacy = dir.0.join("accounts.json");
    let (mut storage, mut store, _) = AccountStorage::open(&legacy);
    let msgs: Vec<GroupChatMessage> = (0..10)
      .map(|i| {
        let mut m = make_msg(&format!("m{i}"), "user", "x", GroupReplyStatus::Done);
        m.created_at_ms = 1_000 + i as u64;
        m
      })
      .collect();
    store.group_chats.push(make_group("g1", msgs));
    storage.save(&mut store, MessageWrites::All).unwrap();
    assert!(!storage.history_starts().contains_key("group:g1"));

    // Clear watermark arrives with 3 surviving messages.
    let watermark = 1_000 + 6;
    store.group_chats[0].messages_cleared_at_ms = watermark;
    store.group_chats[0].messages.retain(|m| m.created_at_ms > watermark);
    assert_eq!(store.group_chats[0].messages.len(), 3);
    storage.save(&mut store, MessageWrites::All).unwrap();
    // Saving again must also succeed (no stuck retry loop).
    storage.save(&mut store, MessageWrites::All).unwrap();
    assert_eq!(
      raw_count(&dir.0, "SELECT COUNT(*) FROM threads WHERE owner=?1", "group:g1"),
      1
    );
    assert_eq!(
      raw_count(&dir.0, "SELECT COUNT(*) FROM messages WHERE owner=?1", "group:g1"),
      3
    );
    assert_eq!(foreign_key_violations(&dir.0), 0);
    drop(storage);

    let (_reopened, restored, notice) = AccountStorage::open(&legacy);
    assert!(notice.is_none());
    assert_eq!(restored.group_chats[0].messages.len(), 3);
    assert_eq!(restored.group_chats[0].messages[0].id, "m7");
    assert_eq!(restored.group_chats[0].messages_cleared_at_ms, watermark);
    assert_eq!(foreign_key_violations(&dir.0), 0);
  }

  #[test]
  fn orphan_messages_without_thread_row_are_repaired_on_load() {
    let dir = TempDir::new("orphan-thread");
    let legacy = dir.0.join("accounts.json");
    let (mut storage, mut store, _) = AccountStorage::open(&legacy);
    store.group_chats.push(make_group("g1", vec![
      make_msg("m1", "user", "one", GroupReplyStatus::Done),
      make_msg("m2", "assistant", "two", GroupReplyStatus::Done),
    ]));
    storage.save(&mut store, MessageWrites::All).unwrap();
    drop(storage);
    // Delete the parent with FK enforcement off (this build
    // enables it by default, which would cascade instead),
    // leaving orphan message rows as a pre-fix database could.
    {
      let connection = Connection::open(dir.0.join("accounts.db")).unwrap();
      connection.execute_batch("PRAGMA foreign_keys=OFF").unwrap();
      connection.execute("DELETE FROM threads WHERE owner=?1", ["group:g1"]).unwrap();
    }
    assert_eq!(foreign_key_violations(&dir.0), 2);

    let (mut storage, mut store, notice) = AccountStorage::open(&legacy);
    assert!(storage.error().is_none());
    assert!(notice.is_some());
    assert_eq!(store.group_chats[0].messages.len(), 2);
    storage.save(&mut store, MessageWrites::All).unwrap();
    assert_eq!(
      raw_count(&dir.0, "SELECT COUNT(*) FROM threads WHERE owner=?1", "group:g1"),
      1
    );
    assert_eq!(foreign_key_violations(&dir.0), 0);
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
