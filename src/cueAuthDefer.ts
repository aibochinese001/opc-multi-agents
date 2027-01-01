// Snapshot-render deferral for the native direct stage
// (the "cue-auth" session modal, and the desktop direct stage).
//
// The session modal is not an input-form modal, so every backend
// snapshot (quota probes, sync pulls, auth checks, retry timers)
// used to trigger a full-page rebuild while the user was typing
// or a reply was streaming: the composer lost its place and long
// replies reflowed from scratch. The stream-text channel already
// patches the streaming bubble in place, so a snapshot whose only
// session-visible change is streaming content (or nothing at all)
// does not need a rebuild.
//
// Decision rules:
// - Identical session signature: defer (nothing visible changed).
// - Only non-terminal changes (content growth, quota text) while
//   the composer is focused or a reply is generating: defer; the
//   in-place stream patch covers the text, and the terminal
//   status snapshot renders and swaps stop/send.
// - Terminal changes (message added/removed, status transition,
//   auth flip, topic/agent switch): render now, even while
//   typing; the composer draft and selection are preserved by
//   the render path.

export type DirectStageMessageLike = {
  id: string;
  status: string;
  content: string;
  error?: string | null;
};

export type DirectStageSnapshotLike = {
  authState?: string | null;
  lightweightChat?: boolean | null;
  identityMismatch?: boolean | null;
  quotaText?: string | null;
  activeCueAgentUid?: string | null;
  cueAgentIds?: readonly string[];
  activeTopicId?: string | null;
  archivedTopicCount?: number;
  messages: readonly DirectStageMessageLike[];
  notice?: string | null;
  waiting?: boolean;
};

/// Everything the session stage shows, with message bodies
/// reduced to lengths so signature building stays cheap on long
/// replies (no full-text clone/compare per snapshot).
export function directStageSignature(
  stage: DirectStageSnapshotLike
): string {
  return JSON.stringify({
    auth: stage.authState ?? null,
    lightweight: Boolean(stage.lightweightChat),
    mismatch: Boolean(stage.identityMismatch),
    quota: stage.quotaText ?? null,
    agent: stage.activeCueAgentUid ?? null,
    agents: stage.cueAgentIds ?? [],
    topic: stage.activeTopicId ?? null,
    archived: stage.archivedTopicCount ?? 0,
    notice: stage.notice ?? null,
    waiting: Boolean(stage.waiting),
    messages: stage.messages.map((m) => [
      m.id,
      m.status,
      m.content.length,
      m.error ?? null,
    ]),
  });
}

/// The subset that must render immediately: message set/status,
/// auth state, topic and agent selection. Content growth and
/// quota text are deliberately excluded.
export function directStageTerminalKey(
  stage: DirectStageSnapshotLike
): string {
  return JSON.stringify({
    auth: stage.authState ?? null,
    lightweight: Boolean(stage.lightweightChat),
    mismatch: Boolean(stage.identityMismatch),
    agent: stage.activeCueAgentUid ?? null,
    agents: stage.cueAgentIds ?? [],
    topic: stage.activeTopicId ?? null,
    archived: stage.archivedTopicCount ?? 0,
    waiting: Boolean(stage.waiting),
    messages: stage.messages.map((m) => [m.id, m.status, m.error ?? null]),
  });
}

export function directStageIsGenerating(
  stage: DirectStageSnapshotLike
): boolean {
  return stage.messages.some(
    (m) =>
      m.status === "sending" || m.status === "streaming" || m.status === "queued"
  );
}

export function shouldDeferDirectStageSnapshot(args: {
  prev: DirectStageSnapshotLike | null;
  next: DirectStageSnapshotLike;
  composerFocused: boolean;
}): boolean {
  const { prev, next, composerFocused } = args;
  if (!prev) return false;
  if (directStageSignature(prev) === directStageSignature(next)) {
    return true;
  }
  if (directStageTerminalKey(prev) !== directStageTerminalKey(next)) {
    return false;
  }
  // Only content/quota/notice-level change from here.
  return composerFocused || directStageIsGenerating(next);
}
