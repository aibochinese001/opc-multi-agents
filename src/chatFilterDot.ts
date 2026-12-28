// Category-dot semantics: green = new messages, red = something
// needs attention; when both hold, the single dot is red (alert
// wins). On the selected category the green dot hides (you are
// already looking at it) but the red dot stays. Every category
// surface (mobile top bar, desktop left rail, DOM patch, pager)
// derives its dot from this one decision so they cannot disagree.
export type ChatFilterDotKind = "unread" | "alert" | null;

export interface ChatFilterDotInput {
  hasUnread: boolean;
  hasAlert: boolean;
  active?: boolean;
  unsupported?: boolean;
}

export function chatFilterDotKind(input: ChatFilterDotInput): ChatFilterDotKind {
  if (input.unsupported) return null;
  if (input.hasAlert) return "alert";
  if (input.hasUnread && !input.active) return "unread";
  return null;
}

// Chinese source string (translation key) naming the dot, for
// title / aria-label; empty when there is no dot.
export function chatFilterDotLabelKey(kind: ChatFilterDotKind): string {
  if (kind === "alert") return "有异常需处理";
  if (kind === "unread") return "有新消息";
  return "";
}

// Message display kinds that count as "needs attention" for the red
// dot: submission-unconfirmed and waiting-for-approval. Plain
// failures ("error") are deliberately excluded: an old failure
// would keep the dot lit forever with nothing left to act on.
export function isPendingAttentionKind(
  kind: string,
  tier?: UnconfirmedTier
): boolean {
  if (kind === "waiting_approval") return true;
  // Confirming (auto pull-back still in budget) is the system working,
  // not an anomaly: no red dot until it exhausts into pending.
  return kind === "unconfirmed" && tier !== "confirming";
}

// Four-tier status semantics for a settled submission-unconfirmed reply:
// "confirming" = still generating / auto pull-back in budget (calm blue,
// no red dot, no retry/abandon); "pending" = budget exhausted or no sync
// channel (amber, red dot, manual sync / verify / abandon).
export type UnconfirmedTier = "confirming" | "pending";

export interface UnconfirmedTierInput {
  autoSyncEligible: boolean;
  exhausted: boolean;
  needsAuth: boolean;
}

export function unconfirmedTier(input: UnconfirmedTierInput): UnconfirmedTier {
  return input.autoSyncEligible && !input.exhausted && !input.needsAuth
    ? "confirming"
    : "pending";
}
