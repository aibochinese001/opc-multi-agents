// Unified account presence mapping: green dot, stage badge, and
// detail status all derive from this single decision so they can
// never disagree. Authenticated (web page verified usable / key
// cookie present) is green; quota, cookie expiry, and stale page
// errors are independent badges and never cover the green dot.
// Unknown is pending-verification (not green, not logged out);
// identity mismatch outranks everything and is neither.
export type AccountPresenceKind =
  | "online"
  | "low"
  | "limited"
  | "offline"
  | "unknown"
  | "mismatch";

export interface AccountPresenceInput {
  authState: string;
  identityMismatch?: boolean;
  hasPageError?: boolean;
  quotaStatus?: string;
  isCustom?: boolean;
}

export function accountPresenceKind(input: AccountPresenceInput): AccountPresenceKind {
  if (input.identityMismatch) return "mismatch";
  if (input.isCustom) return input.hasPageError ? "offline" : "online";
  if (input.authState === "logged_out") return "offline";
  if (input.authState === "authenticated") {
    if (input.quotaStatus === "critical") return "limited";
    if (input.quotaStatus === "low") return "low";
    return "online";
  }
  if (input.hasPageError) return "offline";
  return "unknown";
}

export function accountPresenceLabelKey(kind: AccountPresenceKind): string {
  switch (kind) {
    case "online":
      return "在线可聊";
    case "limited":
      return "已限额";
    case "low":
      return "偏低";
    case "offline":
      return "需重登";
    case "mismatch":
      return "身份不一致";
    default:
      return "待验证";
  }
}
