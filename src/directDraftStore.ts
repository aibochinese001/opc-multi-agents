// Direct (lightweight single-chat) composer draft + scroll
// persistence.
//
// The native direct stage keeps drafts only in memory, so an
// Android process kill while typing loses the unsent text and the
// reading position. Drafts are stored per account
// (`providerId:uuid`) and scroll positions per chat scroll key
// (`direct:providerId:uuid`) in localStorage, restored by simply
// filling the composer / scroll container on the next open. A
// restored draft is never auto-sent.
//
// Storage is injectable so the parse/prune rules are unit-testable
// without a DOM.

export type DraftStorage = Pick<Storage, "getItem" | "setItem" | "removeItem">;

export const DIRECT_DRAFTS_KEY = "maam.directDrafts.v1";
export const DIRECT_SCROLL_KEY = "maam.directScroll.v1";
export const DIRECT_DRAFT_MAX_AGE_MS = 30 * 24 * 60 * 60 * 1000;
export const DIRECT_DRAFT_MAX_ENTRIES = 50;
export const DIRECT_DRAFT_MAX_CHARS = 50_000;

export type DirectDraftEntry = { text: string; updatedAt: number };
export type DirectScrollEntry = {
  scrollTop: number;
  atBottom: boolean;
  updatedAt: number;
};

function defaultStorage(): DraftStorage | null {
  try {
    return typeof localStorage !== "undefined" ? localStorage : null;
  } catch {
    return null;
  }
}

function parseRecord(raw: string | null): Record<string, unknown> {
  if (!raw) return {};
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>;
    }
  } catch {
    // Corrupt storage: start clean rather than breaking the stage.
  }
  return {};
}

/// Keep the newest `maxEntries`, dropping expired ones. Entries
/// without a usable timestamp are treated as expired.
export function pruneEntries<T extends { updatedAt: number }>(
  entries: Record<string, T>,
  now: number,
  maxAgeMs: number,
  maxEntries: number
): Record<string, T> {
  const kept = Object.entries(entries)
    .filter(
      ([, entry]) =>
        entry &&
        typeof entry.updatedAt === "number" &&
        now - entry.updatedAt <= maxAgeMs
    )
    .sort((a, b) => b[1].updatedAt - a[1].updatedAt)
    .slice(0, maxEntries);
  return Object.fromEntries(kept);
}

export function loadDirectDraftEntries(
  storage: DraftStorage | null = defaultStorage(),
  now: number = Date.now()
): Record<string, DirectDraftEntry> {
  if (!storage) return {};
  const raw = parseRecord(storage.getItem(DIRECT_DRAFTS_KEY));
  const entries: Record<string, DirectDraftEntry> = {};
  for (const [key, value] of Object.entries(raw)) {
    const entry = value as Partial<DirectDraftEntry> | null;
    if (
      entry &&
      typeof entry.text === "string" &&
      entry.text.length > 0 &&
      typeof entry.updatedAt === "number"
    ) {
      entries[key] = {
        text: entry.text.slice(0, DIRECT_DRAFT_MAX_CHARS),
        updatedAt: entry.updatedAt,
      };
    }
  }
  return pruneEntries(
    entries,
    now,
    DIRECT_DRAFT_MAX_AGE_MS,
    DIRECT_DRAFT_MAX_ENTRIES
  );
}

/// Draft texts keyed by `providerId:uuid`, for seeding the
/// in-memory composer draft map at startup.
export function loadDirectDrafts(
  storage: DraftStorage | null = defaultStorage(),
  now: number = Date.now()
): Record<string, string> {
  const drafts: Record<string, string> = {};
  for (const [key, entry] of Object.entries(
    loadDirectDraftEntries(storage, now)
  )) {
    drafts[key] = entry.text;
  }
  return drafts;
}

/// Persist the whole in-memory draft map. Empty drafts are dropped
/// (a sent or cleared composer must not resurrect). Returns false
/// when storage is unavailable/full; the in-memory draft remains.
export function saveDirectDrafts(
  drafts: Record<string, string>,
  storage: DraftStorage | null = defaultStorage(),
  now: number = Date.now()
): boolean {
  if (!storage) return false;
  const previous = loadDirectDraftEntries(storage, now);
  const entries: Record<string, DirectDraftEntry> = {};
  for (const [key, text] of Object.entries(drafts)) {
    if (!text) continue;
    const clipped = text.slice(0, DIRECT_DRAFT_MAX_CHARS);
    entries[key] = {
      text: clipped,
      // Keep the original timestamp for unchanged drafts so the
      // age prune measures from when the text was written.
      updatedAt:
        previous[key]?.text === clipped ? previous[key].updatedAt : now,
    };
  }
  const pruned = pruneEntries(
    entries,
    now,
    DIRECT_DRAFT_MAX_AGE_MS,
    DIRECT_DRAFT_MAX_ENTRIES
  );
  try {
    if (Object.keys(pruned).length === 0) {
      storage.removeItem(DIRECT_DRAFTS_KEY);
    } else {
      storage.setItem(DIRECT_DRAFTS_KEY, JSON.stringify(pruned));
    }
    return true;
  } catch {
    return false;
  }
}

export function loadDirectScrollEntries(
  storage: DraftStorage | null = defaultStorage(),
  now: number = Date.now()
): Record<string, DirectScrollEntry> {
  if (!storage) return {};
  const raw = parseRecord(storage.getItem(DIRECT_SCROLL_KEY));
  const entries: Record<string, DirectScrollEntry> = {};
  for (const [key, value] of Object.entries(raw)) {
    if (!key.startsWith("direct:")) continue;
    const entry = value as Partial<DirectScrollEntry> | null;
    if (
      entry &&
      typeof entry.scrollTop === "number" &&
      Number.isFinite(entry.scrollTop) &&
      entry.scrollTop >= 0 &&
      typeof entry.updatedAt === "number"
    ) {
      entries[key] = {
        scrollTop: entry.scrollTop,
        atBottom: entry.atBottom !== false,
        updatedAt: entry.updatedAt,
      };
    }
  }
  return pruneEntries(
    entries,
    now,
    DIRECT_DRAFT_MAX_AGE_MS,
    DIRECT_DRAFT_MAX_ENTRIES
  );
}

/// Persist direct-chat scroll positions from the in-memory scroll
/// map; group positions stay session-only.
export function saveDirectScrollEntries(
  states: Record<string, { scrollTop: number; atBottom: boolean }>,
  storage: DraftStorage | null = defaultStorage(),
  now: number = Date.now()
): boolean {
  if (!storage) return false;
  const entries: Record<string, DirectScrollEntry> = {};
  for (const [key, state] of Object.entries(states)) {
    if (!key.startsWith("direct:")) continue;
    if (!state || !Number.isFinite(state.scrollTop) || state.scrollTop < 0) {
      continue;
    }
    entries[key] = {
      scrollTop: state.scrollTop,
      atBottom: Boolean(state.atBottom),
      updatedAt: now,
    };
  }
  const pruned = pruneEntries(
    entries,
    now,
    DIRECT_DRAFT_MAX_AGE_MS,
    DIRECT_DRAFT_MAX_ENTRIES
  );
  try {
    if (Object.keys(pruned).length === 0) {
      storage.removeItem(DIRECT_SCROLL_KEY);
    } else {
      storage.setItem(DIRECT_SCROLL_KEY, JSON.stringify(pruned));
    }
    return true;
  } catch {
    return false;
  }
}
