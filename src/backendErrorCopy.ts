// Last-resort scrub for backend error copy shown on message cards:
// a raw transport error can embed the full request URL (query
// tokens included). The backend now sanitizes at the source; this
// keeps persisted/legacy errors from ever rendering a URL either.
export function stripBackendErrorUrls(error: string): string {
  return error
    .replace(/\b(?:https?|wss?):\/\/[^\s)）\]】"'<>|，。；、]+/gi, "")
    .replace(/\s*for url\s*\(\s*\)/gi, "")
    .replace(/\(\s*\)/g, "")
    .replace(/（\s*）/g, "")
    .replace(/\s+([:：，,。；;）)])/g, "$1")
    .replace(/([（(])\s+/g, "$1")
    .replace(/[ \t]{2,}/g, " ")
    .trim();
}
