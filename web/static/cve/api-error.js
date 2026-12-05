// What a person reads when an API call fails. The server's JSON may carry a human sentence (`message`, or Django REST's `detail`) and a
// machine code (`error`, `code`) meant for scripts. The sentence is shown when there is one; a code such as "updates_managed" or
// "reauth_needed" is never shown on its own, and when nothing readable came back the page says what happened in a plain sentence.
// No imports, so any page script (module or not) can use it.

// A bare code: one token of lowercase letters, digits and _ . : - with no spaces ("updates_managed", "forbidden", "not_linked").
const CODE = /^[a-z][a-z0-9]*(?:[_.:-][a-z0-9]+)*$/;

export function isBareCode(text) {
  return typeof text === "string" && CODE.test(text.trim());
}

// A sentence a person can read: a non-empty string that is not a bare code.
const readable = (value) => (typeof value === "string" && value.trim() && !isBareCode(value) ? value.trim() : "");

// The plain sentence for a status when the answer held nothing readable.
export function statusSentence(status) {
  const s = Number(status) || 0;
  if (s === 400) return "The server could not accept that request. Check the values and try again.";
  if (s === 401) return "Your session has ended. Sign in again and retry.";
  if (s === 403) return "This action is not available to you on this server.";
  if (s === 404) return "That item was not found. It may have been removed.";
  if (s === 405) return "This action is not available here.";
  if (s === 409) return "This could not be done because something changed meanwhile. Reload the page and try again.";
  if (s === 413) return "That upload is too large.";
  if (s === 429) return "Too many requests at once. Wait a moment and try again.";
  if (s === 503) return "The server is busy or being updated. Try again in a minute.";
  if (s >= 500) return "The server could not complete this request. Try again in a minute.";
  if (s) return `The request did not go through (status ${s}).`;
  return "The request did not go through. Check your connection and try again.";
}

// The text to show for a failed answer: `message`, then `detail`, then `error` when it is a sentence, else the status sentence.
export function apiErrorText(data, status) {
  const d = data && typeof data === "object" ? data : {};
  return readable(d.message) || readable(d.detail) || readable(d.error) || statusSentence(status);
}

// A message already in hand (an Error's text, a toast's words): a bare code or an empty value becomes the plain fallback sentence.
export function readableMessage(text, status) {
  const own = readable(typeof text === "string" ? text : "");
  if (own) return own;
  return status ? statusSentence(status) : "This action could not be completed. Reload the page and try again.";
}
