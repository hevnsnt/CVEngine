// The WPScan token reminder (cveFeed.wp_token_nudge), drawn as a notice in the one status strip (statusstrip.js) so it takes no room of its own.
// It never blocks anything: the server shows it at most once a day, to people who can set the token, and "Hide for 30 days" hides it for a month.
// One primary button (Get a WPScan token, on WPScan's own site in a new tab), then Add token (where the token is entered) and the hide button.
import { setNotices } from "/staticfiles/cve/statusstrip.js";

const data = document.getElementById("wp-token-nudge-data");
const marker = document.querySelector("[data-wp-token-nudge]");
if (data && marker) {
  const nudge = JSON.parse(data.textContent);
  const el = (tag, cls, text, attrs) => {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text != null) n.textContent = text;
    if (attrs) for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v);
    return n;
  };
  const row = el("div", "sb-row sb-row-wpnudge");
  row.append(el("p", "sb-wpnudge", nudge.text));
  const actions = el("div", "sb-actions");
  actions.append(el("a", "btn sm", "Get a WPScan token", { href: nudge.register_url, target: "_blank", rel: "noopener" }));
  actions.append(el("a", "btn sm ghost", "Add token", { href: nudge.settings_url }));
  const csrf = marker.dataset.csrf || "";
  const form = el("form", null, null, { method: "post", action: nudge.post_url });
  form.append(el("input", null, null, { type: "hidden", name: "csrfmiddlewaretoken", value: csrf }));
  form.append(el("input", null, null, { type: "hidden", name: "action", value: "hide" }));
  form.append(el("input", null, null, { type: "hidden", name: "next", value: nudge.next }));
  form.append(el("button", "btn sm ghost", "Hide for 30 days", { type: "submit" }));
  actions.append(form);
  row.append(actions);
  // rank 2: a note, after any scanner or alert notice that needs the person now
  setNotices("wpnudge", [{ kind: "wpnudge", text: nudge.lead || nudge.text, rank: 2, node: row }]); // the strip's line; Details holds the sentence and the buttons
  // shown on this page: no other page shows it today (the server keeps the day; a failed post only means it may show once more)
  const seen = new URLSearchParams({ action: "seen", csrfmiddlewaretoken: csrf });
  fetch(nudge.post_url, { method: "POST", credentials: "same-origin", headers: { "X-CSRFToken": csrf }, body: seen }).catch(() => {});
}
