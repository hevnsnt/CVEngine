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
  const form = el("form", null, null, { method: "post", action: nudge.dismiss_url });
  form.append(el("input", null, null, { type: "hidden", name: "csrfmiddlewaretoken", value: marker.dataset.csrf || "" }));
  form.append(el("input", null, null, { type: "hidden", name: "next", value: nudge.next }));
  form.append(el("button", "btn sm ghost", "Hide for 30 days", { type: "submit" }));
  actions.append(form);
  row.append(actions);
  // rank 2: a note, after any scanner or alert notice that needs the person now
  setNotices("wpnudge", [{ kind: "wpnudge", text: nudge.text, rank: 2, node: row }]);
}
