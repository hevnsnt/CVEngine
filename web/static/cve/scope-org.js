// Runs in <head>, before any page script. On an All projects page (<html data-scope-org>, "" for every organization) the organization the
// page shows goes on every request the page makes for All projects (?project=_all, /projects/_all/, /cve/_all/) and on every link it follows
// to such a page, unless the address already names one. The server also remembers the choice in the browser session, but that session is
// shared by every tab and is only the fallback for an address that names no organization: naming it keeps each request to the scope the
// page's heading shows, in this tab, whatever another tab or an older request did to the session.
(function () {
  var ALL = "_all";

  function isAllScope(url) {
    return /(^|\/)projects\/_all(\/|$)/.test(url.pathname) || /^\/cve\/_all(\/|$)/.test(url.pathname) || url.searchParams.get("project") === ALL;
  }

  // ``href`` with ?org=``org`` added when it is a same-origin address of All projects that names no organization; anything else unchanged.
  // A relative address stays relative, so a caller that compares or logs it sees the form it wrote.
  function withOrg(href, org, base) {
    if (org === null || org === undefined || href === null || href === undefined) return href;
    var raw = String(href);
    var url;
    try {
      url = new URL(raw, base);
    } catch (e) {
      return href;
    }
    if (url.origin !== new URL(base).origin || !isAllScope(url) || url.searchParams.has("org")) return href;
    url.searchParams.set("org", org);
    return /^[a-z][a-z0-9+.-]*:/i.test(raw) || raw.indexOf("//") === 0 ? url.href : url.pathname + url.search + url.hash;
  }

  var root = document.documentElement;
  var org = root.hasAttribute("data-scope-org") ? root.getAttribute("data-scope-org") || "" : null; // null: not an All projects page
  var here = function () {
    return window.location.href;
  };
  window.cveScopeOrg = {
    org: org,
    withOrg: withOrg,
    href: function (h) {
      return withOrg(h, org, here());
    },
  };
  if (org === null) return;

  var send = window.fetch;
  if (typeof send === "function") {
    window.fetch = function (input, init) {
      if (typeof input === "string" || (typeof URL !== "undefined" && input instanceof URL)) {
        input = withOrg(String(input), org, here());
      } else if (input && typeof input.url === "string" && typeof Request !== "undefined" && input instanceof Request) {
        var moved = withOrg(input.url, org, here());
        if (moved !== input.url) input = new Request(moved, input);
      }
      return send.call(this, input, init);
    };
  }

  // A link followed from this page (a rail entry, a threat link, a row) keeps the organization too.
  var follow = function (e) {
    var a = e.target && e.target.closest ? e.target.closest("a[href]") : null;
    if (!a) return;
    var raw = a.getAttribute("href");
    var moved = withOrg(raw, org, here());
    if (moved !== raw) a.setAttribute("href", moved);
  };
  document.addEventListener("click", follow, true);
  document.addEventListener("auxclick", follow, true);
})();
