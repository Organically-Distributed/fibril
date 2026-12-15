// Leaves out the dashboard controls the signed-in caller holds no permission
// for. The server refuses those requests whatever the page shows, so this is
// a matter of not offering what would only fail.
//
// Markup states what a control needs:
//
//   data-needs="users.edit"                 one action
//   data-needs="settings.view users.edit"   any one of several
//   data-needs="delete" data-needs-topic="orders.eu" data-needs-group="g"
//                                           a data action on one queue or stream
//   data-locks="settings.edit"              a form that stays readable: its
//                                           fields are disabled and its submit
//                                           button left out
//
// An action that can be limited to some topics, when the control names no
// topic, is asked "on any topic at all". That suits a control whose topic is
// typed in afterwards. An empty `data-needs-topic` is read the same way. A
// trailing `!`, as in `access.edit!`, asks for the action without any limit
// instead, for an operation that covers everything.
//
// Nothing is hidden for the configured admin login or with admin auth off,
// since neither is subject to the access policy.

// Whether a control is permitted. `me` is the answer of
// /admin/api/access/me. `held` maps a data action to true or false for the
// control's topic, and is undefined when the control names no topic.
function accessPermitted(needs, me, held) {
  const actions = String(needs || "").split(/\s+/).filter(Boolean);
  if (!actions.length) return true;
  return actions.some((name) => {
    const everywhere = name.endsWith("!");
    const action = everywhere ? name.slice(0, -1) : name;
    if (me.actions && me.actions[action]) return true;
    if (everywhere) return false;
    // The administration actions have a dot in their name and are not
    // answered per topic.
    if (held && !action.includes(".")) return Boolean(held[action]);
    return Boolean(me.somewhere && me.somewhere[action]);
  });
}

// The key a queue or stream is asked about: `topic` or `topic/group`, the
// form a policy rule uses.
function accessResourceKey(topic, group) {
  if (!topic) return "";
  return group ? `${topic}/${group}` : topic;
}

if (typeof module !== "undefined") {
  module.exports = { accessPermitted, accessResourceKey };
}

if (typeof window !== "undefined" && typeof document !== "undefined") (() => {
  const root = document.documentElement;
  // Remembered for the tab so that a full page load hides the controls
  // before the first answer arrives, not after a visible moment.
  const HINT = "fibril-admin-limited";
  const REFRESH_MS = 30000;
  const RETRY_MS = 5000;
  const BATCH = 200;
  const later = window.__nativeSetTimeout || window.setTimeout.bind(window);

  let me = null;
  let fetchedAt = 0;
  let loading = false;
  // Resource key to the data actions held there.
  let topics = new Map();
  const wanted = new Set();
  let asking = false;
  let askAfter = 0;
  let observer = null;

  const hint = () => { try { return window.sessionStorage.getItem(HINT) === "1"; } catch { return false; } };
  const setHint = (on) => {
    try {
      if (on) window.sessionStorage.setItem(HINT, "1");
      else window.sessionStorage.removeItem(HINT);
    } catch { /* storage may be unavailable, the hint is only cosmetic */ }
  };

  if (hint()) root.classList.add("limited-access");

  function resourceOf(el) {
    if (!("needsTopic" in el.dataset)) return null;
    return accessResourceKey(el.dataset.needsTopic.trim(), (el.dataset.needsGroup || "").trim());
  }

  function lock(form, action) {
    form.querySelectorAll("input, select, textarea").forEach((field) => { field.disabled = true; });
    if (form.querySelector(":scope > .access-locked-note")) return;
    const note = document.createElement("p");
    note.className = "access-locked-note";
    note.textContent = `Shown read only. Changing this needs ${action}.`;
    form.prepend(note);
  }

  function apply() {
    if (!me) return;
    document.querySelectorAll("[data-needs], [data-locks]").forEach((el) => {
      const needs = el.dataset.needs ?? el.dataset.locks;
      const key = resourceOf(el);
      let held;
      if (key) {
        held = topics.get(key);
        if (!held) {
          // Stays hidden until the answer for its topic is in.
          wanted.add(key);
          return;
        }
      }
      const ok = accessPermitted(needs, me, held);
      if (ok !== el.hasAttribute("data-permitted")) el.toggleAttribute("data-permitted", ok);
      if (!ok && "locks" in el.dataset) lock(el, needs);
    });
    if (wanted.size) ask();
    if (Date.now() - fetchedAt > REFRESH_MS) load();
  }

  async function check(keys) {
    const found = new Map();
    for (let i = 0; i < keys.length; i += BATCH) {
      const response = await fetch("/admin/api/access/held", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ resources: keys.slice(i, i + BATCH) }),
      });
      if (!response.ok) throw new Error(`access check answered ${response.status}`);
      const answer = await response.json();
      for (const [key, held] of Object.entries(answer.resources || {})) found.set(key, held);
    }
    return found;
  }

  async function ask() {
    if (asking || Date.now() < askAfter) return;
    asking = true;
    const keys = [...wanted];
    try {
      const found = await check(keys);
      for (const key of keys) {
        wanted.delete(key);
        // A key the server did not answer is treated as holding nothing.
        topics.set(key, found.get(key) || {});
      }
    } catch {
      askAfter = Date.now() + RETRY_MS;
      later(apply, RETRY_MS);
    } finally {
      asking = false;
    }
    apply();
  }

  // The policy can change while a page is open, so the answers are fetched
  // again now and then. The previous ones stay in use until the new ones
  // arrive, which keeps controls from blinking on every refresh.
  async function load() {
    if (loading) return;
    loading = true;
    try {
      const response = await fetch("/admin/api/access/me");
      const answer = response.ok ? await response.json() : null;
      fetchedAt = Date.now();
      if (!answer || answer.operator) {
        me = null;
        setHint(false);
        root.classList.remove("limited-access");
        return;
      }
      const known = [...topics.keys()];
      const fresh = known.length ? await check(known).catch(() => null) : new Map();
      me = answer;
      if (fresh) topics = fresh;
      setHint(true);
      root.classList.add("limited-access");
      watch();
      apply();
    } catch {
      fetchedAt = Date.now();
    } finally {
      loading = false;
    }
  }

  // Pages draw their rows after loading data and redraw them on every
  // update, so the document is watched instead of asking each page to call
  // in. Observer callbacks run before the next paint: a redrawn control
  // whose answer is already known never shows in the wrong state.
  function watch() {
    if (observer || !document.body) return;
    observer = new MutationObserver(apply);
    observer.observe(document.body, {
      childList: true,
      subtree: true,
      attributes: true,
      attributeFilter: ["data-needs", "data-needs-topic", "data-needs-group", "data-locks"],
    });
  }

  window.fibrilAccess = { refresh: load };

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", load);
  else load();
})();
