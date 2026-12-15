// Pure helpers for the access page: turning policy documents into form
// text and back, and building the draft a check or a dry run is answered
// from. Kept free of DOM access so the node tests can load the file as is.

const ACCESS_DATA_ACTIONS = [
  "publish", "consume", "declare", "delete", "purge", "replay", "view", "read",
];
const ACCESS_ADMIN_ACTIONS = [
  "settings.view", "settings.edit", "users.edit", "access.edit",
  "cluster.view", "cluster.manage", "attention.note",
];

// A rule arrives as a line or as a table. The form edits lines only, so a
// table is shown in the equivalent line form and saved back as a line.
function accessRuleLine(rule) {
  if (typeof rule === "string") return rule.trim();
  const actions = (rule?.actions || []).join(", ");
  const resources = (rule?.resources || []).join(", ");
  return resources ? `${actions}: ${resources}` : actions;
}

function accessRulesText(rules) {
  return (rules || []).map(accessRuleLine).join("\n");
}

// One rule per line. Blank lines are dropped so a trailing newline does not
// become an empty rule the broker would refuse.
function accessParseRules(text) {
  return String(text || "")
    .split("\n")
    .map((line) => line.trim())
    .filter((line) => line.length > 0);
}

function accessRoleSpec(allowText, denyText) {
  const spec = {};
  const allow = accessParseRules(allowText);
  const deny = accessParseRules(denyText);
  if (allow.length) spec.allow = allow;
  if (deny.length) spec.deny = deny;
  return spec;
}

function accessCopy(doc) {
  return {
    roles: { ...(doc?.roles || {}) },
    users: { ...(doc?.users || {}) },
  };
}

function accessWithRole(doc, name, spec) {
  const next = accessCopy(doc);
  next.roles[name] = spec;
  return next;
}

// Mirrors the API: an empty role list removes the user from the policy.
function accessWithUser(doc, user, roles) {
  const next = accessCopy(doc);
  if (roles.length) next.users[user] = [...roles];
  else delete next.users[user];
  return next;
}

function accessUsersOfRole(doc, role) {
  return Object.entries(doc?.users || {})
    .filter(([, roles]) => roles.includes(role))
    .map(([user]) => user)
    .sort();
}

// A first policy that keeps the given user in full control. Without a user
// the list stays empty and the broker's lockout check decides whether the
// document can be saved.
function accessStarterPolicy(user) {
  return {
    roles: { admin: { allow: ["*"] } },
    users: user ? { [user]: ["admin"] } : {},
  };
}

function accessIsDataAction(action) {
  return ACCESS_DATA_ACTIONS.includes(action);
}

// ---------------------------------------------------------------------
// The role editor's model. A role's rule lines are sorted into the parts
// the editor has controls for:
//
//   full    the bare `*` allow rule: every action, administration included
//   rules   data actions on topic patterns, one editor row each
//   admin   administration actions, each off, allowed or denied
//   edit    patterns limiting `access.edit`, empty for the whole policy
//   other   lines the controls cannot express, kept word for word
//
// Splitting a line that mixes data and administration actions keeps its
// meaning, since every rule of a role is checked independently.

const ACCESS_ACTION_HINTS = {
  publish: "Publish and delayed publish",
  consume: "Subscribe, and settle that subscription's deliveries",
  declare: "Create queues, groups and streams, and change their settings",
  delete: "Delete queues and streams",
  purge: "Empty a queue",
  replay: "Replay or move dead-lettered messages",
  view: "See a topic's name, settings and metrics",
  read: "Read stored payloads outside a subscription",
};

const ACCESS_ADMIN_LABELS = {
  "settings.view": "View runtime settings",
  "settings.edit": "Change runtime settings",
  "users.edit": "Create, change and remove users",
  "access.edit": "Change the access policy",
  "cluster.view": "See the overview, cluster, connections and activity",
  "cluster.manage": "Drain, membership and recovery",
  "attention.note": "Write notes on attention items",
};

const ACCESS_ADMIN_WORDS = {
  "settings.view": "view runtime settings",
  "settings.edit": "change runtime settings",
  "users.edit": "manage users",
  "access.edit": "change the access policy",
  "cluster.view": "see the state of the cluster",
  "cluster.manage": "manage the cluster",
  "attention.note": "write attention notes",
};

// Starting points for a new role. A pattern is left empty where the role
// needs a namespace only its author knows.
const ACCESS_TEMPLATES = {
  writer: { label: "Writer", rules: [{ deny: false, actions: ["publish", "declare"], patterns: [""] }] },
  reader: { label: "Reader", rules: [{ deny: false, actions: ["consume", "view", "read"], patterns: [""] }] },
  owner: { label: "Team owner", rules: [{ deny: false, actions: [...ACCESS_DATA_ACTIONS], patterns: [""] }] },
  observer: { label: "Observer", rules: [{ deny: false, actions: ["view"], patterns: ["**"] }], admin: { "settings.view": "allow" } },
  administrator: { label: "Administrator", full: true },
};

function accessSplitRule(line) {
  const text = accessRuleLine(line);
  const colon = text.indexOf(":");
  const list = (part) => part.split(",").map((item) => item.trim()).filter(Boolean);
  return colon < 0
    ? { actions: list(text), resources: [] }
    : { actions: list(text.slice(0, colon)), resources: list(text.slice(colon + 1)) };
}

function accessEmptyModel() {
  return { full: false, rules: [], admin: {}, edit: [], other: { allow: [], deny: [] } };
}

function accessRoleModel(spec) {
  const model = accessEmptyModel();
  // `access.edit` without a pattern covers the whole policy and absorbs
  // any narrower line next to it.
  let editEverything = false;
  for (const effect of ["allow", "deny"]) {
    for (const rule of spec?.[effect] || []) {
      const line = accessRuleLine(rule);
      const { actions, resources } = accessSplitRule(line);
      const every = actions.includes("*");
      const named = actions.filter((action) => action !== "*");
      const known = named.every((a) => ACCESS_DATA_ACTIONS.includes(a) || ACCESS_ADMIN_ACTIONS.includes(a));
      const admin = named.filter((a) => ACCESS_ADMIN_ACTIONS.includes(a));
      const data = every && resources.length
        ? [...ACCESS_DATA_ACTIONS]
        : ACCESS_DATA_ACTIONS.filter((a) => named.includes(a));
      const fits = actions.length > 0 && known
        && !(every && !resources.length && effect === "deny")
        && !(data.length && !resources.length && !every)
        && !(resources.length && admin.some((a) => a !== "access.edit"))
        && admin.every((a) => !model.admin[a] || model.admin[a] === effect);
      if (!fits) {
        model.other[effect].push(line);
        continue;
      }
      if (every && !resources.length) {
        model.full = true;
        continue;
      }
      if (data.length) model.rules.push({ deny: effect === "deny", actions: data, patterns: [...resources] });
      for (const action of admin) {
        model.admin[action] = effect;
        if (action !== "access.edit") continue;
        if (resources.length) model.edit.push(...resources);
        else editEverything = true;
      }
    }
  }
  if (editEverything) model.edit = [];
  return model;
}

function accessModelSpec(model) {
  const lists = { allow: [], deny: [] };
  if (model.full) lists.allow.push("*");
  for (const rule of model.rules) {
    const actions = ACCESS_DATA_ACTIONS.filter((a) => rule.actions.includes(a));
    const patterns = rule.patterns.map((p) => p.trim()).filter(Boolean);
    const names = actions.length === ACCESS_DATA_ACTIONS.length ? "*" : actions.join(", ");
    lists[rule.deny ? "deny" : "allow"].push(`${names}: ${patterns.join(", ")}`);
  }
  const edit = model.edit.map((p) => p.trim()).filter(Boolean);
  for (const effect of ["allow", "deny"]) {
    const plain = ACCESS_ADMIN_ACTIONS.filter((a) =>
      model.admin[a] === effect && !(a === "access.edit" && edit.length));
    if (plain.length) lists[effect].push(plain.join(", "));
    if (model.admin["access.edit"] === effect && edit.length) {
      lists[effect].push(`access.edit: ${edit.join(", ")}`);
    }
    lists[effect].push(...model.other[effect].map((line) => line.trim()).filter(Boolean));
  }
  const spec = {};
  if (lists.allow.length) spec.allow = lists.allow;
  if (lists.deny.length) spec.deny = lists.deny;
  return spec;
}

// What stops the model from being saved, in the editor's own terms. The
// broker validates again, this only catches the half-filled row early.
function accessModelProblems(model) {
  const problems = [];
  model.rules.forEach((rule, index) => {
    const patterns = rule.patterns.map((p) => p.trim()).filter(Boolean);
    if (!rule.actions.length) problems.push(`Rule ${index + 1} has no action selected.`);
    if (!patterns.length) problems.push(`Rule ${index + 1} needs a topic pattern.`);
    for (const pattern of patterns) {
      const problem = accessPatternProblem(pattern);
      if (problem) problems.push(`Rule ${index + 1}, pattern ${pattern}: ${problem}.`);
    }
  });
  for (const pattern of model.edit.map((p) => p.trim()).filter(Boolean)) {
    const problem = accessPatternProblem(pattern);
    if (problem) problems.push(`Policy editing scope ${pattern}: ${problem}.`);
  }
  return problems;
}

// The same grammar the broker enforces, so a typo shows while typing.
function accessPatternProblem(pattern) {
  const parts = pattern.split("/");
  if (parts.length > 2) return "only one / is allowed, between topic and group";
  if (parts.length === 2 && !parts[1]) return "the group after / is empty";
  for (const part of parts) {
    const segments = part.split(".");
    if (segments.some((segment) => !segment)) return "a name segment is empty";
    if (segments.filter((segment) => segment === "**").length > 1) return "only one ** is allowed per part";
    for (const segment of segments) {
      if (segment === "**") continue;
      if (segment.includes("**")) return "** must stand alone between dots";
      if ((segment.match(/\*/g) || []).length > 1) return "only one * is allowed per segment";
      const bad = segment.replace(/[a-z0-9_*-]/g, "");
      if (bad) return `"${bad[0]}" is not allowed, names use lowercase letters, digits, dots, _ and -`;
    }
  }
  return "";
}

function accessSegmentMatches(pattern, segment) {
  const star = pattern.indexOf("*");
  if (star < 0) return pattern === segment;
  const prefix = pattern.slice(0, star);
  const suffix = pattern.slice(star + 1);
  return segment.length >= prefix.length + suffix.length
    && segment.startsWith(prefix) && segment.endsWith(suffix);
}

function accessPartMatches(pattern, name) {
  const want = pattern.split(".");
  const have = name.split(".");
  const wild = want.indexOf("**");
  if (wild < 0) {
    return want.length === have.length && want.every((p, i) => accessSegmentMatches(p, have[i]));
  }
  const head = want.slice(0, wild);
  const tail = want.slice(wild + 1);
  if (have.length < head.length + tail.length) return false;
  const offset = have.length - tail.length;
  return head.every((p, i) => accessSegmentMatches(p, have[i]))
    && tail.every((p, i) => accessSegmentMatches(p, have[offset + i]));
}

// Which of the given topics a pattern covers. The group part is left out:
// the hint answers "which topics does this reach", not which groups.
function accessMatchingTopics(pattern, topics) {
  const topicPart = pattern.trim().split("/")[0];
  if (!topicPart || accessPatternProblem(pattern.trim())) return [];
  return topics.filter((topic) => accessPartMatches(topicPart, topic));
}

function accessJoinWords(items, last) {
  if (items.length < 2) return items.join("");
  return `${items.slice(0, -1).join(", ")} ${last} ${items[items.length - 1]}`;
}

function accessPatternWords(pattern) {
  const [topic, group] = pattern.trim().split("/");
  let words;
  if (topic === "**") words = "any topic";
  else if (topic.endsWith(".**") && !topic.slice(0, -3).includes("*")) words = `${topic.slice(0, -3)} and everything under it`;
  else if (topic.endsWith(".*") && !topic.slice(0, -2).includes("*")) words = `topics directly under ${topic.slice(0, -2)}`;
  else if (topic.includes("*")) words = `topics matching ${topic}`;
  else words = topic;
  if (group && group !== "*" && group !== "**") {
    words += group.includes("*") ? `, groups matching ${group}` : `, group ${group}`;
  }
  return words;
}

// The role in sentences, one per rule, so the author can read back what
// the switches add up to.
function accessRoleSentences(model) {
  const out = [];
  if (model.full) out.push("May do everything, administration included.");
  for (const rule of model.rules) {
    const patterns = rule.patterns.map((p) => p.trim()).filter(Boolean);
    const all = rule.actions.length === ACCESS_DATA_ACTIONS.length;
    const actions = ACCESS_DATA_ACTIONS.filter((a) => rule.actions.includes(a));
    const what = all
      ? (rule.deny ? "anything" : "use every data action")
      : actions.length ? accessJoinWords(actions, rule.deny ? "or" : "and") : "(no action yet)";
    const where = patterns.length ? accessJoinWords(patterns.map(accessPatternWords), "and") : "(no topic yet)";
    out.push(rule.deny ? `May never ${all ? "do " : ""}${what} on ${where}.` : `May ${what} on ${where}.`);
  }
  const edit = model.edit.map((p) => p.trim()).filter(Boolean);
  for (const effect of ["allow", "deny"]) {
    const words = ACCESS_ADMIN_ACTIONS.filter((a) => model.admin[a] === effect).map((a) =>
      a === "access.edit" && edit.length
        ? `change roles that stay within ${accessJoinWords(edit.map(accessPatternWords), "and")}`
        : ACCESS_ADMIN_WORDS[a]);
    if (!words.length) continue;
    out.push(effect === "allow"
      ? `May ${accessJoinWords(words, "and")}.`
      : `May never ${accessJoinWords(words, "or")}.`);
  }
  const extra = model.other.allow.length + model.other.deny.length;
  if (extra) out.push(`Plus ${extra} rule${extra > 1 ? "s" : ""} written by hand.`);
  if (!out.length) out.push("Grants nothing yet.");
  return out;
}

function accessTemplateModel(key) {
  const template = ACCESS_TEMPLATES[key];
  const model = accessEmptyModel();
  if (!template) return model;
  model.full = Boolean(template.full);
  model.rules = (template.rules || []).map((rule) => ({
    deny: rule.deny, actions: [...rule.actions], patterns: [...rule.patterns],
  }));
  model.admin = { ...(template.admin || {}) };
  return model;
}

// What changes when `to` replaces `from`, one line per role or user. Used
// to show what a rollback would do before it is done.
function accessPolicyDiff(from, to) {
  if (!from && !to) return ["Nothing: access control is off in both."];
  if (!to) return ["Turns access control off. Every user may then do everything."];
  if (!from) {
    const roles = Object.keys(to.roles || {}).length;
    const users = Object.keys(to.users || {}).length;
    return [`Turns access control on, with ${roles} role${roles === 1 ? "" : "s"} and ${users} user${users === 1 ? "" : "s"}.`];
  }
  const lines = [];
  const normal = (spec) => JSON.stringify(accessModelSpec(accessRoleModel(spec || {})));
  const roleNames = [...new Set([...Object.keys(from.roles || {}), ...Object.keys(to.roles || {})])].sort();
  for (const name of roleNames) {
    const before = from.roles?.[name];
    const after = to.roles?.[name];
    if (!before) lines.push(`Adds role ${name}.`);
    else if (!after) lines.push(`Removes role ${name}.`);
    else if (normal(before) !== normal(after)) lines.push(`Changes role ${name}.`);
  }
  const userNames = [...new Set([...Object.keys(from.users || {}), ...Object.keys(to.users || {})])].sort();
  for (const name of userNames) {
    const before = [...(from.users?.[name] || [])].sort();
    const after = [...(to.users?.[name] || [])].sort();
    if (before.join() === after.join()) continue;
    if (!before.length) lines.push(`Gives ${name} the roles ${after.join(", ")}.`);
    else if (!after.length) lines.push(`Removes ${name} from the policy.`);
    else lines.push(`Changes the roles of ${name} from ${before.join(", ")} to ${after.join(", ")}.`);
  }
  return lines.length ? lines : ["Nothing: the two versions are the same."];
}

// One row of the effective access table: a state per data action and the
// deny rules in words. "part" marks an action that holds on the pattern
// except where a deny rule cuts into it, so a row never reads as wider than
// the user's access is.
function accessGrantView(grant) {
  const where = (denial) => (denial.pattern ? `on ${denial.pattern}` : "everywhere");
  const cells = {};
  for (const action of ACCESS_DATA_ACTIONS) {
    cells[action] = grant.actions.includes(action)
      ? { state: "yes", why: `Allowed on ${grant.pattern}.` }
      : { state: "none", why: "No rule allows it here." };
  }
  const notes = [];
  for (const denial of grant.except || []) {
    for (const action of denial.actions) {
      if (cells[action]?.state === "yes" || cells[action]?.state === "part") {
        const earlier = cells[action].state === "part" ? `${cells[action].why} ` : "";
        cells[action] = { state: "part", why: `${earlier}Not ${where(denial)}, denied by role ${denial.role}.` };
      }
    }
    notes.push(`Except ${accessJoinWords(denial.actions, "and")} ${where(denial)}, denied by role ${denial.role}.`);
  }
  for (const denial of grant.denied || []) {
    for (const action of denial.actions) {
      cells[action] = { state: "no", why: `Allowed by a rule, then denied ${where(denial)} by role ${denial.role}.` };
    }
    notes.push(`${accessJoinWords(denial.actions, "and")} denied ${where(denial)} by role ${denial.role}.`
      .replace(/^./, (c) => c.toUpperCase()));
  }
  return { cells, notes };
}

if (typeof module !== "undefined") {
  module.exports = {
    ACCESS_DATA_ACTIONS, ACCESS_ADMIN_ACTIONS, ACCESS_TEMPLATES, accessRuleLine, accessRulesText,
    accessParseRules, accessRoleSpec, accessCopy, accessWithRole, accessWithUser,
    accessUsersOfRole, accessStarterPolicy, accessIsDataAction,
    accessSplitRule, accessEmptyModel, accessRoleModel, accessModelSpec, accessModelProblems,
    accessPatternProblem, accessMatchingTopics, accessPatternWords, accessRoleSentences,
    accessTemplateModel, accessPolicyDiff, accessGrantView,
  };
}
