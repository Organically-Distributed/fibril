// Pure helpers for the access page: turning policy documents into form
// text and back, and building the draft a check or a dry run is answered
// from. Kept free of DOM access so the node tests can load the file as is.

const ACCESS_DATA_ACTIONS = [
  "publish", "consume", "declare", "delete", "purge", "replay", "view", "read",
];
const ACCESS_ADMIN_ACTIONS = [
  "settings.view", "settings.edit", "users.edit", "access.edit",
  "cluster.manage", "attention.note",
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

if (typeof module !== "undefined") {
  module.exports = {
    ACCESS_DATA_ACTIONS, ACCESS_ADMIN_ACTIONS, accessRuleLine, accessRulesText,
    accessParseRules, accessRoleSpec, accessCopy, accessWithRole, accessWithUser,
    accessUsersOfRole, accessStarterPolicy, accessIsDataAction,
  };
}
