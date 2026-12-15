import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const access = require('../admin-ui/js/access-policy.js');

test('a table rule is shown in its line form', () => {
  assert.equal(access.accessRuleLine(' publish: orders.** '), 'publish: orders.**');
  assert.equal(
    access.accessRuleLine({ actions: ['publish', 'consume'], resources: ['a.*', 'b'] }),
    'publish, consume: a.*, b',
  );
  assert.equal(access.accessRuleLine({ actions: ['view'] }), 'view');
});

test('rule text round-trips and drops blank lines', () => {
  const rules = ['publish: orders.**', { actions: ['view'] }];
  const text = access.accessRulesText(rules);
  assert.equal(text, 'publish: orders.**\nview');
  assert.deepEqual(access.accessParseRules(`${text}\n\n  \n`), ['publish: orders.**', 'view']);
});

test('an empty rule list is left out of the role', () => {
  assert.deepEqual(access.accessRoleSpec('view\n', ''), { allow: ['view'] });
  assert.deepEqual(access.accessRoleSpec('', ' *: audit.** '), { deny: ['*: audit.**'] });
  assert.deepEqual(access.accessRoleSpec('', ''), {});
});

test('draft edits leave the saved policy untouched', () => {
  const saved = { roles: { a: { allow: ['view'] } }, users: { pat: ['a'] } };
  const withRole = access.accessWithRole(saved, 'b', { allow: ['publish: x'] });
  assert.deepEqual(Object.keys(withRole.roles), ['a', 'b']);
  const withUser = access.accessWithUser(withRole, 'pat', ['a', 'b']);
  assert.deepEqual(withUser.users.pat, ['a', 'b']);
  assert.deepEqual(saved, { roles: { a: { allow: ['view'] } }, users: { pat: ['a'] } });
});

test('an empty role list removes the user, as the API does', () => {
  const saved = { roles: { a: {} }, users: { pat: ['a'], bob: ['a'] } };
  assert.deepEqual(access.accessWithUser(saved, 'pat', []).users, { bob: ['a'] });
});

test('a draft can start from no policy', () => {
  assert.deepEqual(access.accessWithRole(null, 'a', {}), { roles: { a: {} }, users: {} });
});

test('users of a role are listed in order', () => {
  const doc = { roles: {}, users: { zoe: ['a'], amy: ['a', 'b'], bob: ['b'] } };
  assert.deepEqual(access.accessUsersOfRole(doc, 'a'), ['amy', 'zoe']);
  assert.deepEqual(access.accessUsersOfRole(null, 'a'), []);
});

test('the starter policy keeps its owner in full control', () => {
  assert.deepEqual(access.accessStarterPolicy('alice'), {
    roles: { admin: { allow: ['*'] } },
    users: { alice: ['admin'] },
  });
  assert.deepEqual(access.accessStarterPolicy('').users, {});
});

test('data actions need a topic, administration actions do not', () => {
  assert.equal(access.accessIsDataAction('publish'), true);
  assert.equal(access.accessIsDataAction('access.edit'), false);
  assert.equal(access.ACCESS_DATA_ACTIONS.length + access.ACCESS_ADMIN_ACTIONS.length, 15);
});

const roundTrip = (spec) => access.accessModelSpec(access.accessRoleModel(spec));

test('rule lines sort into the editor parts', () => {
  const model = access.accessRoleModel({
    allow: ['publish, declare: orders.**', 'view, settings.view: **', 'access.edit: payments.**'],
    deny: ['*: orders.audit.**'],
  });
  assert.equal(model.full, false);
  assert.deepEqual(model.rules, [
    { deny: false, actions: ['publish', 'declare'], patterns: ['orders.**'] },
    { deny: true, actions: access.ACCESS_DATA_ACTIONS, patterns: ['orders.audit.**'] },
  ]);
  assert.deepEqual(model.admin, { 'access.edit': 'allow' });
  assert.deepEqual(model.edit, ['payments.**']);
  // An administration action with a topic is refused by the broker, so the
  // line is kept as written instead of being silently repaired.
  assert.deepEqual(model.other.allow, ['view, settings.view: **']);
});

test('a line mixing data and administration actions is split', () => {
  const model = access.accessRoleModel({ allow: ['consume, access.edit: payments.**', 'users.edit, settings.view'] });
  assert.deepEqual(model.rules, [{ deny: false, actions: ['consume'], patterns: ['payments.**'] }]);
  assert.deepEqual(model.admin, { 'access.edit': 'allow', 'users.edit': 'allow', 'settings.view': 'allow' });
  assert.deepEqual(access.accessModelSpec(model), {
    allow: ['consume: payments.**', 'settings.view, users.edit', 'access.edit: payments.**'],
  });
});

test('roles round-trip through the editor model', () => {
  for (const spec of [
    { allow: ['*'] },
    { allow: ['publish, declare: orders.**'], deny: ['*: orders.audit.**'] },
    { allow: ['consume, view: a.*, b/workers'] },
    { allow: ['access.edit: payments.**'] },
    { allow: ['settings.view, access.edit'], deny: ['cluster.manage'] },
    {},
  ]) {
    assert.deepEqual(roundTrip(spec), spec);
  }
  assert.deepEqual(roundTrip({ allow: [{ actions: ['view'], resources: ['**'] }] }), { allow: ['view: **'] });
});

test('lines the controls cannot express are kept word for word', () => {
  const spec = {
    allow: ['access.edit: payments.**', 'frobnicate: x'],
    deny: ['*', 'access.edit: payments.secret.**'],
  };
  const model = access.accessRoleModel(spec);
  assert.deepEqual(model.other, { allow: ['frobnicate: x'], deny: ['*', 'access.edit: payments.secret.**'] });
  assert.deepEqual(roundTrip(spec), spec);
});

test('unscoped policy editing absorbs a narrower line', () => {
  const model = access.accessRoleModel({ allow: ['access.edit: payments.**', 'access.edit'] });
  assert.deepEqual(model.edit, []);
  assert.deepEqual(access.accessModelSpec(model), { allow: ['access.edit'] });
});

test('a half-filled row is reported before saving', () => {
  const model = access.accessEmptyModel();
  model.rules.push({ deny: false, actions: [], patterns: [''] });
  model.rules.push({ deny: false, actions: ['view'], patterns: ['a..b'] });
  assert.deepEqual(access.accessModelProblems(model), [
    'Rule 1 has no action selected.',
    'Rule 1 needs a topic pattern.',
    'Rule 2, pattern a..b: a name segment is empty.',
  ]);
});

test('pattern problems follow the broker grammar', () => {
  for (const good of ['orders', 'orders.*', 'orders.**', '**', 'a.inv*', 'a.**/workers', 'a/*', '**.eu']) {
    assert.equal(access.accessPatternProblem(good), '', good);
  }
  for (const bad of ['a..b', 'a/b/c', 'a/', 'a.**.b.**', 'a.x**', 'a.*x*', 'Orders', 'a b']) {
    assert.notEqual(access.accessPatternProblem(bad), '', bad);
  }
});

test('topic matching agrees with the broker', () => {
  const topics = ['billing', 'billing.invoices', 'billing.inventory', 'billing.eu.west.invoices', 'orders'];
  const hit = (pattern) => access.accessMatchingTopics(pattern, topics);
  assert.deepEqual(hit('billing.invoices'), ['billing.invoices']);
  assert.deepEqual(hit('billing.*'), ['billing.invoices', 'billing.inventory']);
  assert.deepEqual(hit('billing.**'), topics.slice(0, 4));
  assert.deepEqual(hit('billing.inv*'), ['billing.invoices', 'billing.inventory']);
  assert.deepEqual(hit('billing.**.invoices'), ['billing.invoices', 'billing.eu.west.invoices']);
  assert.deepEqual(hit('**/workers'), topics);
  assert.deepEqual(hit('a..b'), []);
});

test('a role reads back as sentences', () => {
  const model = access.accessRoleModel({
    allow: ['publish, declare: orders.**', 'access.edit: payments.*'],
    deny: ['*: orders.audit.**', 'cluster.manage'],
  });
  assert.deepEqual(access.accessRoleSentences(model), [
    'May publish and declare on orders and everything under it.',
    'May never do anything on orders.audit and everything under it.',
    'May change roles that stay within topics directly under payments.',
    'May never manage the cluster.',
  ]);
  assert.deepEqual(access.accessRoleSentences(access.accessRoleModel({ allow: ['*'] })),
    ['May do everything, administration included.']);
  assert.deepEqual(access.accessRoleSentences(access.accessEmptyModel()), ['Grants nothing yet.']);
  assert.equal(access.accessPatternWords('orders/workers'), 'orders, group workers');
});

test('templates give a fresh model each time', () => {
  const first = access.accessTemplateModel('writer');
  first.rules[0].actions.push('view');
  assert.deepEqual(access.accessTemplateModel('writer').rules[0].actions, ['publish', 'declare']);
  assert.equal(access.accessTemplateModel('administrator').full, true);
  for (const key of Object.keys(access.ACCESS_TEMPLATES)) {
    const model = access.accessTemplateModel(key);
    for (const rule of model.rules) if (!rule.patterns[0]) rule.patterns[0] = 'x.**';
    assert.deepEqual(access.accessModelProblems(model), [], key);
  }
});

test('a diff says what replacing one version with another does', () => {
  const now = {
    roles: { admin: { allow: ['*'] }, support: { allow: ['view: **'] }, extra: {} },
    users: { alice: ['admin'], bob: ['support'], carol: ['extra'] },
  };
  const then = {
    roles: { admin: { allow: [{ actions: ['*'] }] }, support: { allow: ['view, read: **'] }, old: {} },
    users: { alice: ['admin'], bob: ['support', 'old'], dave: ['old'] },
  };
  assert.deepEqual(access.accessPolicyDiff(now, then), [
    'Removes role extra.',
    'Adds role old.',
    'Changes role support.',
    'Changes the roles of bob from support to old, support.',
    'Removes carol from the policy.',
    'Gives dave the roles old.',
  ]);
  assert.deepEqual(access.accessPolicyDiff(now, now), ['Nothing: the two versions are the same.']);
  assert.match(access.accessPolicyDiff(now, null)[0], /^Turns access control off/);
  assert.equal(access.accessPolicyDiff(null, then)[0], 'Turns access control on, with 3 roles and 3 users.');
});

test('an effective access row marks partly and wholly denied actions', () => {
  const { cells, notes } = access.accessGrantView({
    pattern: 'billing.**',
    actions: ['publish', 'consume'],
    denied: [{ actions: ['purge', 'delete'], pattern: '**', role: 'billing-app' }],
    except: [
      { actions: ['consume'], pattern: 'billing.audit', role: 'no-audit' },
      { actions: ['consume', 'view'], pattern: null, role: 'odd' },
    ],
  });
  assert.equal(cells.publish.state, 'yes');
  assert.equal(cells.consume.state, 'part');
  assert.match(cells.consume.why, /billing\.audit.*everywhere/);
  assert.equal(cells.purge.state, 'no');
  assert.equal(cells.delete.state, 'no');
  // An exception for an action the grant does not hold changes nothing.
  assert.equal(cells.view.state, 'none');
  assert.equal(cells.read.state, 'none');
  assert.deepEqual(notes, [
    'Except consume on billing.audit, denied by role no-audit.',
    'Except consume and view everywhere, denied by role odd.',
    'Purge and delete denied on ** by role billing-app.',
  ]);
  assert.deepEqual(access.accessGrantView({ pattern: 'a', actions: [] }).notes, []);
});
