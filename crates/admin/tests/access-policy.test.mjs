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
  assert.equal(access.ACCESS_DATA_ACTIONS.length + access.ACCESS_ADMIN_ACTIONS.length, 14);
});
