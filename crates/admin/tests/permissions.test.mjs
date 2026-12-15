import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { accessPermitted, accessResourceKey } = require('../admin-ui/js/permissions.js');

// A caller who may view everything, publish on some topics and edit part
// of the policy.
const me = {
  actions: { view: true, publish: false, 'access.edit': false, 'users.edit': false },
  somewhere: { view: true, publish: true, 'access.edit': true, 'users.edit': false },
};

test('an action held everywhere is permitted with or without a topic', () => {
  assert.equal(accessPermitted('view', me), true);
  assert.equal(accessPermitted('view', me, { view: false }), true);
});

test('without a topic, an action held on some topics is offered', () => {
  assert.equal(accessPermitted('publish', me), true);
  assert.equal(accessPermitted('delete', me), false);
  assert.equal(accessPermitted('users.edit', me), false);
});

test('with a topic, the answer for that topic decides', () => {
  assert.equal(accessPermitted('publish', me, { publish: true }), true);
  assert.equal(accessPermitted('publish', me, { publish: false }), false);
  assert.equal(accessPermitted('publish', me, {}), false);
  assert.equal(accessPermitted('access.edit', me, {}), true);
});

test('any one of several actions is enough', () => {
  assert.equal(accessPermitted('users.edit publish', me), true);
  assert.equal(accessPermitted('users.edit delete', me), false);
  assert.equal(accessPermitted('', me), true);
});

test('a trailing ! asks for the action without a limit', () => {
  assert.equal(accessPermitted('access.edit', me), true);
  assert.equal(accessPermitted('access.edit!', me), false);
  assert.equal(accessPermitted('view!', me), true);
});

test('a resource key has the form of a policy rule', () => {
  assert.equal(accessResourceKey('orders.eu', ''), 'orders.eu');
  assert.equal(accessResourceKey('orders.eu', 'billing'), 'orders.eu/billing');
  assert.equal(accessResourceKey('', 'billing'), '');
});
