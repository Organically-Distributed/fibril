import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { AGENT_CLIENTS, agentAuthorization, agentStdio } = require('../admin-ui/js/agents.js');

const url = 'https://broker.example:8081/mcp';
const token = 'fbt_abc_secret';
const setups = {
  open: { url, auth: 'none', token: '', inline: false },
  inline: { url, auth: 'bearer', token, inline: true },
  variable: { url, auth: 'bearer', token, inline: false },
  basic: { url, auth: 'basic', token: 'root:pw', inline: true },
};

function codeOf(client, setup) {
  return client.steps(setup).map((step) => `${step.code || ''} ${step.link ? step.link.href : ''}`).join('\n');
}

test('every client names the address in every sign-in mode', () => {
  for (const client of AGENT_CLIENTS) {
    for (const [mode, setup] of Object.entries(setups)) {
      const steps = client.steps(setup);
      assert.ok(steps.length > 0, `${client.id} ${mode}`);
      assert.ok(codeOf(client, setup).includes(url), `${client.id} ${mode} lacks the address`);
    }
  }
});

test('a token appears only when it is to be put in the commands', () => {
  for (const client of AGENT_CLIENTS) {
    const hidden = client.steps(setups.variable);
    for (const step of hidden) {
      assert.ok(!(step.code || '').includes(token), `${client.id} shows the token`);
      const link = step.link ? decodeURIComponent(step.link.href) : '';
      assert.ok(!link.includes(token), `${client.id} puts the token in a link`);
    }
    assert.ok(codeOf(client, setups.inline).length > 0);
  }
  const shown = AGENT_CLIENTS.filter((client) => client.steps(setups.inline)
    .some((step) => (step.code || '').includes(token)));
  assert.equal(shown.length, AGENT_CLIENTS.length);
});

test('with no login nothing about sign-in is emitted', () => {
  for (const client of AGENT_CLIENTS) {
    const text = codeOf(client, setups.open);
    assert.ok(!/Authorization|FIBRIL_TOKEN|bearer/i.test(text), `${client.id}: ${text}`);
  }
});

test('the authorization value follows the scheme', () => {
  assert.equal(agentAuthorization(setups.open, '$T'), null);
  assert.equal(agentAuthorization(setups.inline, '$T'), `Bearer ${token}`);
  assert.equal(agentAuthorization(setups.variable, '$T'), 'Bearer $T');
  assert.equal(agentAuthorization(setups.basic, '$T'), `Basic ${Buffer.from('root:pw').toString('base64')}`);
});

test('the stdio bridge signs in by environment or by the admin login', () => {
  assert.deepEqual(agentStdio(setups.inline), {
    command: 'fibrilctl', args: ['mcp', '--url', url], env: { FIBRIL_TOKEN: token },
  });
  assert.deepEqual(agentStdio(setups.basic).args,
    ['--username', 'root', '--password', 'pw', 'mcp', '--url', url]);
  assert.equal(agentStdio(setups.open).env, undefined);
});

test('JSON snippets parse and the Cursor link decodes to its entry', () => {
  for (const client of AGENT_CLIENTS) {
    for (const step of client.steps(setups.inline)) {
      const code = step.code || '';
      if (code.trimStart().startsWith('{')) JSON.parse(code);
    }
  }
  const cursor = AGENT_CLIENTS.find((client) => client.id === 'cursor');
  const href = cursor.steps(setups.inline)[0].link.href;
  const config = new URL(href).searchParams.get('config');
  assert.deepEqual(JSON.parse(Buffer.from(config, 'base64').toString()), {
    url, headers: { Authorization: `Bearer ${token}` },
  });
});
