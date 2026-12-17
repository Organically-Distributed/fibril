---
title: Access control
description: Limit what each user may publish, consume and declare with roles, with worked policy examples and what clients see when a request is refused.
---

By default every authenticated user may do everything. An access policy
changes that: it gives users roles, and a role says which actions are allowed
or denied on which topics. This page shows how to write and apply one. The
[access control design](/development/access-control-design/) has the full
reasoning and the parts still to come.

## What is enforced today

| Area | State |
| --- | --- |
| `publish`, `consume` and `declare` on client connections | Enforced, in all five clients |
| Open subscriptions when the policy changes | Closed if they lost `consume` |
| Requests forwarded through a public broker | Checked as the client's user, by the public broker and again by the owner |
| `view`, `read`, `declare`, `delete`, `publish` and `replay` on the admin API | Enforced, see [the admin API, route by route](#the-admin-api-route-by-route) |
| The administration actions on the admin API | Enforced, except `attention.note`, which has no route yet |
| `purge` | Accepted in a policy. Nothing purges yet, so there is nothing to check |
| Changing the policy through the admin API | Enforced: `access.edit`, including delegated administration |
| Service tokens, on client connections and the admin API | Enforced: the token's roles, its expiry and revocation |
| Listings on the admin API and the dashboard | Show only the topics the caller may `view` |

A standalone broker creates a queue or consumer group the first time it is
published or subscribed to. Under a policy that first use needs `declare` on
the queue as well as `publish` or `consume`, and a queue that already exists
needs only the action itself. Give `declare` to whoever sets queues up, or
declare them ahead of time, and services need only `publish` and `consume`.
In a cluster a queue is always declared before use, so the question does not
arise.

One limit applies for now: the policy can only be written through the admin
API, not from a file.

## How a policy is read

- A **user** has any number of **roles**.
- A role has `allow` rules and `deny` rules.
- A rule is one line: actions, a colon, then resources.
  `"publish, consume: billing.**"` covers two actions on everything under
  `billing`.

A request is allowed when some rule in the user's roles allows it and no rule
in any of the user's roles denies it. Deny always wins, whatever the order.
Once a policy exists, a user with no roles can connect and do nothing.

### Resource patterns

Topic names are dotted, as in `billing.eu.invoices`. A pattern names a topic,
and optionally one group after a `/`.

| Pattern | Covers |
| --- | --- |
| `billing.invoices` | That topic, every group |
| `billing.*` | One more segment: `billing.invoices`, not `billing.eu.invoices` |
| `billing.**` | Everything under `billing`, at any depth, and `billing` itself |
| `**.dlq` | Every topic ending in `dlq` |
| `billing.inv*` | `billing.invoices` and `billing.inventory` |
| `billing.invoices/workers` | Only the `workers` group of that topic |
| `billing.**/workers` | The `workers` group of every topic under `billing` |
| `**` | Everything |

A queue used without a group is the `default` group, so
`billing.invoices/default` names exactly that. Streams have no groups and are
checked as the `default` group too.

A segment may hold one `*`, and a pattern may hold one `**`. There are no
regular expressions.

## Examples

Each example is a complete policy. Every one keeps an `ops` role for an
administrator, because a policy must leave at least one existing user able to
change it.

### One service publishes, another consumes

The checkout service may only add orders. The fulfilment service may only take
them. Neither can touch anything else.

```json
{
  "roles": {
    "ops": { "allow": ["*"] },
    "order-writer": { "allow": ["publish: orders.**"] },
    "order-worker": { "allow": ["consume: orders.**"] }
  },
  "users": {
    "alice": ["ops"],
    "checkout-svc": ["order-writer"],
    "fulfilment-svc": ["order-worker"]
  }
}
```

| User | Request | Result |
| --- | --- | --- |
| `checkout-svc` | publish to `orders.new` | allowed |
| `checkout-svc` | subscribe to `orders.new` | refused, no rule allows it |
| `fulfilment-svc` | subscribe to `orders.new` | allowed |
| `fulfilment-svc` | publish to `orders.new` | refused |
| `checkout-svc` | publish to `billing.invoices` | refused |

Acknowledging a delivery needs no permission of its own. Only the subscription
that received a message can settle it.

### A team owns a namespace

The payments team runs its own queues: it creates them, publishes and
consumes. It may also read one queue that belongs to billing, through its own
group, without getting anything else there.

```json
{
  "roles": {
    "ops": { "allow": ["*"] },
    "payments-team": {
      "allow": [
        "publish, consume, declare: payments.**",
        "consume: billing.invoices/payments"
      ]
    }
  },
  "users": {
    "alice": ["ops"],
    "payments-svc": ["payments-team"]
  }
}
```

| User | Request | Result |
| --- | --- | --- |
| `payments-svc` | declare `payments.refunds` | allowed |
| `payments-svc` | publish to `payments.eu.cards` | allowed |
| `payments-svc` | subscribe to `billing.invoices`, group `payments` | allowed |
| `payments-svc` | subscribe to `billing.invoices`, default group | refused |
| `payments-svc` | publish to `billing.invoices` | refused |

### Everything except one area

An operator may work with every topic except payroll. The allow is broad and
the deny carves the exception out. Because deny wins, it holds even though the
`*` rule would otherwise cover payroll.

```json
{
  "roles": {
    "ops": { "allow": ["*"] },
    "operator": {
      "allow": ["publish, consume, declare: **"],
      "deny": ["*: payroll.**"]
    }
  },
  "users": {
    "alice": ["ops"],
    "omar": ["operator"]
  }
}
```

| User | Request | Result |
| --- | --- | --- |
| `omar` | publish to `orders.new` | allowed |
| `omar` | subscribe to `payroll.salaries` | refused by the deny rule |
| `alice` | subscribe to `payroll.salaries` | allowed, she does not hold the denying role |

A deny also reaches across roles. Giving a user both `ops` and a role that
denies payroll leaves them without payroll access.

### Guard rails on a shared role

The reporting service may read every topic, except audit trails, wherever
they are. A deny rule in a role of its own makes that a standing rule: add
`no-audit` to any user and no other role they hold can undo it.

```json
{
  "roles": {
    "ops": { "allow": ["*"] },
    "app": { "allow": ["publish, consume, declare: app.**"] },
    "reporting": { "allow": ["consume: **"] },
    "no-audit": { "deny": ["*: **.audit"] }
  },
  "users": {
    "alice": ["ops"],
    "web-svc": ["app"],
    "report-svc": ["reporting", "no-audit"]
  }
}
```

| User | Request | Result |
| --- | --- | --- |
| `report-svc` | subscribe to `app.events` | allowed |
| `report-svc` | subscribe to `app.audit` | refused by `no-audit` |
| `report-svc` | subscribe to `billing.eu.audit` | refused by `no-audit` |
| `web-svc` | subscribe to `app.audit` | allowed, it does not hold `no-audit` |

### A team administers its own access

The payments lead may create roles for the payments namespace and hand them
to people, without being able to touch anyone else's access or grant
themselves more. `access.edit` with resources is that delegated permission.

```json
{
  "roles": {
    "ops": { "allow": ["*"] },
    "payments-admin": { "allow": ["access.edit: payments.**"] },
    "payments-team": { "allow": ["publish, consume, declare: payments.**"] }
  },
  "users": {
    "alice": ["ops"],
    "pat": ["payments-admin", "payments-team"]
  }
}
```

| `pat` tries to | Result |
| --- | --- |
| create a role allowing `consume: payments.eu.**` | allowed |
| assign that role to a user | allowed |
| create a role allowing `consume: billing.**` | refused, outside `payments.**` |
| create a role allowing `settings.view` | refused, an administration action |
| change the `ops` role | refused, it reaches outside `payments.**` |
| give someone `payments-admin` | refused, `access.edit` cannot be passed on |
| replace the whole policy | refused, that needs `access.edit` without resources |

`access.edit` without resources, which `*` includes, is the unscoped form:
whoever holds it can change anything in the policy, including their own
roles.

### Rules as tables

Tools that generate policy can write a rule as a table instead of a line. The
two forms mean the same and can be mixed.

```json
{
  "roles": {
    "ops": { "allow": [{ "actions": ["*"] }] },
    "order-writer": {
      "allow": [{ "actions": ["publish"], "resources": ["orders.**", "returns.**"] }]
    }
  },
  "users": { "alice": ["ops"], "checkout-svc": ["order-writer"] }
}
```

## Applying a policy

The policy is one cluster document. Write it on any node and it replicates to
all. Each write replaces the whole document and names the version it was based
on, so two people editing at once cannot silently undo each other.

Read the current policy and its version:

```sh
curl -s http://localhost:8081/admin/api/access
```

```json
{ "version": 0, "policy": null, "root_editors": [] }
```

`"policy": null` means access control is off. Write a policy by sending the
version back as `expected_version`:

```sh
curl -s -X PUT http://localhost:8081/admin/api/access \
  -H 'content-type: application/json' \
  -d '{
    "expected_version": 0,
    "policy": {
      "roles": {
        "ops": { "allow": ["*"] },
        "order-writer": { "allow": ["publish: orders.**"] }
      },
      "users": { "alice": ["ops"], "checkout-svc": ["order-writer"] }
    }
  }'
```

The reply is the stored policy with its new version. With `[admin.auth]`
enabled, add `-u user:password`.

A write is refused, and nothing changes, when:

| Reply | Meaning |
| --- | --- |
| 400 `invalid_access_policy` | The policy has mistakes. `problems` lists every one with its role and rule number |
| 400 `access_policy_lockout` | No existing user with a password would hold `access.edit`, so nobody could change the policy again |
| 409, with the current policy | `expected_version` is stale. Re-read, reapply the change and retry |

A refused policy names each mistake:

```json
{
  "code": "invalid_access_policy",
  "problems": [
    "role `order-writer`, allow rule 1: `publish` applies to topics, so the rule needs resources after a colon",
    "role `order-worker`, allow rule 2: unknown action `subscribe`",
    "user `bob`: role `auditor` is assigned but not defined"
  ]
}
```

To turn access control off again, write `"policy": null`. That differs from an
empty policy, `{}`, which denies everyone.

### Changing one role or one user

Replacing the whole document is right for a script that owns the policy. For
a single change, edit just that part. These calls need no version: the broker
applies the change to the latest policy and retries if someone else wrote in
between, so two people editing different roles never collide.

Create or replace a role:

```sh
curl -s -X PUT http://localhost:8081/admin/api/access/roles/order-worker \
  -u alice:"$ALICE_PASSWORD" \
  -H 'content-type: application/json' \
  -d '{ "allow": ["consume: orders.**"], "deny": ["consume: orders.internal.**"] }'
```

Set a user's roles. The list replaces the user's current roles, and an empty
list removes the user from the policy:

```sh
curl -s -X PUT http://localhost:8081/admin/api/access/users/fulfilment-svc \
  -u alice:"$ALICE_PASSWORD" \
  -H 'content-type: application/json' \
  -d '{ "roles": ["order-worker"] }'
```

Delete a role. It must not be assigned to anyone:

```sh
curl -s -X DELETE http://localhost:8081/admin/api/access/roles/order-worker \
  -u alice:"$ALICE_PASSWORD"
```

Each reply is the whole policy after the change. These calls need an existing
policy and answer 404 `access_not_found` without one.

### Trying a change first

Check a draft without storing it. The reply lists who could edit the policy
afterwards, or the same errors a write would give:

```sh
curl -s -X POST http://localhost:8081/admin/api/access/validate \
  -H 'content-type: application/json' \
  -d '{ "policy": { "roles": { "ops": { "allow": ["*"] } }, "users": { "alice": ["ops"] } } }'
```

```json
{ "valid": true, "root_editors": ["alice"] }
```

Ask what a user may do, and why. Leave `group` out for the default group, and
leave `topic` out for an administration action:

```sh
curl -s -X POST http://localhost:8081/admin/api/access/check \
  -H 'content-type: application/json' \
  -d '{ "user": "omar", "action": "consume", "topic": "payroll.salaries" }'
```

```json
{
  "allowed": false,
  "explanation": "denied by role operator, rule deny 1 (`*: payroll.**`)"
}
```

Add a `"policy"` field holding a draft to get the answer that draft would
give, before saving it.

### From the command line

`fibrilctl access` covers the same routes. `--username` and `--password` name
the caller, and `--admin` the admin address when it is not the configured one.

```sh
# Keep the policy in a file, as TOML or JSON by extension.
fibrilctl access export --output policy.toml

# Validate an edited file without storing it, then store it.
fibrilctl access apply policy.toml --dry-run
fibrilctl access apply policy.toml

# One role, one user.
fibrilctl access role set billing-reader --allow "consume, view: billing.**"
fibrilctl access role remove billing-reader
fibrilctl access assign bob orders-writer support
fibrilctl access unassign bob

# Ask a question. Exits 0 when allowed and 1 when refused.
fibrilctl access check bob publish orders.audit.eu
fibrilctl access check bob publish orders.eu --policy policy.toml

# Everything one user may do, with deny rules applied.
fibrilctl access user bob
fibrilctl access user bob --topic orders.eu --topic billing.invoices/payments

# Print the stored policy and version, or remove the policy.
fibrilctl access show
fibrilctl access off --yes

# Who changed what, and back to an earlier version.
fibrilctl access history
fibrilctl access rollback 7

# Who did what on this node, including refused requests.
fibrilctl admin audit --refused

# A service user and a token for it.
fibrilctl user add billing-svc --service
fibrilctl user token create billing-svc --label "invoice writer" --role producer

# A token as the caller, for a pipeline.
fibrilctl --username deploy-svc --password "$FIBRIL_TOKEN" access apply policy.toml
```

An exported TOML file reads like this:

```toml
[roles.orders-writer]
allow = ["publish, declare: orders.**"]
deny = ["*: orders.audit.**"]

[users]
bob = ["orders-writer"]
```

`apply` replaces the whole policy, so the file is the full truth afterwards.
It reads the stored version itself, and is refused if someone else changes
the policy between that read and the write. A refused policy lists every
problem on its own line. `assign` replaces the roles a user holds, it does
not add to them.

### From the dashboard

The **Access** page of the admin dashboard does the same without curl. It
lists the stored roles, each read back in plain sentences, with the users
who hold them, and has an editor for one role and a form for one user's
roles. Each saves through the per-role and per-user routes, so a delegated
administrator can use the page as far as their resources reach.

In the role editor, everything with a fixed set of values is clicked rather
than typed:

- A rule is a row with an allow or deny switch, the eight data actions as
  chips, and one or more topic patterns. "Add exception" starts a deny row.
- The pattern is the only typed part. It suggests existing topics, shows
  which existing topics it matches, and says what is wrong with a pattern
  the broker would refuse. Shortcuts turn a typed name into "only this
  topic", "and everything under it" (`name.**`) or "its direct children"
  (`name.*`).
- Administration actions are switches: off, allow or deny. Changing the
  access policy can be limited to some topics, which makes the role a
  delegated administrator.
- "Full access" is the `*` rule. Templates fill the editor with a writer,
  reader, team owner, observer or administrator role to adjust.
- "In words" reads the role back as it is being edited.

Rule lines the controls cannot express are kept unchanged under "Rules
written by hand". An example is allowing policy editing for `payments.**`
while denying it for `payments.secret.**`.

- **Check without saving** runs the edited role, or the edited document,
  through the same validation a save would. Every problem is listed at once.
- The **Check** box asks whether a user may do something and names the rule
  that decides. With **Unsaved edits** selected, the answer comes from the
  policy as it would be with the edits on the page applied, so a change can
  be tried on real users and topics before it is stored.
- **Whole document** holds the policy as JSON for copying a policy in or out,
  for the first policy, and for turning access control off. Saving it is a
  whole-document write: it is refused if the policy changed since the text
  was loaded.

**Service tokens** lists a user's tokens and creates and revokes them, see
[Service tokens](#service-tokens). The **Tokens** button on a user's row
opens it for that user.

The page also points out users the broker knows that have no role, and names
in the policy that match no user. Those hints need the user list, which is
open to callers who hold `users.edit`.

A user whose roles do not cover the rest of the dashboard lands on the Access
page after signing in, and the other pages send them back to it.

### What a user can do

A check answers one question about one topic. Reviewing a user needs the
whole picture: every rule in their roles worked out at once.

```sh
fibrilctl access user bob --topic orders.eu --topic payroll.q3
```

```text
bob holds: orders-writer, support

Administration
  nothing

Topics
  orders.**  publish, declare
      except publish, declare on orders.audit.** (role orders-writer)
  **         view, read
      except view, read on orders.audit.** (role orders-writer)
      except view on payroll.** (role support)
  support.*  consume

Named queues
  orders.eu/default   publish, declare, view, read
  payroll.q3/default  read
```

- **Topics** has one line per pattern that an allow rule names, with the
  actions that hold there. A deny rule that cuts into the pattern is listed
  under it as an exception. A deny rule that covers the whole pattern
  removes the action from the line and is listed as "not ..., denied by".
- Patterns can overlap. On `orders.eu` above, bob holds the actions of both
  `orders.**` and `**`.
- **Named queues** is the exact answer for each `--topic`, written as
  `TOPIC` or `TOPIC/GROUP`. It comes from the same check that decides a
  client's request. Here it shows something the rules make easy to miss:
  the `support` role denies `view` on `payroll.**` but not `read`, so bob
  can still read payloads there.
- A delegated administrator is listed with the resources their
  `access.edit` reaches.
- `--policy FILE` answers from a policy file instead of the stored policy,
  and `--json` prints the full answer.

The route behind it is `POST /admin/api/access/effective`. The body names
the `user`, optionally a list of `topics`, each with a `topic` and an
optional `group`, and optionally a draft `policy`, as the check route does.
It is open to everyone who can read the policy.

On the dashboard's Access page, **Access** next to a user opens the same
answer as a grid with one column per action. Where the caller may list
queues, every existing queue gets a row, so the view shows what the user can
reach today. With **Unsaved edits** selected it answers from the edits on
the page, and it follows the stored policy as it changes.

### History and rollback

Every write records who made it, when, and what it did, and keeps the
version it replaced. The last 20 versions before the current one are kept.

```sh
curl -s http://localhost:8081/admin/api/access/history
```

```text
VERSION          POLICY WHEN (UTC)           BY               CHANGE
      9 current  on     2026-12-15 11:57:25  pat              saved role payments-audit
      8          on     2026-12-15 11:57:24  alice            set roles of bob to orders-writer, billing-reader
      7          on     2026-12-15 11:57:24  operator         saved role billing-reader
```

The table is what `fibrilctl access history` prints. `--json` adds each
version's policy. `operator` is the configured admin login.

Rolling back makes an earlier version current again:

```sh
curl -s -X POST http://localhost:8081/admin/api/access/rollback \
  -H 'content-type: application/json' -d '{"version": 7}'
```

- The old policy is stored as a new version, here version 10. Version 9
  stays in the history, so a rollback is undone by rolling back to 9.
- It is validated like any other write. A version that would lock everyone
  out today, because the users it relied on are gone, is refused.
- A version in which access control was off can be rolled back to. That
  turns access control off.
- It needs `access.edit` without resources, like replacing the whole policy.
  Reading the history is open to everyone who can read the policy.

The dashboard's Access page has the same list. **Compare** shows what
rolling back to a version would change in the current policy, in terms of
roles and users, before anything is done.

The history is part of the policy document, so it is the same on every node
and survives restarts. A standalone node that joins a cluster starts a new
history there.

### The audit

The broker keeps a record of who did what, with no configuration:

- **Changes through the admin API**, each under the user who made it, or
  `operator` for the configured admin login: policy, role and assignment
  changes, users created or removed, service tokens created or revoked,
  queues and streams declared, deleted or
  repartitioned, dead letters replayed, settings and dead-letter targets
  changed, drains, voting member changes, recovery overrides and certificate
  reloads.
- **Requests the policy refused on client connections**, with the user, the
  action, the topic and the rule that decided.
- **Policy changes that were refused** because they reached past the
  caller's `access.edit`.

```sh
fibrilctl admin audit
fibrilctl admin audit --refused
fibrilctl admin audit --actor pat --limit 20
```

```text
WHEN (UTC)           BY        OUTCOME  KIND            SUBJECT        DETAIL
2026-12-15 15:32:10  bob       refused  client_refused  payroll.q3     `publish` on `payroll.q3/default` denied, no rule in the user's roles allows it
2026-12-15 15:31:02  pat       refused  access_changed  role support   role `support`: `**` in rule `view, read: **` is outside the resources the user may administer
2026-12-15 15:30:41  alice     done     access_changed  user bob       Roles set to orders-writer, support, policy version 11
2026-12-15 15:29:57  operator  done     queue_deleted   orders.legacy  Queue deleted (2 partitions)
```

`GET /admin/api/audit` returns the same entries, and the dashboard's
Activity page lists them with filters for refused requests and for entries
made by people. Reading the audit needs `cluster.view`.

A few things to know about it:

- A refusal on a client connection is recorded once per action and topic
  for as long as the connection, its user and the policy stay the same, and
  at most 32 different refusals per connection. A client retrying in a loop
  or probing names cannot push everything else out.
- Each node records what happened on that node. In a cluster, a client's
  refusal is in the audit of the node it was connected to.
- The API and the dashboard serve the newest 512 entries from memory, which
  a restart clears. Every entry is also written to the broker log under the
  `fibril::audit` target, with the actor, outcome, kind and subject as
  fields. Keeping an audit beyond a restart means keeping that log.
- Data actions that were allowed are not recorded. A publish or a delivery
  per entry would bury everything else.

### Service tokens

A service should not share a person's password, and a password shared by
several services cannot be taken from one of them. A service token is a
credential made for one service:

- It belongs to a user and logs in as that user, with the token in place of
  the password. No client needs to change.
- It can be limited to some of the user's roles. It never gives more than
  the user has: a role the user does not hold, or loses later, gives the
  token nothing.
- It expires, after 90 days unless told otherwise and after two years at
  most.
- It can be revoked at once. Connections that logged in with it are refused
  from the next request on, and their subscriptions are closed.

The user is usually a service user, which has no password at all and can
only log in with a token or a client certificate:

```sh
fibrilctl user add billing-svc --service
fibrilctl access assign billing-svc producer worker
```

Creating a token prints it once. The broker keeps a hash, so a lost token
is replaced, not recovered.

```sh
fibrilctl user token create billing-svc --label "invoice writer" --role producer --expires 30d
```

```text
Token 3ca835a83708 for billing-svc, expires 2027-01-14 16:49:50 UTC. Roles: producer.
It is shown this once. The service logs in as `billing-svc` with it as the password.
fbt_3ca835a83708_9f2c...
```

Only the token goes to standard output, so a script can capture it:
`TOKEN=$(fibrilctl user token create billing-svc --role producer)`. Without
`--role` the token carries every role of the user, as they are at each
request. The service then connects as `billing-svc` with the token as its
password.

```sh
fibrilctl user token list billing-svc
fibrilctl user token revoke billing-svc 3ca835a83708
```

```text
ID            LABEL           ROLES                  CREATED (UTC)        BY        EXPIRES (UTC)        LAST USED (UTC)
3ca835a83708  invoice writer  producer               2026-12-15 16:49:50  operator  2027-01-14 16:49:50  2026-12-15 16:52:11
aa3674997622  dashboards      all roles of the user  2026-12-15 16:49:50  alice     2027-03-15 16:49:50  -
```

To rotate a token, create a new one, deploy it, and revoke the old one once
its last-used time stops moving. Both work side by side in the meantime.

A request refused because of the token's limit says so, and the audit lists
it under the user and the token id:

```text
`publish` on `billing.invoices/default` denied, no rule in the user's roles allows it (token `aa3674997622` is limited to roles worker)
```

The same operations are on the dashboard's Access page and in the admin API:

| Request | Does |
| --- | --- |
| `POST /admin/api/users` with `{ "username": "billing-svc", "service": true }` | Creates a service user |
| `GET /admin/api/users/{user}/tokens` | Lists the user's tokens, never the token text |
| `POST /admin/api/users/{user}/tokens` with `{ "label": "...", "roles": ["producer"], "expires_in_secs": 2592000 }` | Creates a token and returns it once as `token`. Every field is optional |
| `DELETE /admin/api/users/{user}/tokens/{id}` | Revokes a token |

A few things to know:

- Managing tokens needs `users.edit`. Making a token for a user who holds
  `access.edit` without resources needs that same permission, since the
  token would carry it.
- Tokens work with or without a policy. Without one, a valid token may do
  everything, as every user may, and can still expire or be revoked.
- A token also signs in to the admin API, `fibrilctl` and the dashboard,
  as its user's password does, and counts only the roles it carries there
  too. A pipeline can apply the policy with a token limited to a role that
  holds `access.edit`, and that token cannot manage users or read the audit
  unless its roles say so. Changes it makes are recorded under
  the user and the token id. Like users, tokens are admitted to the admin
  API only while a policy is in effect.
- A dashboard session opened with a token ends when the token is revoked or
  expires.
- A user holds at most 32 tokens. Expired ones are cleared when the next is
  created.
- The last-used time is the last login with the token on the node that
  answers, since that node started. In a cluster, each node knows its own.
- An open connection notices an expired token on its next request. An idle
  one keeps a subscription until its next heartbeat or topology tick.
- Removing a user removes its tokens.

### Who may change the policy

| Caller | May |
| --- | --- |
| The configured admin login (`[admin.auth]`), or anyone when admin auth is off | Everything. It is outside the policy, so it is also the way back in after a mistake |
| A user holding `access.edit` without resources | Everything in the policy |
| A user holding `access.edit` on some resources | Create, change, delete and assign roles that stay inside those resources and hold only data actions |
| Any other user | Read the policy and use the check, nothing else |

Broker users sign in to the admin API with their own name and password, or
a [service token](#service-tokens) in place of the password, as basic auth
or on the dashboard login page. A token can also be sent alone, as
`Authorization: Bearer <token>`, which is how an
[agent connects over MCP](/deployment/agents/). They are admitted only while a
policy is in effect. Without one there is nothing to limit them, so the admin
API stays with the configured login.

With admin auth off, every caller counts as the configured login. Turn
`[admin.auth]` on for the policy to mean anything on the admin API.

### The admin API, route by route

Every route asks for one action. A caller without it gets a 403, and for a
data action the answer names the action, the topic and the rule that
decided, as a client connection would hear it.

| Routes | Needs |
| --- | --- |
| Queue, stream and subscription listings, and the partition debug views | Nothing to call them. Each lists only the topics the caller may `view` |
| Create a queue or stream, change a queue's dead-letter settings, repartition | `declare` on the topic |
| Delete a queue | `delete` on the topic |
| Publish a test message | `publish` on the topic |
| List stored messages | `view` on the topic, and `read` to include payloads |
| Replay dead letters | `replay` on the dead-letter topic, and `publish` on each queue a message returns to |
| Overview, history, topology, cohorts, connections, attention, quarantine, the audit, `/metrics` | `cluster.view` |
| Add or remove a voting member, drain, recovery overrides, repair a quarantined partition | `cluster.manage` |
| Read runtime settings, startup configuration, local storage settings, the global dead-letter target, certificate details | `settings.view` |
| Change any of those, reload certificates | `settings.edit` |
| List, create, change and remove users, and their service tokens | `users.edit` |
| The access routes | See [who may change the policy](#who-may-change-the-policy). Reading the policy, the check and `GET /admin/api/access/me` are open to every signed-in caller |

`GET /admin/api/access/me` answers who the caller is and which actions it
holds, so a script or a page can leave out what would be refused. It has
two lists. In `actions`, an entry is true when the action is held with no
limit, on every topic. In `somewhere`, it is true when the action is held on
at least one topic, which is the right question before offering to declare
a queue whose name is typed in later.

For single topics there is `POST /admin/api/access/held`. It takes up to 500
resources, each written `topic` or `topic/group` as in a rule, and answers
the data actions held on each:

```json
{ "resources": ["orders.eu", "payments.cards/settlement"] }
```

```json
{
  "resources": {
    "orders.eu": { "publish": true, "delete": false, "view": true, "...": false },
    "payments.cards/settlement": { "publish": false, "view": true, "...": false }
  }
}
```

It is a POST only because the list can be long. It changes nothing, is open
to every signed-in caller and answers about the caller alone. A name that
matches no existing topic is answered like any other.

A few things to know:

- `cluster.view` shows the node and the cluster as a whole, which includes
  the names and metrics of every topic. Give it to operators, and give
  `view` on some topics to people who should see only those.
- A caller limited to some topics gets the partition debug views without
  their node-wide sections, such as command and log metrics. Those need
  `cluster.view` as well.
- `users.edit` can set passwords and make tokens, so its holder can act as
  the users it manages and reach whatever they may do. The one thing kept
  out of reach is the policy itself: changing the password or tokens of a
  user who holds `access.edit` without resources, or removing that user,
  needs that same permission.
- A replay puts messages back on the queue they came from, so it needs
  `publish` on that queue as well as `replay` on the dead-letter topic. A
  request naming several dead letters is refused as a whole when the caller
  lacks `publish` on any of their queues.
- Changes that were refused are in the audit as `admin_refused`. Refused
  reads are not recorded, since an open dashboard page polls.
- The dashboard hides the pages a caller cannot open, and a page shows
  only what its routes give that caller. Controls for actions the caller
  lacks are left out: the Delete button of a queue the caller may see but
  not delete, the test publish of a topic without `publish`, the user and
  token panels without `users.edit`, the cluster operations without
  `cluster.manage`. A settings form the caller may read but not change is
  shown with its fields disabled and a line saying which action is
  missing. On the Access page, a delegated administrator keeps the role
  and user editors and loses the whole-document save, the rollback and the
  off switch, which need `access.edit` without resources.
- Hiding is a convenience and not the check. The routes decide every
  request, so a hidden control that is called anyway is refused as before.
  Where the topic is typed in, such as declaring a queue or repartitioning,
  the control is offered when the action is held on any topic and the
  attempt is decided by the name entered. The page asks again about every
  half minute, so a policy change shows without a reload.

### Rolling it out

1. Create the users first, including the one who will administer the policy.
   The lockout guard only counts users that exist and have a password. A
   service user signs in with tokens only, and every token expires.
2. Write a policy that gives every current user a role. A user left out can
   connect but is refused everything.
3. Watch for refusals in client logs and tighten from there.

A change takes effect on open connections without a reconnect: the next
request is checked against the new policy, and idle connections pick it up
within a heartbeat or topology tick.

## What clients see

A refused request fails with code `403` and a message that names the action,
the resource and the rule that decided:

```text
`publish` on `billing.invoices/default` denied, no rule in the user's roles allows it
`consume` on `payroll.salaries/default` denied by role operator, rule deny 1 (`*: payroll.**`)
```

The connection stays open and other requests are unaffected. Clients do not
retry a 403, since it cannot succeed until the policy changes.

In the Rust client:

```rust
match publisher.publish_confirmed(NewMessage::text("order")).await {
    Ok(_) => {}
    Err(FibrilError::Failure { code: 403, msg }) => {
        tracing::error!("not allowed to publish here: {msg}");
    }
    Err(other) => return Err(other.into()),
}
```

Only a confirmed publish reports the refusal to the caller. An unconfirmed
publish returns before the broker answers, so a refused one is not stored and
the caller is not told.

When a policy change removes a user's `consume` on something they are
subscribed to, the broker closes that subscription with the reason
`Forbidden`. Clients surface it as a final close and do not resubscribe:

```rust
while let SubEvent::Delivery(message) = subscription.recv().await {
    handle(message).await;
}
if let Some(CloseReason::Forbidden { message }) = subscription.close_reason() {
    tracing::error!("subscription closed by the access policy: {message}");
}
```

The other clients expose the same reason code, 25, through their typed close:
`ReasonForbidden` in Go, `ReasonCode.Forbidden` in C#, `REASON_FORBIDDEN` in
Python and `REASON_CODES.forbidden` in TypeScript.

## Who is outside the policy

- **Brokers.** Connections between nodes are not users and are never limited,
  so replication and forwarding keep working whatever the policy says.
- **The default user.** The built-in `fibril` user, accepted from loopback
  only, has every action while no users are defined. Creating the first user
  ends that, on open connections too.

## All actions

| Action | Covers | Enforced |
| --- | --- | --- |
| `publish` | Publish and delayed publish | yes |
| `consume` | Subscribe, and settle that subscription's deliveries | yes |
| `declare` | Create queues, groups and streams, and change their settings | yes, for client declares |
| `delete` | Delete queues and streams | yes, on the admin API |
| `purge` | Empty a queue | nothing purges yet |
| `replay` | Replay or move dead-lettered messages | yes, on the admin API |
| `view` | See a topic's name, settings and metrics | yes, on the admin API |
| `read` | Read stored payloads outside a subscription | yes, on the admin API |
| `settings.view`, `settings.edit` | Runtime settings, startup configuration and certificates | yes |
| `users.edit` | Create, change and remove users and their tokens | yes |
| `access.edit` | Change the policy | yes |
| `cluster.view` | See the overview, topology, connections and the audit | yes |
| `cluster.manage` | Drain, membership and recovery actions | yes |
| `attention.note` | Notes on attention items | no route yet |

`*` alone means every action. `*` with resources, as in `"*: payroll.**"`,
means every data action on those resources.
