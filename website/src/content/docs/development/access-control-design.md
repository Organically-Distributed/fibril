---
title: Access control
description: Design for roles that allow or deny actions on topics, groups and administration, kept in one cluster document with a simple file format.
---

This design is partly implemented. Steps 1 to 3 of the
[implementation order](#implementation-order) exist: the policy library
(`fibril-access`), the cluster document with `GET` and `PUT /admin/api/access`,
and enforcement of `publish`, `consume` and `declare` on client connections.
On the admin API, changing the policy is enforced with `access.edit`,
including delegated administration, and the dashboard has an Access page
for editing roles and assignments and for checking a draft before saving it.
The policy document keeps its own history: each write records its author,
time and a note, and the last 20 replaced versions stay inside the document,
so one compare-and-set replaces policy and history together and both
replicate as one value. A rollback writes an earlier version as a new one.
The audit records admin API changes with their author and the requests the
policy refused on client connections.
The effective access view lists what one user may do: administration
actions, data actions by resource pattern with deny rules applied, and the
exact answer for named queues, through `fibrilctl access user`, the admin
API and the dashboard.
Service tokens exist for client connections and for the admin API: created,
listed and revoked through the admin API, `fibrilctl user token` and the
dashboard.
Every admin route asks for the action it needs, and listings show only the
topics the caller may `view`.
[Access control](/deployment/access-control/) is the operator guide, with
examples. The policy is a cluster document. The `seed` and `file` sources
wait for [configuration sources](/development/config-sources/). Identity for
forwarded sessions comes from the [private nodes](/development/private-nodes-design/)
design.

## Problem

Any authenticated user can do anything today: publish and consume on every
queue, delete and purge them, change settings and manage users. Teams sharing
a cluster need to limit that, for example an application that may only publish
to its own topics, a support account that can look but not touch, or an
operator who sees everything except payroll queues.

The policy has to stay easy to read and change. The aim is a format a person
can review in a pull request or edit in the dashboard and predict the outcome,
with no regular expressions and no ordering rules to remember.

## Precedents

| System | Model | Lesson |
| --- | --- | --- |
| NATS | Per-user publish and subscribe allow and deny lists with subject wildcards | Deny lists beside allow lists cover most needs. Wildcards on dotted names read well |
| AWS IAM | Statements with actions and resources, explicit deny wins | One evaluation rule makes mixed policies predictable |
| Kafka | ACLs per resource type with literal or prefixed names, deny wins | Prefix matching covers team namespaces |
| RabbitMQ | Configure, write and read regular expressions per virtual host | Regular expressions are hard to review and a common source of mistakes |

## Model

- **Users** authenticate as today, by password or by a certificate identity
  that names a user.
- **Roles** hold rules. A user has any number of roles.
- **Rules** allow or deny a set of actions on a set of resources.

A request is allowed when some rule in the user's roles allows it and no rule
in any of the user's roles denies it. Everything else is denied. Deny always
wins, so a role that denies payroll access removes it even from a user who
also holds an allow-everything role.

### Actions

Data actions apply to topics and groups:

| Action | Covers |
| --- | --- |
| `publish` | Publish and delayed publish |
| `consume` | Subscribe to an existing queue, group or stream, and settle the deliveries of that subscription |
| `declare` | Create queues, groups and streams, and change their settings |
| `delete` | Delete queues and streams |
| `purge` | Empty a queue. It destroys data, so it is granted rarely |
| `replay` | Replay or move dead-lettered messages. The target also needs `publish` |
| `view` | See the topic's name, settings and metrics in listings and the dashboard |
| `read` | Read stored payloads outside a subscription: message inspection, dead-letter previews and the MCP payload tools |

Seeing that a topic exists and reading what is in it are different trust
levels, so `view` never shows payloads. A subscriber already receives payloads
through `consume` and needs no `read` for that. Replay re-publishes data while
purge destroys it, and an operator who may retry failed work usually should
not be able to empty a queue, so they are separate actions. `declare` covers
both creating and reconfiguring, since fewer actions keep policies readable.
A separate action for reconfiguring can be added if someone needs it.

Administration actions have no resource:

| Action | Covers |
| --- | --- |
| `settings.view`, `settings.edit` | Runtime settings and the global dead-letter target |
| `users.edit` | Create, change and remove users |
| `access.edit` | Change roles and their assignment. Without a resource it is root, see delegated administration below |
| `cluster.view` | See the state of the node and the cluster: overview, topology, connections, attention and the audit |
| `cluster.manage` | Drain, membership, rebalancing and recovery actions |
| `attention.note` | Add notes to attention items and snooze them |

`*` alone means every action, data and administration. `*` with resources,
as in `"*: payments.**"`, means every data action on those resources. It does
not include `access.edit`, which has to be named to be delegated, so a
wildcard never hands out administration of a namespace by accident.

### Resources

Topic and group names use lowercase letters, digits, `.`, `_` and `-`, with
dots as separators by convention. Patterns follow the same shape:

- `billing.invoices` names one topic and every group under it.
- `billing.invoices/workers` names one group of that topic. The default group
  is `default`.
- `*` as a whole segment matches exactly one segment, anywhere in the
  pattern: `billing.*` matches `billing.invoices` but not
  `billing.eu.invoices`, and `billing.*.invoices` matches `billing.eu.invoices`.
- `**` as a whole segment matches any number of segments, including none, and
  may appear once per pattern, anywhere: `billing.**` matches every topic
  under `billing`, `**.dlq` matches every topic ending in `dlq`, and
  `billing.**.audit` matches `billing.audit` and `billing.eu.west.audit`.
  `**` alone matches everything.
- Inside a segment, one `*` matches any run of characters within that
  segment, never crossing a dot: `team-*`, `*-prod` and `orders-*-v2`.
- Both work in the group part too: `billing.**/workers`.

These limits are deliberate. One `*` per segment and one `**` per pattern keep
matching linear and make the check that one pattern lies inside another exact,
which delegated administration needs. They also keep every pattern readable at
a glance.

### Delegated administration

`access.edit` may carry resources, as in `"access.edit: payments.**"`. A
delegated administrator can then create and change roles whose every rule
names only resources inside their own patterns, and assign those roles to
users. They cannot grant administration actions, including `access.edit`
itself, and cannot change a role that names anything outside their patterns.
Bare `access.edit`, with no resource, is root: whoever holds it can grant
themselves anything, and the dashboard labels it that way.

Checking that a rule stays inside a scope compares patterns segment by
segment: `payments.eu.*` is inside `payments.**`, while `payments.*` is not
inside `payments.eu.**`. The check function exposes this so the dashboard can
explain a refusal.

A deny on scoped `access.edit`, as in `deny = ["access.edit: payments.cards.**"]`,
cuts a hole in a delegated scope. A role is refused when any of its patterns
shares a name with a denied one, so `payments.**` is refused as well as
`payments.cards.visa`.

`/` never appears in a name, so a pattern always reads unambiguously as topic
and group. The order follows the client API and the wire format, where a group
is a namespace under its topic.

| Pattern | Matches |
| --- | --- |
| `billing.invoices` | That topic and every group under it |
| `billing.*` | `billing.invoices` and its groups, not `billing.eu.invoices` |
| `billing.**` | Every topic under `billing` at any depth, with all their groups |
| `billing.invoices/workers` | Only the `workers` group of that topic |
| `billing.invoices/default` | Only the default group of that topic |
| `billing.invoices/*` | Every group of that topic, the same as leaving the group off |
| `billing.**/workers` | The `workers` group of every topic under `billing` |
| `**/workers` | The `workers` group of every topic |
| `billing.inv*` | `billing.invoices` and `billing.inventory`, not `billing.inv.eu` |
| `orders/team-*` | Every group of `orders` whose name starts with `team-` |
| `*-prod.**` | Everything under a first segment ending in `-prod`, such as `billing-prod.invoices` |
| `orders.*-v2` | `orders.eu-v2` and `orders.us-v2`, not `orders.eu.v2` |
| `billing.*.invoices` | `billing.eu.invoices`, not `billing.invoices` or `billing.eu.west.invoices` |
| `**.dlq` | `dlq`, `orders.dlq` and `billing.eu.dlq` |
| `billing.**.audit` | `billing.audit` and `billing.eu.west.audit` |
| `**` | Everything |

Refused at load time, with the line and the reason:

| Pattern | Why |
| --- | --- |
| `team-*-*` | More than one `*` inside a segment |
| `billing.**.eu.**` | More than one `**` in a pattern |
| `billing**` | `**` must be a whole segment |
| `billing..invoices` | Empty segment |

## File format

Rules are written as one line each, actions then a colon then resources.

```toml
[access]
source = "seed"

[access.roles.ops]
allow = ["*"]

[access.roles.billing-app]
allow = ["publish, consume: billing.**"]
deny = ["delete, purge: **"]

[access.roles.support]
allow = ["view: **", "settings.view"]
deny = ["view: payroll.**"]

[access.roles.payments-team]
allow = [
  "publish, consume, declare, view: payments.**",
  "consume: billing.invoices/payments",
]

[access.users]
alice = ["ops"]
bob = ["support"]
billing-svc = ["billing-app"]
payments-svc = ["payments-team"]
```

- A rule with several resources separates them with commas:
  `"view: billing.**, payments.**"`.
- Each line also has a table form for tools that generate policy:
  `{ actions = ["publish"], resources = ["billing.**"] }`.
- User credentials stay in the user document. `[access.users]` only assigns
  roles, so a policy file holds no secrets and can be shared freely.
- The dashboard edits the same structure and the API returns it as JSON with
  the same fields, so a policy copied from one to the other needs no changes.

Unknown actions, malformed patterns and roles that are assigned but not
defined are errors that name the line, both at startup and in the dashboard.
So are a data action without resources, an administration action with
resources, and an unknown field such as a misspelled `allow`. Every problem in
a document is reported at once. The API names each by role and rule number,
for example "role `support`, deny rule 1", and the file checker adds the line.

## Default behavior

- With no policy document, every authenticated user may do everything, as
  today. Upgrading changes nothing until a policy is written.
- Once a policy exists, a user with no roles can authenticate and do nothing.
- The node principal used between brokers is outside the policy.
- The loopback default user, which exists only while no users are defined, has
  every action.
- The admin API refuses a policy change that would leave no existing user
  with `access.edit` without a resource, so the cluster cannot be locked out
  of its own policy. File mode reports the same condition as an error at
  startup. Removing the last such user afterwards is not guarded yet.
- Removing the policy, by writing `null` through the API, turns access control
  off again. That differs from an empty policy, which denies everyone.

## Enforcement

One check function serves the protocol, the admin API, the CLI and the planned
MCP server.

- **Protocol.** The broker checks every publish, subscribe and declare on a
  client connection. Deleting and purging have no protocol operation, so they
  are covered with the admin API. A queue without a group, and a stream, are
  checked as the `default` group. A resumed session is checked as the user it
  authenticated as before the reconnect.
- **Creating by use.** A publish or subscribe that would create a queue, group
  or stream, as standalone brokers do for undeclared queues, needs `declare` on
  it as well. Using one that already exists needs only `publish` or `consume`.
  The question is asked only where creation can happen: on a subscribe, and
  on a publish with no publisher cached for the queue, never per message. The
  storage registry keeps a slot for every queue on disk, loaded or unloaded
  by idle eviction, and that is what tells an existing queue from a new one.
  A lookup that fails counts as "does not exist". In a cluster an undeclared
  queue has no owner and use cannot create it, so only standalone brokers
  ask. Streams are only ever created by a declare. Allowed results
  are cached per connection and dropped when the policy or the user list
  changes, so the cost is one map lookup per publish with no allocation, and
  nothing at all while no policy is set. Refusals are not cached. Settling a
  delivery needs no separate check, since only the subscription that received
  it can settle it.
- **Policy changes.** A new policy version clears every connection's cache.
  Subscriptions the user may no longer consume close with a new reason code,
  `Forbidden` (25), and later requests fail with a new error code,
  `ERR_FORBIDDEN` (403). A connection notices on its next event, so an idle one
  takes up to a heartbeat or topology tick. A reconcile after a reconnect is
  followed by the same sweep, since it can restore subscriptions without a
  subscribe request.
- **Forwarded sessions.** The public broker checks before forwarding, to reject
  early, and the owner checks again against the acting user, as the
  authoritative decision. A 403 from the owner is relayed unchanged. Both
  checks share the code path of a direct connection. Two tests drive them
  through a forwarded session. A protocol test puts a gateway with no
  policy in front of an owner with one, so every refusal is the owner's:
  it covers a user without a rule, a client the gateway did not
  authenticate (which must not pass as the node principal of the upstream
  session), a token limited to some roles, and the close of a forwarded
  subscription after a token revocation and after a policy change. A
  cluster test runs three brokers and logs a service in with a token at the
  public one, on a queue a private broker owns.
- **Admin API and dashboard.** Each route maps to an action. Listings include
  only topics the user may `view`, and the dashboard hides controls the user
  cannot use.

## Making it easy to manage

- **Explain a decision.** `fibrilctl access check bob view payroll.salaries`
  answers "denied by role support, rule deny 1 (`view: payroll.**`)". The
  dashboard shows the same next to every user, with a test box for any action
  and topic.
- **Effective access.** Each user's view lists what they can do, grouped by
  topic pattern, so reviewing a role does not require evaluating rules by hand.
  A pattern from an allow rule is one row. A deny rule that covers the whole
  pattern removes the action from the row, and one that covers part of it is
  listed as an exception. Overlapping patterns stay separate rows, since
  splitting them into disjoint pieces would read worse than the rules. For
  that reason the summary is a reading aid, and the exact answer for a queue
  comes from running the check for each action, which the same view does for
  the queues that exist.
- **Audit.** Policy, user and token changes are logged with who made them, and
  so are allowed destructive and administrative actions: delete, purge,
  replay, settings changes and cluster actions, each with the actor, the
  resource and the outcome. This needs no configuration. Denied requests are
  logged once per connection, user, action and resource, so a misbehaving
  client cannot flood the log.

  As built, one log per node takes entries from the admin routes and from
  client connections. It sits in the broker crate, since the protocol
  handler and the admin server both record into it and neither depends on
  the other. Each entry goes to a bounded in-memory ring, which the admin
  API and the dashboard serve, and to the broker log under the
  `fibril::audit` target, which is the durable copy. Reusing the log
  pipeline is what keeps the audit free of configuration and of storage of
  its own, at the cost of the API only reaching back to the last restart.
  The per-connection refusal set is cleared when the policy or the user
  changes, since a refusal under a new policy is news again. Entries are not
  yet gathered across nodes.
- **Check a policy file.** `fibrilctl access apply policy.toml --dry-run`
  sends the file to the broker's own validation and prints every problem,
  so typos fail before they reach a cluster. `fibrilctl access export`
  writes the stored policy in a normalized order, which keeps reviews clean.
  Validation without a reachable broker is not implemented.

## Service tokens

Services authenticate with scoped, expiring API tokens instead of shared
passwords or certificates.

- A token belongs to a user, usually a service user with no password, and
  carries a subset of that user's roles. It can never do more than its user.
- Tokens are created through the admin API, `fibrilctl` or the dashboard, are
  shown once, and are stored only as a hash in the user document.
- Each token has an expiry, an optional label and a last-used time, and can be
  revoked at once. Rotation is creating a new token, deploying it and revoking
  the old one, all admin API operations.
- On the wire a token authenticates like a password, so every client gets it
  without a protocol change.

As built:

- A token is `fbt_<id>_<secret>`. The id is public and names the token in
  listings, in the audit and when revoking. The secret is 32 random bytes,
  stored as a SHA-256 hash. A slow password hash would add nothing against
  guessing a random secret, and a fast one keeps logins cheap.
- A token login is known by a principal that carries the user and the token
  id together. The principal is what access checks, the audit and a
  forwarded session already pass along, so the role limit and a revocation
  apply wherever the check runs, including on the owner of a forwarded
  request, with no extra state to keep in step between nodes. Usernames
  cannot contain whitespace, which the combined form uses as its separator.
- Each check on a token connection looks the token up in the user document:
  a missing token is revoked, an expired one is refused, and the rest are
  checked against the policy with only the token's roles counted. The
  roles are intersected with the user's at check time, so a token follows
  its user's roles down and never up.
- The user document version is part of what cached decisions depend on, so
  revoking a token drops them on every connection and closes subscriptions
  the token had. Expiry changes no document, so a connection keeps the
  expiry time of its own token and drops its cache when it passes.
- Tokens are checked with no policy in effect too, since a token can be
  revoked or expire on its own.
- The last-used time is kept in memory on each node. Writing it to the
  replicated document would turn every login into a cluster write.
- A service user is a user record with an empty password hash, which no
  password matches.
- The admin API accepts a token wherever it accepts a user's password. The
  caller is then known by the same combined principal, and every admin
  check resolves it to the user and the token's roles: holding every
  action, unscoped `access.edit`, and the delegated scope of a role edit.
  A token that is gone resolves to nothing and is refused. Basic auth is
  verified on each request. A dashboard session is checked on each request
  as well, so it ends with its token or its user.
- The lockout guard does not count service users as editors. They sign in
  with tokens only, every token expires, and a policy resting on one would
  lock itself out in time.
- Not built: last-used times are not gathered across nodes.

## Storage

The policy is a cluster document beside the user document, replicated through
coordination and copied into each node's global store. It has its own version
for compare-and-swap edits. Its source is `cluster`, `seed` or `file`, as for
the other documents. Only `cluster` exists so far.

`PUT /admin/api/access` replaces the whole document. It takes
`{ "expected_version": 3, "policy": { ... } }` and answers 409 with the
current policy when the version is stale. A standalone broker that joins a
cluster publishes its policy once if the cluster has none.

Single changes have their own routes, which need no version and retry
internally on a concurrent write: `PUT` and `DELETE
/admin/api/access/roles/{role}` and `PUT /admin/api/access/users/{user}`.
They exist for two reasons. A delegated administrator cannot be allowed to
replace the whole document, and two people editing different roles should not
collide. `POST /admin/api/access/validate` checks a draft without storing it,
and `POST /admin/api/access/check` answers whether a user may do something and
why, from the stored policy or a draft.

### Who the admin API caller is

The admin API has two kinds of caller. The configured admin login
(`[admin.auth]`), or anyone when admin auth is off, is outside the policy. Its
credential lives in the node's own configuration, so it works whatever the
policy says and is the way back in after a mistake. A broker user signs in
with their own name and password and is limited by the policy.

Broker users are admitted only while a policy is in effect. With none, every
authenticated user may do everything, so admitting them would hand the whole
admin API to every service account.

As built, each request resolves its caller once into a permit: the operator,
who may do anything, or a user with the compiled policy and, for a token, the
roles it carries. Routes ask the permit for one action, and listings ask it
per topic, so a listing costs one policy read however many topics it holds.

- `cluster.view` was added for the pages that describe the node as a whole.
  None of the original actions fit them: they are not settings, and `view`
  is per topic. Its holder sees every topic's name and metrics through
  those pages, which is stated in the guide.
- Listings are filtered after they are built, by walking the JSON for
  objects that name a topic. The listings come from several subsystems with
  their own types, and one walk covers them all, including fields added
  later.
- The live event stream is one serialization shared by all subscribers. A
  caller who would get a family filtered is refused the stream, and the
  page falls back to polling the routes, which filter.
- `users.edit` can set credentials, so it can act as the users it manages.
  Guarding every such path by comparing what two users may do is not
  attempted. The policy itself is guarded: credentials of a holder of
  unscoped `access.edit` need that permission.
- The dashboard leaves out controls the caller cannot use. Markup states
  the need (`data-needs`, with `data-needs-topic` for a data action on one
  topic, and `data-locks` for a form that stays readable), and one script,
  `permissions.js`, applies it from `access/me` and `access/held`. The
  script watches the document, since pages redraw their rows on every
  update, and marks what is permitted: an unmarked control stays hidden, so
  a redrawn row never shows a control before its answer is in. Deciding in
  the browser from the rule text was not done, the server answers with the
  same check the routes use.
- `somewhere` in `access/me` is an estimate on the generous side: an
  allowed pattern counts unless one deny pattern covers it whole. Several
  deny rules that together remove everything still read as held. The cost
  is a control that is offered and then refused, never the reverse.
- A replay reads each requested dead letter's source queue from its headers
  and asks `publish` there before anything is replayed. A source queue that
  was deleted since is created again by the replay without asking `declare`.
- Not built: `purge` and `attention.note` have no route to check.

## Implementation order

1. The policy model, parser, pattern matching, scope containment and the
   check function, with the explanation output, as a library with unit tests.
2. The cluster document, its configuration source and the admin API to read
   and write it.
3. Protocol enforcement with per-connection caching, `ERR_FORBIDDEN` and the
   `Forbidden` close reason, in the broker and all clients.
4. Admin API and dashboard enforcement, filtered listings, and the policy
   editor with the check box (implemented, see above for what is left).
5. Forwarded session checks on both ends (implemented and tested).
6. `fibrilctl access` commands and the effective access view (both
   implemented, see the operator guide).
7. The audit of allowed destructive and administrative actions
   (implemented for the admin API and for refusals on client connections).
8. Service tokens (implemented).

## Test plan

- Pattern matching for `*`, `**`, a `*` at the start, middle and end of a
  segment, groups and the default group, including names at the 128 byte
  limit, and rejection of a second `*` in a segment.
- Evaluation: allow only, deny only, mixed, multiple roles where one denies,
  and no roles at all.
- Every protocol operation and admin route refuses a user without the action
  and accepts one with it.
- A policy change closes subscriptions that lost `consume` and leaves others
  running.
- Forwarded publishes are refused at the public broker and, with a deliberately
  stale entry policy, at the owner.
- The lockout guard refuses a policy without `access.edit`.
- A delegated administrator scoped to `payments.**` can create and assign a
  role on `payments.eu.**`, and is refused a role naming `billing.**`, an
  administration action or `access.edit`.
- `view` alone lists a topic but refuses message inspection, and `read` allows
  it. `replay` without `purge` replays but cannot empty the queue.
- A publish or subscribe that would create a queue or group is refused without
  `declare`.
- Allowed deletes, purges and replays appear in the audit with their actor.
- An expired or revoked token is refused, and a token never exceeds its user.
- A file policy round-trips through the API and the dashboard unchanged.

## Open questions

- Whether roles should include other roles. Multiple roles per user cover the
  common cases without it.
- Whether per-user publish rate quotas belong in roles or with
  [resource limits](/development/resource-limits-design/).
- Single sign-on for the dashboard, which would map external groups to roles.
