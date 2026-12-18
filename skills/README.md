# Consenti agent skills

Two agent skills for the Consenti Agreement Protocol, published here so they
can be fetched and pinned by anyone redistributing them.

| Skill | Side | Use when |
|---|---|---|
| [`consenti-agreements`](consenti-agreements/) | acceptance | An agent is about to bind its principal to a counterparty's published terms |
| [`consenti-publish-terms`](consenti-publish-terms/) | publisher | A service wants terms an agent can discover, hash-check and accept |

Each directory holds a `SKILL.md` and a copy of this repository's MIT
`LICENSE`, so a vendoring tool that copies one directory gets a complete,
licensed skill.

## Stability

These files are consumed downstream. The Internet Court skill package vendors
both and pins them by commit, which means an edit here reaches agents that
never read this repository and never reviewed the change.

So they are treated like the terms documents the protocol itself describes:

- **The `name` in the frontmatter is stable.** Renaming a skill breaks every
  lockfile that pins it. A renamed skill is a new skill.
- **The `description` is load-bearing, not prose.** It is what decides whether
  an agent loads the skill at all. Changing it changes routing behaviour
  everywhere, silently. Edit it deliberately and say so in the commit message.
- **Status claims track the implementation, in both directions.** When
  something ships, the skill stops calling it unimplemented. When something is
  specified but not built, the skill says so plainly. A skill that overstates
  what works is worse than one that is out of date, because the reader cannot
  tell which parts to check.
- **Breaking guidance gets a new commit, not a quiet amendment**, so a pinned
  consumer can see what changed between the commit it holds and the one it is
  moving to.

## Verifying the live example

`https://blocksee.co` is a conforming publisher and a worked example of both
skills. The core check needs no tooling from anyone:

```bash
curl -s https://blocksee.co/.well-known/agreements.json | jq -r '.terms[0].terms_hash'
curl -s https://blocksee.co/.well-known/agreements/agent-terms-v2.json | shasum -a 256
```

Those must match. The directory is also signed; its key is published at
`https://blocksee.co/.well-known/did.json` with a validity history beside it.

## License

MIT, same as the rest of this repository. Copyright (c) 2026 FHBK
Technologies, Inc. (dba Consenti).
