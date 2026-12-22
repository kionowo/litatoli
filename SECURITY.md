# Reporting a vulnerability

Email **security@kionowo.com**. Please do not open a public issue for a
vulnerability: the first people to read it would be the ones best placed to use
it.

Tell us what you did, what happened, and what you expected. A chain, the
command you ran and its output are worth more than a description. Reproduce it
with the `litatoli` binary on your own machine — `docs/GETTING-STARTED.md`
writes and verifies a first chain in a few minutes. **Do not test against
`api.litatoli.dev`**: it holds other people's evidence, and we cannot tell your
probe from an attack.

We will acknowledge your report, tell you whether we can reproduce it, and say
what we intend to do. If we disagree that it is a vulnerability we will say why
rather than go quiet. We have no bounty programme and will not pretend
otherwise; we will credit you in the release notes if you want to be named.

## What this covers

The `litatoli` command and the `litatoli-core` library in this repository. The
latest release is the only version that gets fixes — there is no maintained
older branch, and a fix lands in a new release rather than a patch to an old
one.

## What is in scope, and what is already known

In scope: a record or a chain that still verifies after it was changed,
reordered or spliced; a signature or keyed-MAC check that accepts what it should
refuse, or leaks through its timing what it compares; a witness or timestamp
receipt that is accepted although forged, replayed or bound to another head; a
token or a request that leaves over plain http when the code says it does not.

Not a vulnerability, because it is how the format is built and documented:

- **A chain proves who signed it and that it was not changed since, not that
  what it records happened.** Whoever holds the signing key can write any
  chain. `docs/REFERENCE.md` says so in "What Litatoli does NOT verify", and
  its "Limitations" section lists the rest. A limitation stated there is not a
  new finding.
- **The format is public.** `docs/FORMAT.md` specifies it. Security rests on the
  keys, not on the format being secret.
- **The engine is source-available, not open source.** Reading it is allowed.
  The licence (`LICENSE`, BUSL-1.1) governs what you may do with it, and a
  licence question is not a security report — use the same address and say so.

## Keys and secrets

If you believe one of our keys or secrets has leaked — a signing key, a
witness key, a token in a log — say so in the first line of the email. That is
the one case where we would rather be woken up.
