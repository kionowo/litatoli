# The first chain

A real evidence chain, produced on 2026-10-13 over real work, kept here so it
can be read by someone who was not present when it was made.

It records four links from one day's change: the requirement written into the
format, the test that holds it, the documentation build that publishes it, and
the commit that landed it. The change is the one that made a log's head signed
(format 2, [FORMAT.md §2.1](../FORMAT.md)) — so this chain is also the first
specimen whose head a verifier may rely on.

**The code it attests was written by Claude Code, not by any tool in this
repository.** That is the property the whole product rests on — an evidence
layer that can only vouch for what it generated itself is a feature of a code
generator, not infrastructure.

Every link was sealed from the **actual** output of the command it names. None
of it was transcribed by hand; a step that had failed would appear here as a
failure.

## Verify it yourself

You need the `litatoli` binary and nothing else. No key, no config file, no
network, no account — verification is offline by construction, which is what
makes the artefact usable in an air-gapped estate.

The chain is also published at
**<https://litatoli.dev/sample-chain.jsonl>** (with `sample-chain.head` and
`sample-chain.pubkey` beside it), served as text so it opens in a tab — you do not need this
repository to check it.

```sh
litatoli verify-chain --log-file chain.jsonl \
  --expected-pubkey 0bde8de79e0482febf0dfb8efc59aee9cf38211c3091061a622313a652217c08 \
  --expected-head   3375787ac3ea17c51b545271bae4c3e61e8439c6ff4b8f37ca9e03b43be2138c
```

Expect `overall_ok: true`, and a `proves` field reading *chain integrity AND
signer identity, AND that no entry was removed from the end*.

**Or verify it without our binary.** The format is
[specified in full](../FORMAT.md), and a second implementation in Python —
[`verify_bundle.py`](https://github.com/kionowo/pimatika/blob/main/tools/verify_bundle.py)
in the PimaTika repository, which needs `blake3`, `cryptography` and `pyyaml`
and no litatoli code — reaches the same verdict on all four files here:

```sh
python3 verify_bundle.py --chain chain.jsonl \
  --expected-pubkey 0bde8de79e0482febf0dfb8efc59aee9cf38211c3091061a622313a652217c08 \
  --expected-head   3375787ac3ea17c51b545271bae4c3e61e8439c6ff4b8f37ca9e03b43be2138c
```

**Pass both pins, and read `proves` rather than `overall_ok`.** Drop
`--expected-pubkey` and the command refuses to run at all, because a log signed
end to end by one attacker's key is perfectly self-consistent. Drop
`--expected-head` and it runs, but says — in the report and on stderr — that it
cannot see entries cut from the end. `overall_ok: true` is the same `true` with
and without the head pin; `proves` is where the difference lives.

## These four files must never be edited

They are signed bytes, and the signature is over what was recorded on
2026-10-13 — including the output of the commands, verbatim. A search-and-
replace across the repository reaches into them like any other text file, and
the signature then reports what it is built to report: the chain fails.

That happened once. A company rename rewrote a name inside a recorded command's
stdout, and the specimen this page invites you to verify stopped verifying. Two
of the broken copies also started failing for the wrong reason, so the lesson
below — that only a pinned head catches a truncation — stopped being
demonstrable.

That chain is gone, and not because of the rename: it recorded commands run
against three sibling repositories, so their names and a developer machine's
path layout were sealed into payloads no edit can reach. What replaced it
records work in this repository and nothing else.

The chain recorded on 2026-08-25 to replace it is gone too. Its entries were
format 1, whose signature does not cover the entry's own MAC — the value the
head pin compares. Someone without the MAC key could cut it short and write the
old head into the new last entry, and every check passed with the key and the
head pinned. Verifiers now refuse to call a format-1 head proof of anything
(`head_unauthenticated`), and its keys were gone, so it could not be extended
with a format-2 entry. This one was recorded in format 2 from the start.

Nothing here can be re-signed: the keys are gone, on purpose (below). Restore
from git rather than fix by hand, and exclude `docs/first-chain/` from any sweep
that edits files in bulk. `cli/tests/documented_examples.rs` fails the build if
one of them stops behaving as the table below says.

## The signing keys are gone, deliberately

They were generated for this chain and never persisted anywhere. This is not a
gap: **verification never needs them.** The public key is what you pin, and it
travels inside every entry; the private half only ever mattered to whoever
appended. A chain that needed its author's secret to be checked would be
useless to an auditor.

The practical consequence is that this chain can be *verified* forever and
*extended* never. For a specimen, that is the right trade.

## The three broken copies are the point

A chain that verifies proves nothing until you have watched it refuse. Each of
these is `chain.jsonl` with one specific attack applied, and each must fail:

| File | What was done to it | What catches it |
|---|---|---|
| `tampered.jsonl` | Link 2's recorded result flipped from pass to fail | Ed25519 signature over the payload |
| `deleted.jsonl` | Link 2 removed from the middle | `seq` gap **and** `prev_hash` break — two independent checks |
| `truncated.jsonl` | The last link cut off the end | **Only** the pinned `--expected-head` |

Run the same command against each. The third is the interesting one: without
`--expected-head` it *passes*, and it should — cutting the end of a log leaves
nothing to find, since the remainder still numbers 1..n and still chains, and
the same cut removes any checkpoint that would have betrayed it. That is why
the head has to be recorded outside the log, and why this was fixed to be
stated rather than implied.

## What this chain does not do

It proves provenance: who wrote what, which test ran, what its real result was.

It does **not** say "this satisfies clause 5.5 of IEC 62304". Clause
attribution is a separate capability, outside Litatoli itself.
