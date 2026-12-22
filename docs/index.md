# Litatoli

The evidence layer for AI-written code.

*Litatoli* ("testimony / evidence" in Lingala) helps answer one question: **what did
a model actually produce, against which requirement, verified how, approved by
whom, and sealed when?** It seals the evidence your workflow submits about that
into a chain that verifies offline, with no
server in the loop — so the artefact you ship is the artefact an auditor reads.

**Litatoli records evidence about code it did not generate.** It is not tied to any code
generator: point it at output from Copilot, Cursor, Claude Code, an in-house
agent, or a human. That independence is what makes the evidence worth anything —
a tool that both produces an artefact and vouches for it is worth less to an
auditor than one that hands the record to something else.

## Where to start

- **[Getting Started](GETTING-STARTED.md)** — from an empty shell to a first
  sealed-and-verified chain, in a few minutes.
- **[Reference](REFERENCE.md)** — every command, flag and evidence type.
- **[Evidence format](FORMAT.md)** — the on-disk shape, so a third party can
  verify a chain without running our code.
- **[The first chain](first-chain/README.md)** — a real chain produced over
  real work, kept so it can be read by someone who was not there.
- **[中文文档](zh/index.md)** — the 国密 suite and HarmonyOS package attestation,
  written in Chinese rather than translated. The reader those two pages are for
  is an auditor, and an auditor reads them in their own language or not at all.

## Two more things it does

**Prove that the package you shipped is the one you built.** A HarmonyOS HAP and
an Android APK are ZIP archives, and a ZIP stamps a date on every entry, so two
builds of one unchanged source are two different files. `attest-package` records
a digest the date does not move, and the SDK version that compiled the bytecode
— read out of the package itself, with no SDK installed. `compare-package` then
answers whether two packages carry the same payload. See
[Reference](REFERENCE.md).

## What a chain gives you, exactly

A chain is **tamper-evident**, not tamper-proof: any edit, insertion,
reordering or deletion inside it breaks it, and verification reports which
entry fails. Entries cut from the *end* leave a chain that still verifies, so
pin the head you recorded when the log was closed (`--expected-head`). That is
the guarantee — detection, not prevention. A chain cannot show that every
relevant event was submitted to it.

Verification is **offline and third-party**: it checks the chain and the
signature against a public key you pin yourself. Nothing calls home, and nothing
needs our servers to be running — a year from now, or after we are gone.

Which algorithms do that work is the chain's **suite**, and a chain is written
with one for its whole life: keyed BLAKE3 with Ed25519 by default, or HMAC-SM3
with SM2 — 国密 — for evidence that has to satisfy a Chinese cryptographic
assessment. The verifier reads each entry's own `algorithm` and needs no flag.

The evidence is an **input an auditor can use**. It is not a certification, and
Litatoli does not claim conformance to any standard on your behalf.
