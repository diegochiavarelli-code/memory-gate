# Security policy

## Reporting a vulnerability

Please do not open a public issue for a security problem. Use the "Report a vulnerability" button (private
vulnerability reporting) in the Security tab of this repository on GitHub. There is no email address for reports.

A good report says which invariant breaks, on which version or commit, and how to reproduce it: ideally a failing
test, or the steps against the demo. Do not include real notes, tokens or connection strings.

Please give the maintainer a reasonable time to fix a problem before you publish it, and say in the report if you
have a date in mind.

## Supported version

The latest release and the `main` branch. Fixes go into the next release; none are backported.

## What to expect

The project is maintained by one person on a best-effort basis. There is no guaranteed response or fix time, and
no bounty. Memory Gate has not been audited by a third party.

## What counts as a vulnerability

A way to break one of the things the project claims ([README](README.md#security-model-in-one-page),
[threat model](docs/threat-model.md)):

- reading a note, a title, a path or the existence of a note in a scope without being a member of it;
- writing to the vault without an approval, or changing an existing proposal, decision or history row;
- acting as another consumer, or making a proposal appear under another consumer's name;
- the writer or the sync reading or writing outside the vault folder;
- proposal text that hides part of itself from the person who approves it, or that forges the writer's block
  marker;
- a token, a DSN, or the text of a note or a proposal appearing in a log or an error message;
- the verifier passing on a database whose wall is broken in a way it claims to check;
- a problem in the repository itself: its CI configuration, its dependencies, the demo's handling of secrets.

## What does not

These are documented behaviour, not vulnerabilities. Reports that improve them are welcome as ordinary issues.

- The known limitations listed in the [threat model](docs/threat-model.md#known-limitations), for example the
  missing TLS and rate limits, the oracle in the outcome of an approved proposal, or timing differences between a hidden and a missing
  note.
- The bypasses of the guard hooks listed in [`kit/hooks/README.md`](kit/hooks/README.md#known-bypasses). The
  hooks are heuristics; a bypass that is not on the list is worth an ordinary issue or a test row.
- Anything that requires operating system access as the user that runs the tools, the schema owner's role, or a
  database superuser.
- Denial of service by an authenticated consumer.
- What a language model does with a note it was given, and what a client does with a note after reading it.
