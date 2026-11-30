# How Memory Gate compares

Where this project sits among other ways of giving assistants a memory, what it adds, and what it lacks. Only
facts that can be checked; where one named project is described, every statement is taken from that project's own
pages, with the link and the date it was read.

## Three kinds of related work

**MCP servers that expose a notes folder directly.** A server gives an assistant tools to list, read and write the
files of one folder or one note application. In its simplest form, every caller reaches the whole folder. This is
the shortest path for one person and one assistant.

**Agent memory layers and services.** A library or a service that an agent calls to store and recall facts, often
extracted automatically from conversations and found again by meaning. The memory belongs to the agent or the
application that embeds it.

**Hosted "one memory for every AI" products.** A service keeps one memory and connects it to several assistants,
with sign-in, connectors to mail, calendars and documents, and a web interface to look at what was saved.

Memory Gate is none of these. It is a small reference implementation of one idea: a wall with two sides around a
folder of notes that several assistants share.

### What Memory Gate adds

- **Scopes per consumer inside one memory, enforced in the database.** Each assistant logs in to Postgres as its
  own role and sees only the notes of the scopes that role is a member of. A note in another scope answers like a
  note that does not exist.
- **Writes only as proposals.** No assistant holds a credential that can change a note.
- **A person approves.** Each proposal is read in a terminal tool that makes hidden characters visible, and is
  approved or rejected against the revision the person saw.
- **One writer.** A single program appends approved text as a marked block and never changes existing text.
- **An append-only record.** Proposals are immutable, and every decision and write adds a history row.
- **A verifier.** A separate read-only tool checks a live database against the expected roles and grants.

### What it lacks compared with them

- No search by meaning: no embeddings, no vector index. Search is by words.
- No connectors: nothing reads mail, chat, calendars or documents. Notes get into the vault by hand, or by a
  proposal.
- No automatic capture: nothing is saved unless an assistant proposes it and a person approves.
- No hosted option and no web interface. Review is a command-line tool, and nothing announces a new proposal.
- No OAuth: static bearer tokens only, so some clients cannot connect ([connecting-clients.md](connecting-clients.md)).
- No editing by assistants: a proposal can append to a note or create one, nothing else.
- One vault per deployment, one writer, and manual operations.

If you want an assistant to remember things on its own and find them by meaning, an agent memory layer or a
hosted memory fits better. If one person uses one assistant on their own notes, a plain notes server is simpler.
Memory Gate is for the case where several assistants share notes that are not all meant for all of them, and
where a person wants to see every change before it is made.

## GBrain

GBrain (<https://gbrain.io>) describes itself as "an AI memory" that several assistants "read from and add to"
([llms.txt](https://gbrain.io/llms.txt)). It exists as an open-source project to run yourself
(<https://github.com/garrytan/gbrain>) and as a hosted service at gbrain.io.

The two projects aim at different things. GBrain offers a memory that assistants read from and add to, as an
open-source project and as a hosted service. Memory Gate offers a read and write wall around a folder of notes
and little else. The table says what GBrain's own pages state; it is not a ranking, and it says nothing about
quality.

**Read on 2026-11-29. The pages may have changed since, and this table may be out of date: check the links.**
The table quotes what those pages say and draws no conclusion from what they leave out.

| Topic | GBrain, in the words of its own pages | Source (as of 2026-11-29) | Memory Gate |
|---|---|---|---|
| How the memory is stored | Open-source project: "gbrain keeps your knowledge as Markdown files with YAML frontmatter, in a folder you own and normally version in Git. Those files are the record. gbrain indexes them into Postgres (embedded PGLite by default, or Postgres with pgvector) with embeddings and keyword search for recall, and that index can be rebuilt from the files at any time." Hosted service: "One markdown file per thing it knows, on a server that belongs to the workspace." | [where-your-memory-lives.md](https://github.com/garrytan/gbrain/blob/master/docs/guides/where-your-memory-lives.md); [Markdown files](https://gbrain.io/memory/features/plain-text-files) | Markdown files in a folder are the record. `memory-gate-sync` copies them into Postgres with a keyword index. No embeddings |
| How assistants connect | Hosted service: "There are two ways in: `gbrainio`, GBrain Cloud's command line, and MCP." The MCP address is "One address, the same for every AI"; "Codex signs itself in over OAuth, the way Claude and ChatGPT do", "Cursor takes a key instead of signing in". Open-source project: a local stdio server (`gbrain serve`), or a remote one: "Hosted brains use native OAuth or a private handoff" | [llms.txt](https://gbrain.io/llms.txt); [Use the memory from other AIs](https://gbrain.io/docs/workspace/memory-anywhere); [What a connected AI can reach](https://gbrain.io/docs/tools/what-an-ai-can-reach); [README](https://github.com/garrytan/gbrain/blob/master/README.md) | MCP over HTTP with one static bearer token per consumer, or a local stdio server for one consumer, whose client then holds a database credential ([server.md](server.md#local-stdio-mode)). No OAuth, no command line for assistants |
| Permissions per assistant inside one memory | Hosted service: "Read or Read & Write access to the memory, per AI"; "The connection never reads private notes or private facts"; and "Memory is per workspace, and everyone in that workspace sees all of it. There is no per person view inside one, and no way to hide part of a workspace from someone who has access to it." Open-source project: an "OAuth client with `read`, `write`, or `admin` scope" may call "Its granted MCP operations, subject to source and operation restrictions"; "Grants are per source, so lay sources out by who may read them"; inside one source, "put `readable_by` on the pages only some members may read, or keep a whole folder to them" with an access rule | [Access levels](https://gbrain.io/memory/features/permissions); [What a connected AI can reach](https://gbrain.io/docs/tools/what-an-ai-can-reach); [Memory](https://gbrain.io/docs/workspace/memory); [ADMIN.md](https://github.com/garrytan/gbrain/blob/master/docs/mcp/ADMIN.md) | Each consumer reads only the scopes its own database role is a member of. A scope is a set of path prefixes. Postgres enforces it; a hidden note answers like a missing one |
| Writes by an assistant: applied at once, or reviewed first | Hosted service: at Read & Write an assistant "can save, change and delete notes"; "When another AI, or you, changes a note, the wording it replaced is kept", and a person can "Put this version back"; "A deleted note can be brought back for 72 hours". Read & Write "does not let it confirm a note: only a person at the workspace's own terminal confirms one." Open-source project: "A write lands in the file and the database together and is committed to Git afterwards." (the default mode) | [What a connected AI can reach](https://gbrain.io/docs/tools/what-an-ai-can-reach); [Memory](https://gbrain.io/docs/workspace/memory); [where-your-memory-lives.md](https://github.com/garrytan/gbrain/blob/master/docs/guides/where-your-memory-lives.md) | Never applied at once by default. A proposal waits for a person; one writer then appends it as a marked block. The owner can exempt path prefixes (`auto_approve`) |
| Search | Hosted service: search "matches the words in a question" and "also matches what the question means, with vector search". Open-source project: "it starts with no API keys: search is by keyword until you add one" | [Memory](https://gbrain.io/docs/workspace/memory); [README](https://github.com/garrytan/gbrain/blob/master/README.md) | By words only (Postgres full-text search) |
| Licence | Open-source project: "GBrain is MIT-licensed and free to self-host". Hosted service: "gbrain.io is optional paid hosting"; its terms are on the service's own page and are not summarised here | [README](https://github.com/garrytan/gbrain/blob/master/README.md); [LICENSE](https://github.com/garrytan/gbrain/blob/master/LICENSE); [terms](https://gbrain.io/trust/terms) | Apache-2.0 |
| Hosting | "This is GBrain Cloud: GBrain runs each workspace and its memory." The open-source project "is for running it on your own machine" | [llms.txt](https://gbrain.io/llms.txt) | Self-hosted only. There is no hosted Memory Gate |

No other project is named on this page: none was checked in the same way.
