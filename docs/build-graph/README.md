# RustKube build graph

The dependency graph for building RustKube, in order: Tier-0 crates through dogfooding inside the homelab K3s
cluster, client-tool testing, and the K3s cutover. It is published to a private Mayfly wiki
("RustKube build order") with Mermaid diagrams per phase, an interactive graph artifact, and an agent spec.

| File | What it is |
|---|---|
| `graph.yaml` | **The reviewed graph**: one entry per node (`id`, `kind`, `phase`, `depends_on`, `exit_criteria`, `status`, …). Edit this through normal commits. |
| `mayfly.json` | Wiki page IDs, the artifact ID and the last-synced Agent spec revision. Contains no credentials. |
| `history/` | How the graph was made: the brief, the three independent proposals (Claude Fable 5.2, Gemini 4 Neon, GPT-6.2 Astra), the merge script, and the revision 2 review brief. Historical only; don't re-run `merge.py` to change the graph. |

Tooling is in `scripts/build-graph/`:

- `generate.py` validates `graph.yaml`, then writes the agent spec (YAML/JSON), the wiki pages and the interactive HTML to `target/build-graph/`. The file must stay in topological order: every hard dependency listed earlier, all ids known, and no `done` node depending on unfinished work.
- `mayfly.py pull | check | push` syncs with the wiki. The wiki URL including its `#key` is a credential. Pass it via `MAYFLY_WIKI_URL` or `MAYFLY_WIKI_URL_FILE` and never commit it.

## Who edits what

- **Agents** claim and finish work on the wiki's **Agent spec** page by editing only `status`, `owner`, `evidence` and `blocked_reason`, following the protocol on that page.
- **Structure** (nodes, `depends_on`, phases, exit criteria) changes only in `graph.yaml`, by reviewed commit.

## Update loop

```bash
export MAYFLY_WIKI_URL_FILE=~/.config/rustkube/mayfly-wiki-url   # mode 0600, holds the full /w/ID#key URL
python3 scripts/build-graph/mayfly.py pull       # merge wiki status edits into graph.yaml
# edit graph.yaml if needed, then commit graph.yaml + mayfly.json
python3 scripts/build-graph/generate.py          # writes target/build-graph/
python3 scripts/build-graph/mayfly.py push       # refuses if the wiki changed since the last pull
```

`push` updates only the pages whose content changed and records the new Agent spec revision in `mayfly.json`,
so commit that file afterwards.
