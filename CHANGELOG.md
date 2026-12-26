# Changelog

## 0.2.0 — 2026-12-26

The firewall release: what leaves is checked as a whole, not message by message.

**Privacy**
- The whole outgoing request is cleaned and checked: tools, answer schemas, tool arguments (keys and numbers too), `stop`, metadata. For `personal` only known request fields leave. Anything that cannot be checked (images, files, audio, unknown parts) goes to the local model.
- `public` hides API keys, passwords, cards and seed phrases everywhere in the request.
- Header names have no case; when header, body and client disagree, the stricter class wins; `min_class` per client.
- Names are hidden by the words as written, so rare names in any case form are covered; a given-name rule for Russian and Ukrainian works next to the detectors. A surname that appears before the full name is hidden too.
- A surname without a given name is recognised by its form (Russian and Ukrainian).
- Two people are never merged into one: Мария and Марина, Александр and Александра stay apart. When a form fits both, the words come back exactly as written.
- The `uk` extra now installs what its model needs to load; a Ukrainian model that is installed but does not load keeps Ukrainian text local and shows as `degraded`.
- A detector that failed keeps the request local. A second look searches the cleaned request for names that are still readable.
- An answer is restored only from tokens issued in the same request. API keys, cards and seed phrases are never written to the token table.
- Spaced IBAN, cards of 13-19 digits, labelled passwords, IP addresses, document numbers, VIN and licence plates.
- The dictionary file can no longer be seen half-written or be overwritten by two processes at once.

**Routing**
- `model: "auto"` picks a tier by size and kind of task; `auto` in the answer says why.
- Limits hold under parallel load; `daily_cost` per client; a failing model rests alone, a rejected key rests the whole backend; a local model never rests.
- A misspelt tier is a 400, not a silent local answer.
- `POST /v1/kasiru/stop` closes the cloud or everything.

**Server**
- Real streaming from cloud backends with restoration on the fly; tool calls are sent whole; a cut stream ends with an error event.
- Requests from web pages and unknown host names need a key. Without a key, loopback is no longer the administrator once keyed clients exist (`trust_localhost` brings it back).
- `/health` answers while the local model sleeps and says so in `local_ready`.
- Reload is all or nothing: a broken config leaves the old one working and returns 422.
- Dockerfile with pinned, hashed dependencies and both language models.

**Before upgrading**
- `embeddings.url`, `ollama_url` and backends marked local must have an address in your own network, otherwise the server refuses to start (`own_machine: true` for a backend that really is yours).
- `/api/chat` and `/api/generate` are closed unless `ollama_passthrough` is on: they bypass the data classes.

## 0.1.4 — 2026-10-27

Silent-failure review: every degradation now reaches the audit line or refuses to start.

- A detector failure (Ollama NER down, Natasha failing at call time) is reported as `ner_error` and never cached as "nothing found".
- `privacy.ner=natasha` without the library, `ner=ollama` without a model, an unknown phone region: the server refuses to start instead of running with the layer off.
- Missing optional validators and morphology dictionaries are listed at startup, in `kasiru check`, in `/v1/kasiru/stats` and as `degraded` in every audit line; a crashing validator now tokenises on doubt.
- A candidate dropped for its data class is a visible `skip` in the route; a config warning names tiers whose cloud backend accepts only `public`; `daily_cost` without a price is a config error.
- The leak check and the substitution share one word boundary and the leak check runs on the real text, not on JSON; dictionary terms are leak-checked and survive reload.
- `unrestored` counts tokens a cloud model rewrote beyond repair; the message `name` field is scrubbed; an unknown data class falls to `secret` and is recorded as `class_requested`.
- Cloud answers without usage get an estimated token count flagged `tokens_estimated`, so budgets still trip.
- Malformed provider bodies are a 502 with a retry, not a crash; handler crashes and mid-stream failures write an audit line; a corrupt token table refuses to start; quota state keeps a `.bak`.
- Requests whose only local backend is `ollama`-kind take the non-streaming path instead of a 503.

## 0.1.2 — 2026-10-27

- Restoration tolerates tokens rewritten by cloud models: non-breaking hyphens and dashes, case, spaces (`[Person‑7]`).

## 0.1.1 — 2026-10-27

- Keyless (proxy-trusted) clients: a reverse proxy that authenticates callers sets `X-Client`, and a client entry without a key is matched by that name from loopback.
- `embeddings.url`: `/v1/embeddings` is proxied to a local embeddings server (never to the cloud).

## 0.1.0 — 2026-10-27

First public release.

- OpenAI-compatible gateway with data classes (`secret` / `personal` / `public`) and tiers with a local last resort.
- Four-layer reversible pseudonymisation: validated identifiers, lemma-matched dictionary, Russian and Ukrainian NER, secret markup; persistent tokens; leak check before sending; split mode.
- Tool calls pass through; restoration inside tool-call arguments; real streaming on local routes.
- Client keys with forced or default class, default tier and admin flag.
- Daily quotas per backend (requests, tokens, cost), cool-downs, per-backend concurrency, per-model prices.
- Audit log without content, `kasiru report`, `kasiru scrub`, `kasiru entities`, `kasiru check`, `kasiru init`.
- Service templates for launchd and systemd.
