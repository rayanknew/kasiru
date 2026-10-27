# Changelog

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
