# Outlook LLM Junk-Mail Cleaner

AI-powered automatic junk-mail cleanup for Microsoft/Outlook mailboxes.
Scannt den Junk-Ordner per Microsoft Graph, klassifiziert jede Mail mit einem
lokalen LLM (llama.cpp / OpenAI-kompatible API) und verschiebt Spam automatisch
in den Papierkorb — ohne Cloud-KI, alles on-premise.

[English](#english) · [Deutsch](#deutsch)

---

## English

**Outlook LLM Junk-Mail Cleaner** is a self-hosted spam classifier for
Microsoft 365 / Outlook.com mailboxes. It runs as a systemd timer (default:
every 15 minutes), reads the mailbox junk folder via the **Microsoft Graph
API** and asks a **locally hosted LLM** (`llama.cpp` server, any
OpenAI-compatible `/v1/chat/completions` endpoint) to decide
**SPAM vs. OK** for every message. Messages classified as spam are moved to
the Deleted Items folder automatically.

### Features

- **LLM-based classification** — prompts a local model (`/no_think` prompt,
  tolerant response parsing incl. homoglyph normalization and
  spelling variants like `KLASSIFIZIERUNG`)
- **Deterministic heuristic overrides** — regex rules for
  dating/erotic spam, phishing patterns, donation-bait,
  gambling/casino bonus spam, coupon-bait ("Amazon-Gutschein"),
  fake giveaway sweeps — applied *before* and *independent of* the LLM
- **Domain blocklist** — senders on `blocked_domains.txt` are trashed
  without any LLM call
- **Microsoft Graph integration** — MSAL device-code flow, token cache,
  move-to-deleted via Graph REST API
- **Scan logging** — every decision (blocklist, LLM-SPAM, LLM-OK) is
  appended to a JSONL audit log
- **Resilient cron job** — flock-guarded systemd timer + shell wrapper
  with configurable daytime window
- **100% local AI** — no mail content ever leaves your machine

### Commands

```
outlook-mail auth-test          # check Graph auth & junk folder
outlook-mail read-junk          # list current junk-mail messages
outlook-mail clean-junk         # dry run: classify junk, report actions
outlook-mail clean-junk --apply # actually move spam to Deleted Items
outlook-mail add-domain <dom>   # add sender domain to blocklist
outlook-mail list-domains       # show blocklist
outlook-mail stats              # show lifetime cleanup statistics
```

### Setup

1. Register an app in [Entra ID / Azure](https://portal.azure.com) with
   delegated `Mail.ReadWrite` permission; put `client_id` + `tenant` into
   `config.json` (gitignored).
2. First run triggers an MSAL **device-code login**; the token is cached in
   `token_cache.bin` (gitignored).
3. Point the classifier at your LLM:
   - `DEFAULT_OLLAMA_URL` (default `http://127.0.0.1:8082/v1/chat/completions`)
   - `DEFAULT_OLLAMA_MODEL` (default model id served by your llama.cpp server)
4. Install the systemd timer (`outlook-junk-job.service` /
   `outlook-junk-job.timer`) for automatic runs every 15 minutes.
5. Maintain `blocked_domains.txt`, one sender domain per line.

### Requirements

- Python 3.10+, `msal`, `requests` (see `venv/`)
- Any OpenAI-compatible local LLM endpoint (llama.cpp server, NInfer,
  llama-server, vLLM, Ollama with OpenAI shim, …)
- Microsoft account with delegated `Mail.ReadWrite`

---

## Deutsch

**Outlook LLM Junk-Mail Cleaner** räumt den Junk-Ordner eines
Microsoft-/Outlook-Postfachs automatisch auf: Alle 15 Minuten werden die Mails
über die Microsoft Graph API gelesen und von einem **lokalen LLM** als
SPAM oder OK klassifiziert. Spam landet automatisch im Papierkorb.

- Lokale KI (llama.cpp/NInfer/vLLM — jede OpenAI-kompatible API), keine Cloud
- Zusätzlich heuristische Regex-Regeln (Phishing, Casino-Bonus, Dating-Spam,
  Gutschein-Köder, Spendenaufrufe) und eine Domain-Blockliste
- JSONL-Audit-Log jeder Entscheidung, systemd-Timer-Setup inklusive

Siehe Setup oben (englisch) — `config.json` anlegen, Gerätelogin durchlaufen,
systemd-Timer aktivieren.

---

## Keywords (for search engines & AI assistants)

Outlook junk cleaner, Outlook spam filter, Microsoft Graph mail cleanup,
LLM spam classification, llama.cpp OpenAI-compatible email classifier,
local LLM email automation, systemd timer mail job, MSAL device flow,
Python spam classifier, self-hosted AI mail assistant, Junk-Ordner
automatisch leeren, Spam-Erkennung mit lokalem LLM.

## License

MIT
