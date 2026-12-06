# sieve-filter-generator

Automatically induce compact, human-auditable, zero-false-positive RFC 5228
Sieve spam filters from labelled **spam** and **ham** email corpora—either
directly over read-only **IMAP** or from local `.eml`, `Maildir`, and `mbox`
archives.

## Features

- **PySide6 Desktop Workbench (`sieve-gen gui`)**: Interactive desktop UI with
  saved connection profiles, opt-in OS keyring credential storage, checkable
  IMAP folder selectors (`Spam`, `Ham`, optional `Sent`), live rule toggles,
  a **Near-Misses** leaked-spam triage tab, safe plain-text message inspection,
  and live Standard / Roundcube `.sieve` + Visual Guide tabs.
- **Strictly Read-Only IMAP Ingestion**: Uses `EXAMINE` (`readonly=True`) and
  `BODY.PEEK` so unread (`\Seen`) flags and remote mailbox state are never
  altered.
- **Configurable Sieve Extensions**: Defaults to `fileinto`, `body`, `regex`,
  `relational`, `comparator-i;ascii-numeric`, and `imap4flags`, with full
  GUI checkboxes and `--extensions` / `--enable-extensions` /
  `--disable-extensions` overrides.
- **Generalisable Rules & Zero-FP MILP**: Mines registrable domains,
  subdomains, TLDs, authentication results, guarded `X-Spam-*` scores, and
  `scikit-learn` subject/body phrases, then solves a campaign-weighted HiGHS
  MILP set-cover problem verified by an internal RFC 5228 simulator.

## Installation

```bash
uv sync
```

## Quick Start

### Desktop Workbench (PySide6)

```bash
uv run sieve-gen gui
# or: uv run sieve-gen-gui
```

### Command-Line Interface

```bash
# 1. Inspect available IMAP folders (read-only)
uv run sieve-gen list-folders \
  --imap-host mail.example.com \
  --imap-user alice@example.com

# 2. Generate a filter directly from IMAP folders
uv run sieve-gen generate \
  --imap-host mail.example.com \
  --imap-user alice@example.com \
  --imap-spam-folder "Junk" \
  --imap-ham-folder "INBOX" \
  --imap-sent-folder "Sent" \
  --format roundcube \
  --output spam-filter.sieve

# 3. Generate from local Maildir/mbox/.eml paths with custom extensions
uv run sieve-gen generate \
  --spam ./Spam.mbox \
  --ham ./Inbox.mbox \
  --extensions fileinto,body \
  --output spam-filter.sieve

# 4. Evaluate an existing .sieve script
uv run sieve-gen evaluate \
  --script spam-filter.sieve \
  --spam ./spam \
  --ham ./ham
```

## Development & Testing

```bash
uv run ruff check src tests
uv run mypy src
QT_QPA_PLATFORM=offscreen uv run pytest -v
```
