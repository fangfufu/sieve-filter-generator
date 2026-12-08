# sieve-filter-generator

Automatically induce compact, human-auditable, zero-false-positive RFC 5228
Sieve spam filters from labelled **spam** and **ham** email corpora—either
directly over read-only **IMAP** or from local `.eml`, `Maildir`, and `mbox`
archives.

## Features

- **PySide6 Desktop Workbench (`sieve-gen gui`)**: Interactive desktop UI with
  saved connection profiles, opt-in OS keyring credential storage, checkable
  IMAP folder selectors (`Spam`, `Ham`, optional `Sent`), live rule toggles,
  a **Near-Misses** leaked-spam triage tab, an **Escaped Spam** inspection tab
  with a live **Rule Crafter** (real-time simulator FP checks and `AND`/`NOT`
  remediation), a **Detection Features** tab for constructing Sieve rules fed
  into $k$-fold cross-validation, safe plain-text message inspection, and live
  Standard / Roundcube `.sieve` + Visual Guide tabs.
- **Strictly Read-Only IMAP Ingestion**: Uses `EXAMINE` (`readonly=True`) and
  `BODY.PEEK` so unread (`\Seen`) flags and remote mailbox state are never
  altered.
- **Direct ManageSieve Deployment (RFC 5804)**: Connects over `STARTTLS`,
  implicit `SSL/TLS`, or unencrypted (`none`, e.g. `localhost`) with separate
  ManageSieve credentials and keyring storage, validates scripts server-side
  via `CHECKSCRIPT`, backs up prior remote scripts locally (`0o600`), supports
  explicit `Auto` / `Standard` / `Roundcube` upload format selection, and
  losslessly merges generated rules into the active script (or deploys
  standalone).
- **Opt-In Retroactive IMAP Sweep**: Scans existing IMAP folders read-only to
  preview matches (protecting `Sent` correspondents and confirmed ham), then
  applies approved moves via `UID MOVE` (or `UID COPY` + `UID EXPUNGE`).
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

# 4. Evaluate an existing .sieve script (with escaped-spam breakdown)
uv run sieve-gen evaluate \
  --script spam-filter.sieve \
  --spam ./spam \
  --ham ./ham \
  --show-escaped

# 5. Test a crafted Sieve rule expression & check ham false positives
uv run sieve-gen test-rule \
  --test 'header :contains "Subject" "urgent wire"' \
  --spam ./spam \
  --ham ./ham

# 6. Deploy to a ManageSieve server (dry-run diff, then apply)
uv run sieve-gen deploy \
  --script spam-filter.sieve \
  --sieve-host sieve.example.com \
  --sieve-user alice@example.com \
  --dry-run

# 7. Retroactively sweep existing IMAP mail (dry-run first)
uv run sieve-gen sweep \
  --script spam-filter.sieve \
  --imap-host mail.example.com \
  --imap-user alice@example.com \
  --imap-folder "INBOX" \
  --imap-sent-folder "Sent" \
  --dry-run
```

## Documentation

See the [architecture overview](docs/README.md) for a detailed walkthrough of
the six-stage induction pipeline:

1. [Ingestion, Deduplication & Hygiene](docs/01-ingestion-and-hygiene.md)
2. [Campaign-Grouped $k$-Fold Cross-Validation](docs/02-cross-validation.md)
3. [Atomic Predicate Mining & Capability Gating](docs/03-predicate-mining.md)
4. [Conjunction Synthesis, Guarding & Pruning](docs/04-conjunction-synthesis.md)
5. [Global HiGHS MILP Set-Cover Selection](docs/05-milp-optimisation.md)
6. [AST Factoring, Serialisation & Simulation](docs/06-serialisation-and-simulation.md)

## Development & Testing

```bash
uv run ruff check src tests
uv run mypy src
QT_QPA_PLATFORM=offscreen uv run pytest -v
```
