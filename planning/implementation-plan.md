# Implementation Plan: `sieve-filter-generator`

## 1. Goal & Design Principles

Build a local desktop and command-line application (`sieve-gen` CLI and
`sieve-gen-gui` **PySide6** desktop workbench, package
`sieve_filter_generator`) in Python 3.13+ (managed with `uv`) that loads two
labelled email collections—**spam** and **ham** (valid mail)—either directly
from user-chosen **IMAP folders** (strictly read-only over TLS) or from **local
mail stores** (`.eml`, `Maildir`, `mbox`), and automatically induces a compact,
human-auditable, RFC 5228-compliant `.sieve` filter script.

### Core Objectives

1. **Zero false positives with leaked-spam resilience**: Protect valid mail via
   strict precision constraints, optional `Sent`-folder correspondent trust,
   anti-overfitting minimum-support thresholds, and a **Near-Misses** triage
   workflow that surfaces high-recall rules blocked by 1–2 uncaught spam emails
   sitting in `INBOX`.
2. **Generalisable features over memorisation**: Prioritise structural and
   organisational signals (registrable domains, wildcard subdomains, TLDs,
   authentication failures, MTA/header anomalies, upstream spam headers, and
   recurring subject/body phrases) while suppressing one-off sender localparts
   and recipient-specific tokens.
3. **Sensible default & configurable Sieve extensions**: Enable `fileinto`,
   `body`, `regex`, `relational`, `comparator-i;ascii-numeric`, and
   `imap4flags` by default (matching the capabilities verified earlier), let
   end users explicitly replace or adjust enabled extensions via GUI checkboxes
   or CLI flags, and emit only actually-used extensions in `require [...]`.
4. **Interactive desktop GUI & scriptable CLI**: Provide a native **PySide6
   (Qt6)** workbench alongside the headless CLI so users can connect to IMAP or
   pick local folders, save profiles (with opt-in OS keyring credential
   storage), toggle individual induced rules on/off, safely inspect matched
   messages, and watch metrics and `.sieve` output update live.
5. **Deployment flexibility (Raw Sieve & Roundcube)**: Support both compact
   nested RFC 5228 scripts (`if anyof (...)` with inline `allof`/`not` clauses)
   and semantically equivalent Roundcube-compatible `# rule:[...]` blocks, plus
   a step-by-step Roundcube visual-builder guide.
6. **End-to-end verification**: Re-parse and execute the final emitted `.sieve`
   text against raw parsed messages using an internal RFC 5228 simulator so
   reported recall and false-positive metrics match actual script behaviour.

---

## 2. Architecture & Repository Layout

```mermaid
flowchart TD
    UI["PySide6 Desktop GUI or CLI"] --> P["Profile & Keyring Store"]
    UI --> B["1. Ingest & Hygiene (IMAP / Local)"]
    B --> C["2. Normalise & Cluster Campaigns"]
    C --> D["3. Mine Extension-Safe Predicates"]
    D --> E["4. Synthesise Conjunctions & MILP Solve"]
    E --> W["5. Stateful Workbench Session"]
    W --> F["6. Factor AST & Serialise Sieve"]
    F --> G["7. Simulate & Report Metrics"]
    C -. "Stratified / Grouped k-Fold CV" .-> D
    UI -. "Rule Toggles & Label Triage" .-> W
    W -. "Fast MILP Re-solve" .-> E
```

### Proposed Package Structure

All new source files, comments, symbol names, and documentation follow British
English spelling and the 80-character line-length limit. The core engine has
zero Qt imports so CLI and unit tests run headlessly:

```text
sieve-filter-generator/
├── planning/
│   └── implementation-plan.md
├── pyproject.toml
├── README.md
├── src/
│   └── sieve_filter_generator/
│       ├── __init__.py
│       ├── cli.py                 # CLI subcommands & stdout/stderr routing
│       ├── config.py              # Extension defaults, profiles & keyring
│       ├── session.py             # Stateful workbench session & live bitsets
│       ├── ingest/
│       │   ├── loader.py          # Local .eml dir, Maildir, mbox readers
│       │   ├── imap.py            # Read-only IMAP4_SSL fetcher & UID cache
│       │   ├── normaliser.py      # RFC 2047/5228 decoding & MIME text
│       │   ├── hygiene.py         # Leakage stripping & recipient masking
│       │   └── deduplicator.py    # Exact dedup & campaign clustering
│       ├── sieve/
│       │   ├── capabilities.py    # Extension registry & ManageSieve parser
│       │   ├── ast.py             # Typed Sieve AST nodes & cost model
│       │   ├── serialiser.py      # Standard & Roundcube code generation
│       │   ├── parser.py          # Sieve script parser for verification
│       │   └── simulator.py       # Spec-compliant RFC 5228/ext evaluator
│       ├── features/
│       │   ├── base.py            # Feature extractor interface
│       │   ├── domains.py         # From/Return-Path/Reply-To/Msg-ID eTLD+1
│       │   ├── headers.py         # Auth-Results, Received, X-Spam-*, exists
│       │   └── patterns.py        # Subject/body n-grams, globs & safe regex
│       ├── learner/
│       │   ├── matrix.py          # Packed uint64 bitsets & sparse matrices
│       │   ├── conjunctions.py    # Beam search & decision-tree path mining
│       │   ├── triage.py          # Near-miss pool & leaked-spam ranking
│       │   ├── optimiser.py       # HiGHS MILP / CP-SAT set-cover solver
│       │   └── validator.py       # Stratified/grouped k-fold CV pipeline
│       ├── reporting/
│       │   ├── analyser.py        # Per-rule marginal/unique hit breakdown
│       │   └── formatter.py       # Terminal summary & visual-builder guide
│       └── gui/
│           ├── app.py             # QApplication bootstrap & entry point
│           ├── main_window.py     # Main workbench layout & profile toolbar
│           ├── source_panel.py    # IMAP connector, folder picker & options
│           ├── worker.py          # Cancellable QThread pipeline runner
│           ├── rule_model.py      # Checkable QAbstractTableModel for rules
│           ├── triage_panel.py    # Near-misses & 1-click label overrides
│           ├── inspector.py       # Safe plain-text/header email viewer
│           └── code_tabs.py       # Sieve syntax highlighter & guide tabs
└── tests/
    ├── fixtures/                  # Synthetic & public-corpus .eml samples
    ├── test_config_profiles.py    # Profile TOML/JSON & mocked OS keyring
    ├── test_imap.py               # Mocked IMAP EXAMINE, UTF-7 & batch fetch
    ├── test_normaliser.py
    ├── test_simulator.py          # Property tests for RFC 5228 edge cases
    ├── test_features.py
    ├── test_optimiser.py
    ├── test_gui_workbench.py      # Headless pytest-qt offscreen UI tests
    └── test_end_to_end.py
```

### Core Dependencies (`pyproject.toml`)

- **Standard library**: `email`, `mailbox`, `imaplib`, `ssl`, `socket`,
  `getpass`, `threading`, `argparse`, `dataclasses`, `concurrent.futures`
- **Desktop GUI & OS integration**: `PySide6` (Qt6 widgets, models, threads,
  and syntax highlighting), `keyring` (opt-in OS Secret Service / KWallet /
  Keychain storage for IMAP passwords), and `platformdirs` (XDG user config and
  cache paths)
- **Data science & optimisation**: `numpy`, `scipy` (`scipy.optimize.milp` with
  the bundled HiGHS solver), `scikit-learn` (`CountVectorizer`, `chi2`,
  `DecisionTreeClassifier`, `StratifiedKFold`, `StratifiedGroupKFold`), and
  `ortools` (CP-SAT optional/secondary backend)
- **Domain & pattern utilities**: `tldextract` (configured purely offline using
  its bundled Public Suffix List snapshot—zero DNS/HTTP requests)
- **Dev & test**: `pytest`, `pytest-qt`, `hypothesis`, `ruff`, `mypy`

---

## 3. Stage-by-Stage Technical Specification

### 3.1 Corpus Ingestion (Direct IMAP & Local), Profiles, and Hygiene

- **Saved profiles, label overrides & opt-in OS keyring (`config.py`)**:
  - Persist named non-sensitive profiles (IMAP host, port, TLS mode, username,
    selected spam/ham/sent folders, local paths, local label overrides for
    triaged `INBOX` messages, enabled Sieve extensions, and solver settings)
    under `platformdirs.user_config_dir()` (on Linux,
    `~/.config/sieve-filter-generator/profiles.json`).
  - Store IMAP passwords **only** in the OS credential store via `keyring` when
    the user explicitly opts in (*"Remember password in system keyring"*); if
    unticked or unavailable, keep passwords strictly in session memory.
- **Read-only IMAP corpus fetcher (`ingest/imap.py`)**:
  - Connect over implicit TLS (`imaplib.IMAP4_SSL`, port `993` default) or
    `--imap-starttls` (port `143`) using `ssl.create_default_context()`.
  - Support CLI credential input via `--imap-password-env` (defaulting to
    `SIEVE_GEN_IMAP_PASSWORD`), `--imap-password-stdin`, saved `keyring` entry,
    or interactive `getpass` prompt—never plaintext CLI flags.
  - **User-selectable folders (`Spam`, `Ham`, and optional `Sent`)**: Accept
    repeatable `--imap-spam-folder <name>`, `--imap-ham-folder <name>`, and
    optional `--imap-sent-folder <name>` selections (plus local `--sent`).
    Expose folder discovery to both the GUI's folder checklist and
    `sieve-gen list-folders`, surfacing message counts and RFC 6154
    `SPECIAL-USE` attributes (`\Junk`, `\Archive`, `\Sent`) while transparently
    handling modified UTF-7 (RFC 3501) and `UTF8=ACCEPT` folder names. For
    `Sent` folders, fetch lightweight recipient headers only
    (`BODY.PEEK[HEADER.FIELDS (TO CC BCC)]`).
  - **Strict non-mutating guarantee**: Always open folders with
    `select(..., readonly=True)` (IMAP `EXAMINE`) and fetch via `BODY.PEEK` so
    unread (`\Seen`) flags and mailbox state on the live server are never
    altered.
  - **Bandwidth-smart batched fetching, progress & cache**: Fetch messages in
    UID chunks (`RFC822.SIZE` + `BODY.PEEK[]<0.max_bytes>`, default `512 KiB`,
    or `BODY.PEEK[HEADER]` alone when `body` is disabled), preserving true
    `RFC822.SIZE` for Sieve `size` tests without downloading large binary
    attachments. Emit per-batch progress callbacks and honour a
    `threading.Event` cancellation token. Support `--imap-limit`,
    `--imap-since`, and an opt-in local UID cache (`--cache-dir`).
- **Local multi-format readers (`ingest/loader.py`)**:
  - Auto-detect directories of `.eml` files (recursive), `Maildir` directories
    (`cur/`, `new/`), single `mbox` files, or mixed lists of paths.
  - Parse raw bytes via `email.parser.BytesParser(policy=email.policy.default)`
    with tolerant charset fallback (`errors="replace"` and `latin-1` recovery
    for malformed 8-bit spam headers) so broken MIME messages never abort runs.
- **Sieve-faithful normalisation (`ingest/normaliser.py`)**:
  - Decode RFC 2047 encoded-words and unfold multi-line headers identically to
    RFC 5228 §2.7.2 and §5.7 so candidate mining sees the exact strings a
    Sieve server evaluates.
  - Extract structured `(localpart, domain, all)` tuples for RFC 5322 address
    headers and decode plain/HTML text parts for RFC 5173 `body` inspection.
- **Data-leakage & folder-artefact hygiene (`ingest/hygiene.py`)**:
  - Strip mail-store and client status headers added *after* delivery (such as
    `Status`, `X-Status`, `X-UID`, `X-Keywords`, `X-Mozilla-*`, `X-Evolution*`,
    and `X-Apple-*`) that could trivially separate two folders without existing
    at Sieve delivery time.
  - Auto-infer the user's own recipient addresses and domains from `To`, `Cc`,
    and `Delivered-To` across the ham corpus and exclude them from candidate
    features so rules never overfit to how specific aliases were archived.
  - **Trusted `Sent` correspondents**: When `Sent` mail is provided, extract
    outbound `To`/`Cc`/`Bcc` addresses and non-freemail registrable domains into
    a **Trusted Correspondent Set**. Positive domain rules matching trusted
    correspondents are rejected immediately, and messages from trusted
    correspondents in `INBOX` are marked verified ham (never flagged as
    suspected leaked spam) and prioritised when synthesising safe `not` guards.
  - Provide `--ignore-upstream-spam-headers` (and a GUI checkbox) in case
    `X-Spam-*` headers were added downstream of Sieve or standalone rules are
    desired.
- **Deduplication & campaign grouping (`ingest/deduplicator.py`)**:
  - Drop exact byte/Message-ID duplicates.
  - Group spam messages into **campaigns** using `(registrable_from_domain,
    normalised_subject_skeleton)` so burst duplicates do not artificially
    inflate rule support or leak across cross-validation folds.

### 3.2 Extension Capability Model & Default Configuration

- **Capability registry (`sieve/capabilities.py`)**:
  - Every AST test, match operator, comparator, and action declares its required
    RFC capability strings:
    - Core RFC 5228 (always available, no `require` needed): `header`,
      `address`, `exists`, `size`, `allof`, `anyof`, `not`, `:is`, `:contains`,
      `:matches`, `i;ascii-casemap`, `i;octet`, `keep`, `discard`, `stop`.
    - Supported optional extensions: `fileinto`, `body` (RFC 5173), `regex`,
      `relational` + `comparator-i;ascii-numeric` (RFC 5231), `imap4flags`
      (RFC 5232), `subaddress` (RFC 5233), `envelope` (RFC 5228), and
      `spamtest` (RFC 5235).
- **Default extension set & end-user overrides**:
  - **Default enabled extensions**: `fileinto`, `body`, `regex`, `relational`,
    `comparator-i;ascii-numeric`, and `imap4flags` (matching the Roundcube /
    common-IMAP capabilities established earlier). Only extensions actually
    referenced by the active rules are emitted in `require [...]`.
  - **GUI checkboxes & CLI flags**: Users can tick/untick individual extensions
    in the GUI, replace the full set via `--extensions`, or adjust defaults via
    `--enable-extensions` / `--disable-extensions`.
  - **Server discovery helpers**: `--sieve-capabilities '"fileinto body ..."'`
    parses a ManageSieve capability string, `sieve-gen list-extensions` prints
    all supported extensions and defaults, and `sieve-gen probe` (also exposed
    as an *Auto-Detect Port 4190* button in the GUI) queries ManageSieve
    directly when externally reachable.

### 3.3 High-Precision Feature & Predicate Mining

Every extracted feature is instantiated directly as a typed `SievePredicate`
compatible with the active capability set:

1. **Sender, Return-Path, Reply-To, and Infrastructure Domains**:
   - Extract registrable domains (eTLD+1) via offline `tldextract`:
     `address :domain :is "From" "example.biz"` and subdomain wildcards
     `address :domain :matches "From" "*.example.biz"`.
   - Extract TLD-level predicates (`address :domain :matches "From" "*.top"`)
     as high-recall building blocks for conjunctive rules.
   - Extract `Reply-To`, `Sender`, and `Return-Path` domains, `Message-ID`
     right-hand-side domains, and external `Received` MTA hostnames.
   - Suppress exact `localpart@domain` predicates by default unless an exact
     sender address exceeds a higher repeat-offender threshold.
2. **Authentication & Structural Anomalies**:
   - Parse `Authentication-Results` and `Received-SPF` tokens (`spf=fail`,
     `spf=softfail`, `dkim=fail`, `dmarc=fail`, `spf=none`).
   - Test structural header presence/absence (`not exists "Message-ID"`,
     `exists "X-PHP-Originating-Script"`, bulk `X-Mailer` signatures) and
     message `size` bounds where discriminative.
3. **Upstream Spam-Score Headers**:
   - Detect SpamAssassin (`X-Spam-Flag`, `X-Spam-Level`, `X-Spam-Status`,
     `X-Spam-Score`) and Rspamd (`X-Spamd-Result`, symbol names, `X-Spam-Bar`).
4. **Subject, Display-Name, and Body Pattern Synthesis**:
   - Mine discriminative word and character $n$-grams from `Subject`, `From`
     display names, and (if `body` is enabled) visible body text and embedded
     URL registrable domains using `scikit-learn` (`CountVectorizer` +
     $`\chi^2`$ and mutual information scoring).
   - Rank representations from simplest to richest:
     - `:contains` for contiguous phrases,
     - `:matches` (`*token1*token2*`) for ordered multi-word templates,
     - `:regex` (only when `regex` is enabled and strictly compresses or
       improves precision) restricted to linear-time POSIX EREs (no
       backreferences or nested catastrophic quantifiers).
5. **Anti-Overfitting Support Thresholds**:
   - Enforce minimum spam support $`s_{\min}`$ (default `max(3, 0.5% of spam)`,
     gracefully scaling down on tiny corpora with a warning) and prefer rules
     spanning $`\ge 2`$ distinct spam campaigns where possible.

> [!WARNING]
> **RFC 4790 / RFC 5231 `i;ascii-numeric` Negative-Score Trap**: Under RFC 4790
> §9.1.1, `i;ascii-numeric` parses only leading unsigned decimal digits; strings
> starting with `"-"` (such as `X-Spam-Score: -2.3` on clean ham) have no
> leading digits and compare **greater than every positive integer** (`"ge" "5"`
> evaluates to **true**!). Whenever numeric relational rules are generated on
> signed score headers, the generator will automatically wrap them in a guard
> (`allof(not header :matches "X-Spam-Score" "-*", ...)`), or prefer
> `X-Spam-Level` / `X-Spam-Bar` (`:contains "*****"`) or anchored `:regex`.

### 3.4 Conjunction Synthesis, MILP Selection & Stateful Session

#### Bitset Coverage Engine (`learner/matrix.py`)

Pack spam ($`N_S`$) and ham ($`N_H`$) predicate truth tables into `numpy`
`uint64` bitset arrays so bitwise `AND` and `AND NOT` evaluate candidate
conjunctions across tens of thousands of messages in microseconds.

#### Depth-Bounded Conjunction & Guard Search (`learner/conjunctions.py`)

- **Positive conjunctions (`allof(p_1, p_2, ...)` up to depth 3)**: Combine
  moderate-precision signals (for example, `dmarc=fail` + `.icu` TLD, or
  freemail `From` + mismatched `Reply-To` domain + urgency keyword) via
  information-gain beam search plus leaf-path extraction from shallow
  cost-sensitive `DecisionTreeClassifier` models (`class_weight` heavily
  penalising ham FPs).
- **Inline `not` guards (`allof(p_pos, not p_safe)`)**: When a strong spam
  predicate hits a small number of recurring ham messages, search only
  **generalisable safe traits** (`dmarc=pass`, `exists "List-Id"`, or trusted
  ham domains with ham support $`\ge h_{\min}`$)—never synthesising `not`
  exceptions for single one-off ham email addresses.
- **Dominance pruning**: Discard any conjunction whose spam coverage is a subset
  of a simpler zero-FP sub-clause.

#### Global MILP Set Selection (`learner/optimiser.py`)

Let $`x_r \in \{0, 1\}`$ select candidate rule $`r \in R`$,
$`y_i \in \{0, 1\}`$ indicate whether spam message $`i \in S`$ is caught, and
$`z_j \in \{0, 1\}`$ indicate whether ham message $`j \in H`$ is misclassified:

$$
\max_{x, y, z} \; \sum_{i \in S} w_i y_i
- \mu \sum_{j \in H} z_j
- \lambda \sum_{r \in R} c_r x_r
$$

Subject to coverage, false-positive, and compactness constraints:

$$
\begin{aligned}
y_i &\le \sum_{r \in R : A_{i,r} = 1} x_r &&\forall i \in S \\
z_j &\ge x_r &&\forall j \in H, \; \forall r \in R \text{ with } B_{j,r} = 1 \\
\sum_{j \in H} z_j &\le K_{\text{FP}} \\
\sum_{r \in R} x_r &\le R_{\max}
\end{aligned}
$$

Here $`w_i`$ applies sublinear campaign weighting (catching 5 distinct campaigns
beats catching 5 copies of 1 campaign), $`K_{\text{FP}} = 0`$ is the default
(fixing $`x_r = 0`$ for any candidate with ham hits), and $`c_r`$ penalises
literal count, character length, and expensive extensions (`body`, `regex`) so
redundant or bloated rules are pruned globally. The model is solved via
`scipy.optimize.milp` (HiGHS) with a deterministic time limit and submodular
greedy fallback if the candidate pool is massive.

#### Near-Miss Pool & Leaked-Spam Triage (`learner/triage.py`)

When an uncaught spam message remains in `INBOX`, strict $`K_{\text{FP}} = 0`$
blocks every rule matching it. Alongside zero-FP candidates, retain a bounded
**Near-Miss Pool** of high-recall candidates (for example, spam support
$`\ge \max(5, 2 s_{\min})`$) blocked solely by $`1 \le \text{ham\_hits} \le 2`$
`INBOX` messages that do **not** belong to the Trusted Correspondent Set,
ranked by marginal spam coverage gain.

#### Stateful Workbench Session (`session.py`)

Wrap the selected rule list, cached candidate coverage matrices (`M_spam`,
`M_ham`, and near-miss candidates), per-rule `uint64` bitsets, and message
summaries in a UI-agnostic `WorkbenchSession` object:
- **Rule toggling**: Ticking or unticking any active rule recomputes combined
  catch rate, false positives, per-rule exclusive hits, factored AST, and
  serialised `.sieve` output in under a millisecond.
- **Label-override re-solve**: Marking a blocking `INBOX` message as *"Leaked
  spam (ignore as ham)"* updates the local label-override mask (keyed by
  `Message-ID` / IMAP UID without mutating the remote mailbox) and re-runs MILP
  selection over the cached matrices in milliseconds to unlock newly zero-FP
  rules.

### 3.5 AST Factoring, Serialisation, and Roundcube Support

- **String-list factoring (`sieve/serialiser.py`)**:
  - Merge compatible active atomic predicates sharing the same test, header,
    match type, and comparator into single RFC 5228 list tests, such as:
    `address :domain :is "From" ["a.example", "b.example"]`.
- **Exact RFC escaping**:
  - Escape `\"` and `\\` inside quoted strings; escape literal `*` and `?` as
    `\\*` and `\\?` inside `:matches` strings; validate POSIX ERE syntax for
    `:regex`.
- **Selectable output formats (`--format` / GUI tabs)**:
  - `standard` (default): Single `if anyof (...)` block combining factored
    atomic tests and `allof(...)` clauses, executing the configured action
    (default `fileinto "Junk"; stop;`, with optional `addflag "\\Seen";` when
    `imap4flags` is enabled).
  - `roundcube`: Semantically identical flat `# rule:[...]` rule blocks (one
    `anyof` rule for atomic indicators, plus one `allof` rule per conjunctive
    clause) so Roundcube's ManageSieve visual parser never strips nested logic.
  - **Roundcube Visual Guide**: Concise table mapping each active rule to exact
    Roundcube visual-builder dropdown selections, available via
    `--emit-visual-guide` on the CLI and as a dedicated tab in the GUI.

### 3.6 PySide6 Interactive Desktop Workbench (`gui/`)

Launched via `sieve-gen gui` or the `sieve-gen-gui` desktop entry point:

1. **Profile & Source Configuration Sidebar (`source_panel.py`)**:
   - **Profile bar**: Dropdown to load, save, or delete connection/extension
     profiles (`profiles.json`), paired with an opt-in *"Remember password in
     system keyring"* checkbox backed by `keyring`.
   - **IMAP & Local tabs**:
     - *IMAP*: Host, port, SSL/STARTTLS selector, username, masked password
       input, **Connect & Fetch Folders** button populating checkable folder
       selectors for `Spam`, `Ham`, and optional `Sent` (auto-highlighting
       `\Junk`, `INBOX`, and `\Sent`), plus message count/date limits and
       opt-in UID cache toggle.
     - *Local Stores*: Spam and Ham path lists using native `QFileDialog`
       directory and `.mbox`/`.eml` file pickers.
   - **Capabilities & Tuning**: Extension checkboxes (pre-populated with the
     default 6 extensions), *Auto-Detect Port 4190* button, target action and
     folder (`"Junk"`), `Max False Positives`, `Min Support`, `Max Rules`, and
     `CV Folds` spinboxes.
   - **Execution bar**: **Generate Rules** and **Cancel** buttons with a stage
     and item progress bar driven by a background `QThread` (`worker.py`) so
     the UI never freezes during IMAP downloads or cross-validation.
2. **Interactive Rule Workbench (`rule_model.py`)**:
   - Summary banner displaying Out-of-Sample CV Recall/FP, Active Spam Catch
     Rate (`caught / total`), Active Ham False Positives (colour-coded green for
     `0`, warning red/amber if `> 0`), Active Rule Count, and Script Byte Size.
   - Sortable, filterable `QTableView` (`QAbstractTableModel`) with per-row
     `[✓]` checkboxes, rule description, category badge, total spam hits,
     exclusive spam hits, ham FPs, and required extensions, plus bulk buttons
     (*Enable All*, *Prune Zero-Exclusive Rules*).
3. **Near-Misses / Leaked-Spam Triage Tab (`triage_panel.py`)**:
   - Lists high-value candidate rules blocked by only 1–2 non-correspondent
     `INBOX` messages, ranked by how many additional spam emails they would
     catch.
   - Selecting a near-miss displays the blocking `INBOX` message(s) in the
     inspector with one-click buttons: **Ignore as Leaked Spam** (persisting
     the override locally without modifying the remote IMAP server and
     immediately re-solving MILP to promote unlocked rules) or **Confirm Valid
     Ham** (hiding rules that hit that message).
4. **Safe Matched-Message Inspector (`inspector.py`)**:
   - Clicking any rule lists the spam (and any ham) messages it matches;
     selecting a message displays decoded headers (`From`, `Return-Path`,
     `Reply-To`, `Subject`, `Authentication-Results`, `X-Spam-*`) and a
     read-only plain-text body view (`QPlainTextEdit`) highlighting matched
     patterns.

> [!IMPORTANT]
> **Untrusted Spam Rendering Safety**: The GUI inspector will strictly use
> plain-text and structured-header Qt widgets (`QPlainTextEdit`, `QTableWidget`)
> and will **never** instantiate `QWebEngineView` or render HTML/remote assets,
> eliminating tracking-pixel beacons, remote fetches, and HTML/JS exploits when
> inspecting spam.

5. **Live Output & Deployment Tabs (`code_tabs.py`)**:
   - Three live-updating tabs synchronised with the active rule checkboxes:
     1. **Standard `.sieve`** (with `QSyntaxHighlighter` for Sieve syntax),
     2. **Roundcube `.sieve`** (`# rule:[...]` flat blocks),
     3. **Roundcube Visual Guide** (interactive table with one-click copy per
        field/pattern for manual visual-builder entry).
   - Action bar with **Copy Script to Clipboard**, **Save `.sieve` As...**, and
     **Re-Verify in Simulator** status indicator.

### 3.7 Standalone Sieve Verification & Evaluation Protocol

1. **Stratified / Campaign-Grouped $k$-Fold Cross-Validation**:
   - Split spam by campaign groups (`StratifiedGroupKFold`, default $k = 5$)
     and ham via `StratifiedKFold` (stratified by sender domain frequency).
   - Run the complete feature-mining and MILP pipeline strictly inside each
     training fold (zero validation leakage) and evaluate on held-out folds.
   - If out-of-sample ham FPs occur at the initial `min_support` or `not`-guard
     setting, automatically tighten thresholds before the full-corpus refit.
2. **Independent Sieve Simulator (`sieve/parser.py` + `sieve/simulator.py`)**:
   - Parse the **exact emitted `.sieve` string** back into an AST, verify
     `require [...]` completeness and capability compliance, and execute it
     against every raw message in both corpora to guarantee zero drift.
3. **Clean CLI Stream Separation**:
   - On the CLI, emit pure `.sieve` script to `stdout` (or `--output`) and
     progress/evaluation tables to `stderr`, preserving safe shell redirection.

---

## 4. Proposed User Interfaces (GUI & CLI)

```text
# Launch the interactive PySide6 desktop workbench
sieve-gen gui
# (or direct desktop entry point: sieve-gen-gui)

# CLI: Inspect available IMAP folders (read-only)
sieve-gen list-folders \
  --imap-host mail.example.com \
  --imap-user alice@example.com

# CLI: Pull directly from IMAP folders (with optional Sent trust)
sieve-gen generate \
  --imap-host mail.example.com \
  --imap-user alice@example.com \
  --imap-spam-folder "Junk" \
  --imap-ham-folder "INBOX" \
  --imap-ham-folder "Archive" \
  --imap-sent-folder "Sent" \
  --folder "Junk" \
  --output spam-filter.sieve

# CLI: Local corpora with explicit extension override & Roundcube output
sieve-gen generate \
  --spam ./Spam.mbox \
  --ham ./Inbox.mbox \
  --extensions fileinto,body,relational,comparator-i;ascii-numeric \
  --format roundcube \
  --emit-visual-guide \
  --output roundcube-filters.sieve

# CLI: Evaluate an existing .sieve script or list/probe extensions
sieve-gen evaluate --script spam-filter.sieve --spam ./spam --ham ./ham
sieve-gen list-extensions
sieve-gen probe --host mail.example.com --port 4190
```

---

## 5. Implementation Roadmap & Verification Strategy

### Progress Tracker

- [x] **M1 — Scaffolding & Sieve Engine** (`pyproject.toml`, `sieve/` AST,
  capabilities, serialiser, parser, simulator, `pytest` + `hypothesis`)
- [x] **M2 — Corpus Ingestion (IMAP & Local), Profiles & Hygiene** (`config.py`,
  `ingest/` IMAP `EXAMINE`/`BODY.PEEK`/cache, local loaders, `Sent` trust,
  hygiene, deduplication)
- [x] **M3 — Candidate Predicate Miners** (`features/` domains, auth/headers,
  guarded `X-Spam-Score`, `scikit-learn` subject/body/URL miners)
- [x] **M4 — Conjunction Synthesis, Near-Miss Triage & MILP Solver**
  (`learner/` `uint64` bitsets, beam + tree conjunctions, `not` guards,
  near-miss pool, HiGHS MILP, and stateful `WorkbenchSession`)
- [x] **M5 — Cross-Validation & CLI** (`learner/validator.py`,
  `reporting/`, `cli.py` with `generate`, `evaluate`, `list-folders`,
  `list-extensions`, `probe`, `gui`)
- [x] **M6 — PySide6 Interactive Workbench GUI** (`gui/` main window,
  profile/keyring bar, IMAP folder picker, cancellable `QThread` runner,
  checkable `RuleTableModel`, `TriagePanel`, plain-text `MessageInspector`,
  syntax-highlighted `CodeOutputTabs`, `pytest-qt` offscreen tests)
- [x] **M7 — Documentation & Quality Polish** (`README.md`, `ruff`, `mypy --strict`,
  80-column checks, and full `pytest` verification)
- [x] **M8 — Direct ManageSieve Deployment & Retroactive IMAP Sweep** (`deploy/`
  RFC 5804 client, lossless script merger, `0o600` local backups, two-phase
  `ImapSweeper`, CLI `list-scripts`/`deploy`/`sweep`, and PySide6
  `DeployDialog`/`ImapSweepDialog`)

1. **M1 — Scaffolding & Sieve Engine**
   - *Scope*: `uv` project setup, capability registry, Sieve AST, `standard` and
     `roundcube` serialisers, script parser, and RFC 5228 + extension simulator.
   - *Verification*: `pytest` + `hypothesis` property tests covering string,
     `:matches`, and `:regex` escaping, RFC 2047 decoding, and RFC 4790
     `i;ascii-numeric` negative-value edge cases.
2. **M2 — Corpus Ingestion (IMAP & Local), Profiles & Hygiene**
   - *Scope*: Profile & label-override store (`platformdirs` + opt-in
     `keyring`), read-only `IMAP4_SSL`/STARTTLS fetcher (`EXAMINE`, `BODY.PEEK`,
     optional `Sent` header fetch, modified UTF-7 folders, progress/cancel
     callbacks, UID cache), local `.eml`/`Maildir`/`mbox` loaders, Trusted
     Correspondent Set extraction, hygiene, and campaign clustering.
   - *Verification*: Mocked keyring/profile tests, mocked IMAP server tests
     verifying `readonly=True` non-mutation and `Sent` correspondent guarding,
     plus broken-MIME and folder-header leakage unit tests.
3. **M3 — Candidate Predicate Miners**
   - *Scope*: Offline `tldextract` domain/subdomain/TLD miners, authentication
     and structural header miners, guarded `X-Spam-*` miners, and
     `scikit-learn` subject/body pattern miners.
   - *Verification*: Extension-gating tests confirming zero disallowed AST nodes
     (`body`, `regex`, `relational`) when disabled.
4. **M4 — Conjunction Synthesis, Near-Miss Triage & MILP Solver**
   - *Scope*: Packed `uint64` bitset engine, beam + decision-tree conjunction
     and safe-guard synthesis, dominance pruning, `triage.py` near-miss pool,
     HiGHS MILP set-cover solver, RFC 5228 string-list factoring, and stateful
     `WorkbenchSession` (live rule toggling + millisecond MILP re-solve on
     label overrides).
   - *Verification*: Synthetic benchmark verifying minimal rule recovery,
     strict `FP = 0` enforcement, near-miss detection when 1 leaked spam sits
     in `INBOX`, and instant rule unlocking upon reclassification.
5. **M5 — Cross-Validation & CLI**
   - *Scope*: Campaign-grouped $k$-fold CV auto-tuning, `generate`, `evaluate`,
     `list-folders`, `list-extensions`, `probe`, and `gui` subcommands,
     `--exclude-ham-id` overrides, `stderr` audit + near-miss reports, and
     `--emit-visual-guide`.
   - *Verification*: End-to-end CLI integration tests verifying zero simulator
     drift between MILP matrices and parsed `.sieve` execution.
6. **M6 — PySide6 Interactive Workbench GUI**
   - *Scope*: `main_window.py`, profile/keyring bar, IMAP `Spam`/`Ham`/`Sent`
     folder selectors & native `QFileDialog` pickers, cancellable `QThread`
     runner, checkable `RuleTableModel`, `triage_panel.py` near-miss workflow,
     safe plain-text message inspector with match highlights, and
     syntax-highlighted Standard/Roundcube/Visual-Guide output tabs.
   - *Verification*: Automated `pytest-qt` suite under
     `QT_QPA_PLATFORM=offscreen` testing profile persistence, worker
     cancellation, live rule checkbox toggling, 1-click leaked-spam triage,
     clipboard/save actions, and HTML-free message inspection.
7. **M7 — Documentation & Quality Polish**
   - *Scope*: `README.md` GUI and CLI usage guide, performance profiling on
     $`10^4`$-message corpora, `ruff`, `mypy --strict`, and 80-column checks.
   - *Verification*: Clean lint/typecheck pass and sub-10-second core benchmark
     run on several thousand emails.
