# Stage 3: Atomic Predicate Mining & Capability Gating

[`mine_all_predicates`](../src/sieve_filter_generator/features/base.py)
runs four independent miners over `MiningContext` (spam, active ham,
`capabilities`, `self_addresses`, `trusted`, `min_support`,
`max_candidates_per_miner=250`, and `user_features`).

Each miner emits two kinds of `CandidatePredicate`:

- **Spam predicates**: Atomic `SieveTest` rules targeting spam characteristics.
- **Safe-guard predicates** (`is_safe_guard=True`): Legitimate-mail signals
  used in Stage 4 to construct inline `not` guards.

## Capability Gating & Deduplication

After all four miners run, `mine_all_predicates` enforces a hard capability
gate: any predicate whose `test.required_capabilities()` is not a subset of the
enabled `CapabilitySet` is dropped immediately. Remaining predicates are
deduplicated by `predicate_id` while preserving order.

## The Four Miners

### 1. Domain Miner (`mine_domain_predicates`)

Implemented in
[`domains.py`](../src/sieve_filter_generator/features/domains.py), this miner
scans `From`, `Reply-To`, `Sender`, and `Return-Path` addresses, as well as
`Message-ID` right-hand-side domains:

- **Exact domains** (`:domain :is`): Emits exact domain tests meeting
  `min_support`.
- **Wildcard subdomains** (`:domain :matches "*.reg"`): Emits wildcard
  registrable-domain tests only when they catch subdomains beyond the exact
  registrable domain.
- **Top-level domains** (`:domain :matches "*.tld"`): Emits TLD predicates
  (useful as building blocks for Stage 4 conjunctions).
- **`Message-ID` registrable domains** (`header :matches "Message-ID"` with
  `*@{reg}*` and `*@*.{reg}*`): Catches sender infrastructure domains.
- **Protections**: Skips `self_addresses`, `trusted` correspondent domains, and
  common freemail providers (`FREEMAIL_DOMAINS`) for standalone exact,
  registrable, and `Message-ID` rules.
- **Ranking & safe-guards**: Sorts spam candidates by
  `spam_count - 2 * ham_count` (capped at `max_candidates_per_miner`) and emits
  `From` registrable-domain safe-guards when a domain hits at least
  `max(3, min_support)` ham messages with `ham_count > 2 * spam_count`.

### 2. Header & Auth Miner (`mine_header_predicates`)

Implemented in
[`headers.py`](../src/sieve_filter_generator/features/headers.py):

- **`Authentication-Results` tokens**: Emits spam predicates for `spf=fail`,
  `spf=softfail`, `spf=none`, `dkim=fail`, and `dmarc=fail` (when
  `>= min_support`), and safe-guards for `dmarc=pass` and `dkim=pass` (when
  `>= max(3, min_support)` ham hits).
- **Structural & mailer headers**: Emits `not exists "Message-ID"`,
  `exists "X-PHP-Originating-Script"`, `exists "List-Id"` safe-guards, and
  `X-Mailer :contains` values (3–60 characters).
- **Upstream spam scores** (when not stripped by hygiene): Emits
  `X-Spam-Flag :is "YES"`, `X-Spam-Level` / `X-Spam-Bar` star thresholds
  (5, 7, and 10 `*`), and—when `relational` and `comparator-i;ascii-numeric`
  are enabled—numeric `X-Spam-Score >= {4, 5, 8, 10}` rules paired with an
  RFC 4790 negative-score guard (`not header :matches "X-Spam-Score" "-*"`).

### 3. Pattern Miner (`mine_pattern_predicates`)

Implemented in
[`patterns.py`](../src/sieve_filter_generator/features/patterns.py):

- **Subject & body $n$-grams**: Extracts 1–3-word `Subject` $n$-grams and,
  when `body` is enabled, 2–3-word body $n$-grams using `scikit-learn`
  `CountVectorizer` (`min_df=min_support`, `max_features=4000`, tokens at least
  3 characters; terms shorter than 4 characters are dropped) and $`\chi^2`$
  scoring.
- **Literal verification**: Candidates are ranked by
  `(spam_count - 3 * ham_count, chi2)`, and the top candidates
  (`max(max_features * 10, 400)`) are verified with ASCII-lowercased literal
  substring matching against raw `Subject` headers or raw bodies so Sieve
  `:contains` matches the exact expected hit sets. Up to
  `max_candidates_per_miner // 2` terms are kept per section.
- **Embedded URL domains**: When `body` is enabled, extracts `http(s)://`
  hosts from raw body text, maps them to registrable domains, excludes
  `self_addresses` and `trusted` domains, verifies literal presence in the raw
  body, and emits `body :text :contains` predicates.

### 4. User Feature Miner (`mine_user_feature_predicates`)

Implemented in
[`user_features.py`](../src/sieve_filter_generator/features/user_features.py),
this miner parses user-supplied Sieve expressions from the **Detection
Features** tab (`parse_test`), checks `CapabilitySet`, and evaluates them via
`evaluate_test`. Unlike automatic miners, explicit user features allow
`min_support = 1` (requiring at least 1 spam hit for `"spam"` features or 1 ham
hit for `"safe_guard"` features).
