# How `sieve-filter-generator` Works

`sieve-filter-generator` automatically induces compact, human-auditable,
zero-false-positive RFC 5228 Sieve spam filters from labelled **spam** and
**ham** email corpora.

The core induction pipeline lives in
[`run_induction_pipeline`](../src/sieve_filter_generator/learner/validator.py)
and proceeds through six stages:

```mermaid
flowchart LR
    S1["1. Ingestion & Hygiene"] --> S2["2. Campaign CV"]
    S2 --> S3["3. Predicate Mining"]
    S3 --> S4["4. Conjunction Synthesis"]
    S4 --> S5["5. HiGHS MILP Selection"]
    S5 --> S6["6. AST Serialisation & Simulation"]
```

## Pipeline Stages

1. **[Ingestion, Deduplication & Hygiene](01-ingestion-and-hygiene.md)**
   Normalises MIME messages, deduplicates by content hash and `Message-ID`,
   clusters spam campaigns, strips post-delivery client/IMAP artefact headers,
   and builds trusted-correspondent and self-address safeguards.
2. **[Campaign-Grouped $k$-Fold Cross-Validation](02-cross-validation.md)**
   Evaluates out-of-sample generalisation using campaign-grouped splits and
   automatically tightens `min_support` if validation false positives occur.
3. **[Atomic Predicate Mining & Capability Gating](03-predicate-mining.md)**
   Mines candidate `SieveTest` predicates and safe-guards across domains,
   headers/authentication results, $`\chi^2`$-ranked $n$-grams/URLs, and
   user-defined features, gated by enabled Sieve extensions.
4. **[Conjunction Synthesis, Guarding & Pruning](04-conjunction-synthesis.md)**
   Combines atomic predicates via beam search, decision-tree leaf paths, and
   inline `not` safe-guards, then prunes dominated compound rules.
5. **[Global HiGHS MILP Set-Cover Selection](05-milp-optimisation.md)**
   Solves a campaign-weighted mixed-integer linear programme (with a greedy
   fallback) to select a compact rule set within `max_fp` and `max_rules`.
6. **[AST Factoring, Serialisation & Simulation](06-serialisation-and-simulation.md)**
   Factors selected tests, serialises Standard or Roundcube `.sieve` scripts
   with minimal `require` headers, and verifies every rule against an internal
   RFC 5228 simulator.
