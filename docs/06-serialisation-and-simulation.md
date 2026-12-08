# Stage 6: AST Factoring, Serialisation & Simulation

Once the optimal set of rules is selected, the pipeline factors their Sieve AST
nodes, serialises valid RFC 5228 scripts, and verifies behaviour using an
internal simulator.

## 1. AST Factoring & Serialisation

[`serialiser.py`](../src/sieve_filter_generator/sieve/serialiser.py) builds
the final `SieveScript` via `build_script` and `serialise_script`:

- **Key factoring (`factor_tests`)**: Identical atomic test shapes are merged
  into bracketed string lists so the generated Sieve is compact and readable:
  - `AddressTest` rules sharing `(headers, address_part, match_type, comparator,
    relational_op)` are combined into a single `address` test with a list of
    domain keys.
  - `HeaderTest` rules sharing `(headers, match_type, comparator,
    relational_op)` are combined into a single `header` test.
  - `BodyTest` rules sharing `(transform, content_types, match_type,
    comparator, relational_op)` are combined into a single `body` test.
  - Factored tests are sorted by `cost()`.
- **Output formats**:
  - **Standard (`"standard"`)**: Emits a single `if anyof (...) { ... }` rule
    (or a single test if only one factored test exists).
  - **Roundcube (`"roundcube"`)**: Groups atomic tests into one
    `# rule:[AutoSpam: Indicators]` block and emits each compound (`allof` /
    `anyof` / `not`) test as its own `# rule:[AutoSpam: Rule N]` block so
    Roundcube's ManageSieve UI can display and toggle them individually.
- **Minimal `require` header**: Collects `required_capabilities()` from all
  emitted rules, validates them against `CapabilitySet`, and writes a sorted
  `require [...];` header.

## 2. Internal RFC 5228 Simulator

[`simulator.py`](../src/sieve_filter_generator/sieve/simulator.py) executes
parsed or generated `SieveScript` ASTs directly in Python (`execute_script`,
`evaluate_test`, `explain_script`, `explain_test`):

- Implements RFC 5228 `header`, `address`, `envelope`, `exists`, `size`,
  `allof`, `anyof`, `not`, `true`, `false`, plus `body` (`:text` / `:raw`),
  `regex`, `relational` (`:value` / `:count`), and `comparator-i;ascii-numeric`.
- Powers:
  - Out-of-sample fold evaluation during Stage 2 CV (`_evaluate_fold`).
  - Live per-rule spam hits, exclusive hits, and ham FP counts in
    `WorkbenchSession` (when toggling rules, triaging near-misses, or crafting
    custom rules).
  - `sieve-gen evaluate` and `sieve-gen test-rule` CLI commands.
  - Per-message rule attribution and evidence highlighting in the GUI.
