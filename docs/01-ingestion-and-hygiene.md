# Stage 1: Ingestion, Deduplication & Hygiene

Before any rules are learned, raw messages from local files (`.eml`, `Maildir`,
`mbox`) or read-only IMAP (`EXAMINE` and `BODY.PEEK`) are converted into a
uniform representation and scrubbed of post-delivery leakage.

## 1. Message Normalisation

[`normaliser.py`](../src/sieve_filter_generator/ingest/normaliser.py) parses
each raw RFC 5322 / MIME message into a `NormalisedMessage`:

- **Headers**: Header names are lowercased, RFC 2047 encoded-words are decoded
  (with `latin-1` fallback for malformed bytes), and folded whitespace is
  unfolded.
- **Addresses**: `From`, `Sender`, `Reply-To`, `Return-Path`, `To`, `Cc`, and
  `Delivered-To` are parsed into `(display_name, domain, full_address)` tuples.
- **Bodies**: Both `body_text` (HTML stripped via `_HTMLTextExtractor`, ignoring
  `<script>` and `<style>` blocks) and `body_raw` are retained, capped at
  65,536 characters (`_MAX_BODY_CHARS`).
- **Content hash**: Computed so identical messages can be deduplicated.

## 2. Deduplication & Campaign Clustering

[`deduplicator.py`](../src/sieve_filter_generator/ingest/deduplicator.py)
performs two steps:

1. **Exact deduplication (`deduplicate_messages`)**: Drops messages whose
   `content_hash` or non-empty `message_id` has already been seen, preserving
   input order.
2. **Campaign grouping (`assign_campaign_keys`)**: Assigns each spam message a
   `campaign_key` of the form `"{registrable_domain}|{subject_skeleton}"`:
   - `registrable_domain` extracts the eTLD+1 domain of the `From` address
     using an offline `tldextract` Public Suffix List snapshot.
   - `subject_skeleton` strips `Re:`/`Fwd:`/`Fw:` prefixes, replaces digits
     with `#`, normalises punctuation to spaces, and keeps the first 8 tokens.
   - If both are empty, `campaign_key` falls back to `msg.uid`.

These campaign keys prevent a single large spam blast from dominating both
cross-validation splits and rule selection weights.

## 3. Hygiene & Trust Safeguards

[`hygiene.py`](../src/sieve_filter_generator/ingest/hygiene.py) prevents the
learner from latching onto post-delivery artefacts or personal correspondents:

- **Client & IMAP artefact stripping (`apply_hygiene`)**: Removes headers added
  by mail clients or IMAP stores after Sieve delivery (`Status`, `X-Status`,
  `X-UID`, `X-UIDL`, `X-Keywords`, `X-Mozilla-Status*`, `X-Mozilla-Keys`,
  `X-Evolution-*`, `X-Apple-Mail-Remote-Attachments`, `X-GM-THRID`,
  `X-GM-MSGID`, `X-GM-LABELS`).
- **Optional upstream spam-header stripping**: When
  `ignore_upstream_spam_headers` is enabled, headers starting with `x-spam-`,
  `x-spamd-`, or `x-rspamd-` are also removed.
- **Trusted correspondents (`build_trusted_correspondents`)**: Extracts
  outbound `To`, `Cc`, and `Bcc` addresses (and non-freemail domains) from the
  optional `Sent` folder, tagging matching ham messages as
  `is_trusted_correspondent`.
- **Self-address inference (`infer_self_addresses`)**: Scans ham `Delivered-To`,
  `To`, and `Cc` headers to infer the user's own recipient addresses (appearing
  at least twice) and non-freemail domains (appearing at least three times) so
  domain miners never block the user's own domains.
- **Leaked-spam exclusion**: Any ham UID marked as leaked spam
  (`leaked_spam_uids`) is excluded from active ham during mining and CV while
  preserving an index map back to the full ham corpus.
