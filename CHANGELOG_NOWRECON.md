# NoWRecon update

## Console
- Reworked the startup banner with a red, high-contrast identity and explicit mixed-case `NoWRecon` name.
- Enabled GNU readline integration when available for arrow-key editing and command history.
- Fixed the scan-time stdin listener: it now polls and stops when a scan ends, so it no longer remains blocked and steals commands from the interactive prompt.
- Added a clear post-scan return message.
- Replaced the confusing `NO_VHOST` setup prompt with `VHOST PROBING (on/off)`.

## Passive source reliability
- Added bounded retries with exponential backoff for transient timeouts, connection failures, HTTP 429 and common 5xx responses.
- Explicit HTTP 403 responses are reported and not retried.
- Source errors now identify HTTP denial and retry context more clearly.

## Cloud bucket discovery
- Added `fast`, `normal`, and `thorough` profiles through `--bucket-mode` / `BUCKET_MODE`.
- Prioritized the root brand token in candidate generation.
- `fast` checks a short prioritized shortlist against S3, GCS and Azure Blob.
- `normal` checks the regular candidate set across all configured providers.
- `thorough` raises the candidate cap.
- Replaced generic non-404 confirmation with provider-aware response checks, reducing false positives from generic 400/403 responses.
- All bucket checks remain read-only; no write probes were added.

## Explicitly unchanged
- No IPv6 settings, resolver behavior, or network configuration were changed.

## Console and Obsidian update
- Rebuilt the banner around an ASCII rendering of the supplied spider reference, with the red `NoWRecoN` wordmark below it.
- Restyled setup prompts, command help, and the options view with Rich panels and tables.
- Custom User-Agent and randomized User-Agent are now mutually exclusive; when a custom value is entered, the randomization question is skipped.
- Replaced the user-facing `NO_VHOST` label with positive `VHOST_PROBING (on/off)` wording; the old setting name remains accepted as a compatibility alias.
- Renamed the console-facing `DEEP_BRUTE` setting to `DEEP_MUTATION`, retaining the legacy alias.
- Added an optional post-scan Obsidian export prompt.
- Obsidian export creates a dashboard, host/IP/port/technology/bucket/related-domain notes, DNS and source-health notes, optional GitHub references, and a native Canvas relationship graph.
- Canvas file references and Markdown wikilinks use vault-root-relative paths.
- IPv6 handling and configuration remain untouched.

## Version 0.5
- Added semantic validation for root domains, numeric ranges, path types, and wordlist files.
- Invalid setup answers repeat the current question instead of crashing or silently switching profiles.
- Invalid `set` commands are rejected without mutating the existing setting and display a concise English validation message.
- `run` validates the full configuration before starting a scan.
- Added optional AI-oriented exports in JSON, Markdown, or both formats.
- Added `skills/nowrecon/SKILL.md` with instructions for operating NoWRecon and accurately analyzing its outputs.
- Added `by Rebellionxkid` and the GitHub profile URL below the existing spider artwork without altering the artwork itself.
