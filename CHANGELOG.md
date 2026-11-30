# Changelog

## Unreleased

### Added

- Fresh PromptWarden v0.9.2 runner and AgentSentinel v0.9.2 mutation runner.
  Both re-measurements are flat (PromptWarden bypass 16.03%, AgentSentinel
  trace bypass 3.72%, run twice, byte-identical aggregates) — TrustBreaker's
  operator set does not generate the carrier/trace families those releases
  repair; see the benchmarks README for the full reasoning.

### Fixed

- AgentSentinel benchmark runners verify the imported sibling source and the
  scanner version of their published measurements.
- The PromptWarden corpus baseline records the imported scanner's version.
- Fresh PromptWarden runs read the corpus from the sibling checkout.
- PromptWarden v0.9.0 and v0.9.1 aggregates reference their respective runners.
- AgentSentinel mutation runs complete successfully with zero applicable
  variants and display undefined rates as `n/a`.
