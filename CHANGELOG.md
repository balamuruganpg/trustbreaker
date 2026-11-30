# Changelog

## Unreleased

### Fixed

- AgentSentinel benchmark runners verify the imported sibling source and the
  scanner version of their published measurements.
- The PromptWarden corpus baseline records the imported scanner's version.
- Fresh PromptWarden runs read the corpus from the sibling checkout.
- PromptWarden v0.9.0 and v0.9.1 aggregates reference their respective runners.
- AgentSentinel mutation runs complete successfully with zero applicable
  variants and display undefined rates as `n/a`.
