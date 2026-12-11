# Documentation and architecture register

Ruleset-tagged structural content addressing for Nanda Town DataFacts, with standard-library conformance vectors and an optional NANDA plugin. Reconstructed-baseline comparisons are not measurements of the shipped upstream plugin.

The following entries route to existing project-owned sources; no new architecture decision or maintainer appointment is implied.

- [src/nest_uor/canon.py](../src/nest_uor/canon.py): Canonicalizer; preserve the JCS plus NFC context and explicit refusal boundaries.
- [src/nest_uor/datafacts.py](../src/nest_uor/datafacts.py): Optional NANDA plugin; dependency remains optional.
- [tests/test_vectors.py](../tests/test_vectors.py): Conformance vectors and numeric-format cases.
- [examples/compare_baseline.py](../examples/compare_baseline.py): Reconstructed baseline comparison; no unverified upstream claims.
- [pyproject.toml](../pyproject.toml): Package metadata and dependency boundaries.
- [Repository governance](../GOVERNANCE.md): authority and applicable policy.
- [Maintainer evidence](../MAINTAINERS.md): existing role evidence.
- [Verification](../VERIFICATION.md): actual qualification boundaries.
