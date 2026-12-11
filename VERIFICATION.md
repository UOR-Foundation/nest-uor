# Repository verification

The existing test workflow installs the project with `[dev]` on Python 3.12 and runs `python -m pytest -q`. The documented standalone conformance command is `python tests/test_vectors.py`. Preserve the vector oracle, negative cases, tagged-context distinction, optional plugin boundary, and reconstructed-baseline limitation. No new product claims are introduced.

The governance structure check in [the existing CI workflow](.github/workflows/test.yml) inspects committed documents at the tested revision. It establishes structural hygiene only; semantic alignment, applicable authority and effective required status checks require separate evidence. Record exact tested revisions and actual results, including missing or unexecuted checks. Do not fabricate Qortara or product qualification.
