## 1.2.2 (2026-12-09)

### Fixed

- **Timestamps from Sectigo and Apple are no longer reported as malformed.** The verifier
  required a `TimeStampResp` to re-encode to byte-identical DER and raised
  `Non-canonical DER timestamp response` otherwise, then fell back to parsing the bytes as
  a bare CMS token and threw an asn1crypto error naming neither the authority nor the
  reason. Both authorities emit a BER constructed OCTET STRING in the eContent, which DER
  forbids and real authorities produce. A re-encodable response is now accepted and
  recorded on the result as `der_reencoded`.
- **The signature check is unchanged.** The CMS signature is still verified over the
  original bytes by `openssl ts -verify`, so accepting BER does not weaken it.
- **A malformed input is named as malformed.** The fallback now reports that the input is
  neither a `TimeStampResp` nor a CMS token, and keeps the first parse error instead of
  replacing it.
- **A refused digest algorithm names the algorithm.** Apple's TSA signs with SHA-1 and is
  still refused by policy; the refusal now says so rather than stating only that a digest
  algorithm was rejected.
- **A verified anchor is no longer reported as invalid.** The bundle-level grade was
  computed with the timestamp result discarded, so a bundle whose token verified printed
  `E4: RFC 3161 timestamp invalid or missing` beside `TSA PASS`. The token is now reported
  as a met E4 requirement. The grade still needs corroboration and per-action coverage to
  climb, so this changes the facts reported, not the rung awarded.

### Added

- Ten offline interoperability tests over three real responses captured 2026-12-08 from
  Sectigo, Apple and IdenTrust, committed unchanged. They cover the parse gate for all
  three, the BER flag for each, end-to-end verification of Sectigo and IdenTrust against an
  operator root, the SHA-1 refusal, a wrong imprint on a BER authority, and arbitrary bytes.

## 1.2.1 (2026-11-24)

Exit status now means what the README already said it meant. A record that does not reach the
rung its own ladder needs no longer reports success to an automated caller.

### Fixed

- **Unmet requirements exit 1.** The verifier exited `0` whenever the bundle was internally
  consistent, even when requirements were listed as unmet. Two fixtures exposed it: the legacy
  `e4-gmail-approved-send` under its two-party policy printed `TSA: FAIL`, `Grade: E2` and exited
  0, and `canonical-e4` with the provider key removed printed two unmet E3 requirements and an
  unmet E4 requirement and also exited 0. Damaged evidence already failed; sound evidence that
  never reached its own rung did not. It does now.
- **The two unprovisioned-input paths agree.** `canonical-e2`, which lacks the fixture CA, exited 1
  while a bundle lacking only its provider key exited 0. Both are the same situation: the record is
  sound and the operator did not provision an input. Both now exit 1 by default.
- **A satisfied E3 is listed.** An action that reached E4 by anchor coverage reported only the E4
  line, so the printed ladder ran E2 then E4 with no E3 entry. The corroboration line is emitted.

### Added

- `--require-grade E0..E4`: fail unless the record reaches the requested grade, for callers who
  know the rung they need.
- `--report-only`: keep the tolerant reading, where the exit code tracks bundle validity alone.
- The JSON verdict carries `requirements_met`, `requirements_missing` and `required_grade`.

### Compatibility

This is a behaviour change for scripts that relied on exit 0 from a record with unmet
requirements. Pass `--report-only` to restore that reading. No grade, no signature verdict and no
acceptance rule changed: 337 tests pass, 6 of them new in `tests/test_cli_exit_codes.py`.

## 1.2.0 (2026-10-27)

Verifies every FIPS 204 parameter set the engine can register. This closes the algorithm-suite
asymmetry recorded in the estate audit: the engine declares ML-DSA-44, ML-DSA-65 and ML-DSA-87
and this verifier performed only ML-DSA-65, so a record signed under either other set could not
be checked by the public trust surface.

The dispatch now maps each parameter set to its own key class. The aliases `ml_dsa_44`,
`mldsa44` and their 65/87 forms resolve to the same sets. A key whose length does not match the
declared set fails to load, which returns False, so a wrong-length key reads as a signature that
did not verify rather than as a missing capability. A backend that ships no implementation for a
declared set still raises UnsupportedScheme, so nothing is quietly accepted.

Composite suites need no other change: their labels were already split and dispatched, so
`ed25519+ml-dsa-87` now performs both halves. An unknown scheme still refuses by name.

No verdict changes for Ed25519 or ML-DSA-65 records. No grade or acceptance rule changes. The
canonical fixtures grade as documented. 331 tests pass, 8 of them new.

# Changelog

## 1.1.1 (2026-10-27)

A reporting correction. No grade, no validity verdict and no acceptance rule changed.
What changed is that a verdict can no longer contradict itself.

### Fixed

- **A verdict no longer reports a requirement that denies the grade it carries.**
  1.1.0 published E4 verdicts with eleven requirements met plus `E3: no corroboration
  was appraised` in `requirements_missing`. The cause is not the appraisal but the
  merge. The case-level appraisal is deliberately run with `corroboration=None`
  because corroboration is judged per action. Its missing list therefore says no
  corroboration was appraised even on a record whose action reached E4 from a
  satisfied appraisal. Both lists were concatenated so the resulting line travelled
  beside a grade it denies. The merge now drops exactly that line once a per-action
  appraisal has reached E3 or E4. An E2 verdict keeps it, because there it is the
  finding rather than a contradiction.
- **The 1.1.0 sources are on the default branch.** `main` was seven commits behind
  the released tag, so a reader of the default branch saw `0.3.5` while
  `pip install witnessos-verifier` shipped 1.1.0. `main` is fast-forwarded to the
  1.1.0 commit so source, tag and wheel now name the same code.

### Added

- `test_canonical_grades.py` guards the property rather than the string. No E3 or E4
  verdict may carry the case-level "no corroboration was appraised" line. An E2
  verdict must still carry it. The second half is the point. A filter that silenced
  the line everywhere would hide the finding it exists to report.

### Release

- Wheel and source tarball, `SHA256SUMS`, detached signatures plus a CycloneDX SBOM
  built and signed keylessly by the release workflow from the tag ref.
- Canonical E2/E3/E4 qualification re-run from the released tree. `canonical-e2`
  returns E2, `canonical-e3` returns E3, `canonical-e4` returns E4, each exit 0 for
  E4 and exit 1 for the two capped grades as documented.

## 1.1.0 (2026-10-25)

The Foundation profile release. It shipped with no changelog entry. That gap is
recorded here rather than left between 1.0.0 and 1.1.1.

### Added

- Foundation profile requires authenticated, batch-bound evidence.
- E3 independence via pinned JWKS plus E1 identity binding.
- AWS SNS as a provider route that signs the binding object.
- Independent ordering and v2 binding checks.
- Corroboration must be substantiated. A capped grade must name the rung that
  stopped it.

### Changed

- Key trust is judged at signing time, not at verification time.

## 1.0.0 (2026-10-25)

The Foundation release. The grade semantics did not change from 0.3.x; what changed is
that this version is the one the Gateway v1.0.0 release is paired with and the one the
Foundation consumer contract v1.0 was frozen against.

### Changed

- **Version renumbered to 1.0.0** to match the Foundation release it belongs to. The
  version is single-sourced from `witnessos_verifier.__version__`, so the wheel name
  and `witnessos-verifier --version` cannot drift apart.
- **The Foundation profile is the default** for `verify`, and has been since 0.3.4.
  `--profile legacy` remains available for records issued before the hardened model
  and is not a supported profile for new evidence.

### Added

- **`grade_cap_reason` is carried in the JSON verdict** alongside `grade`, and the
  human-readable output names the rung that stopped the ladder. The CLI already
  reported the grade; a capped grade without the reason is an incomplete answer.
- **Contract alignment.** The verdict fields the CLI emits are the fields
  `FOUNDATION-CONTRACT.md` v1.0 names for the verified side: `grade`,
  `grade_cap_reason`, `grade_scope`, `profile`, `manifest_suite`, `composite`.

### Release

- Wheel and source tarball, `SHA256SUMS` and a detached signature over it, a CycloneDX
  SBOM, and the exact commit and tag recorded in the release directory.
- Verified from a clean clone at the tagged commit: install from the lock, full suite,
  build, then install the built wheel into a fresh environment and verify the shipped
  sample bundles with no developer state present.

## 0.3.5 (2026-10-05)

### Added

- **A passing verdict now names the signature suite.** The composite path was
  verified and never reported, so a counterparty running `verify` against a
  post-quantum hybrid record saw `Manifest: PASS` and no mention of ML-DSA-65
  anywhere in the output. The property was checked and invisible at the same
  time, which for a reader amounts to absent. `verify` now prints a `Suite:` line
  on a composite record, including the counter half's own verdict, and the JSON
  output carries `manifest_suite` and `composite`
- **The shipped hybrid example is pinned by tests.** `examples/engine-record/` is
  the record a counterparty is pointed at, and nothing asserted that it still
  verifies, so it could drift away from the code unobserved. A new test file runs
  the CLI against the shipped example, checks the suite it declares, reproduces
  its Merkle root from its own leaves, and confirms that one flipped hex digit
  makes the anchor fail
- **`scripts/verify_release_artifact.sh`, with `scripts/declared_version.py`.**
  CI and the release workflow both invoked the first, which did not exist, so the
  release-artifact job and the whole Release workflow could not have run. The
  gate builds the wheel, installs it into a clean-room virtualenv, asserts the
  package resolves there with no editable-install marker, checks that the wheel
  filename, the wheel metadata, the CLI and the declared version all agree, then
  grades both shipped fixtures under three operator trust policies

### Fixed

- **A malformed leaf raised a traceback instead of refusing.** `verify-engine`
  passed leaf values to `bytes.fromhex` before validating them, so a record
  carrying a non-hex leaf died with an exception rather than a verdict. A
  malformed record is an unverifiable record, and a refusal that names the fault
  is the correct output
- **The release workflow's version assertion read the wrong place.** It compared
  the tag against a source literal that the release process cannot reach from
  `pyproject.toml`. It now compares the tag against the distribution filename,
  and the deeper check on the built artefact is left to the release gate

## 0.3.4 (2026-09-16)

### Fixed

- **`--version` reported the wrong version.** The CLI read `__version__` from the
  package source while the distribution filename came from `pyproject.toml`, and
  the two literals drifted: 0.3.0, 0.3.1, 0.3.2 and 0.3.3 all shipped a build
  whose own `witnessos-verifier --version` printed `0.2.0`. The version is now
  single-sourced from `src/witnessos_verifier/__init__.py` through
  `[tool.hatch.version]`, and the release workflow asserts the runtime version
  against the tag before anything is signed or uploaded

## 0.3.3 (2026-09-16)

First release published to PyPI, via GitHub OIDC trusted publishing.

### Fixed

- **Publish payload**: the artifact handed to the PyPI upload action now carries
  only the wheel and the sdist. It previously included `SHA256SUMS` and every
  `.sig`/`.pem` sibling, and the action rejects any file that is not a
  distribution (`InvalidDistribution: Unknown distribution format:
  'SHA256SUMS'`), which aborted the upload for 0.3.2. A step in the publish job
  now asserts the payload is distributions only, so a stray file fails with a
  named error instead of mid-exchange with PyPI

### Added

- **PyPI publication**: the distributions are uploaded with build attestations
  attached, so the provenance of the published files can be checked on the
  project page

## 0.3.2 (2026-09-16)

Tagged and released on GitHub; not published to PyPI.

### Fixed

- **Release checksums**: `SHA256SUMS` no longer double-lists the signature and
  certificate siblings of the distributions, which made `sha256sum -c` report
  `FAILED` for files it had just verified

### Notes

- The PyPI publish job failed on this tag because the upload payload carried
  non-distribution files. The fix landed in 0.3.3, which supersedes it. The
  version was not re-cut: 0.3.2 artifacts were already signed into the
  transparency log, and publishing a second, different artifact set under the
  same version number is the defect this project exists to detect

## 0.3.1 (2026-09-16)

Release-integrity and publication-path work. Tagged only; not published to PyPI.

### Added

- **Trusted publishing**: release workflow publishes to PyPI over OIDC with no
  stored API token, held closed until the project's pending publisher exists and
  the repository variable `PYPI_PUBLISH_ENABLED` is `true`
- **Version/tag assertion**: the release build fails before signing or upload if
  a distribution's version does not match the pushed tag
- **Provenance metadata**: package metadata carries Homepage, Repository, Issues
  and Changelog URLs; sources are watermarked with SPDX headers and NOTICE
- **Security gates**: SAST (CodeQL) and SCA (OSV-Scanner) checks, workflow lint,
  and SARIF reporting that does not depend on a paid GitHub plan
- **OpenSSF Best Practices** baseline 1-3 badges, VEX, threat assessment,
  release-verification instructions, DCO, and a dependency management policy

### Changed

- **Signing identity**: a release may only originate from a tag ref, so keyless
  signatures name the tag rather than a branch that later moves
- **Evidence handling**: unbound evidence is rejected and unauthenticated E4
  claims fail closed; RFC 3161 timestamps and independent retention receipts are
  authenticated rather than imprint-checked only

### Fixed

- SARIF gate could never fail; the SAST gate now blocks at error level

## 0.3.0 (2026-07-02)

### Added

- **Alpha mode**: evidence grading is capped at E3 in alpha, with a README
  disclaimer stating the cap

### Changed

- Launch family cross-links and Empire Labs branding in the footer

## 0.2.0 (2026-06-28)

### Added

- **Stripe E4 demonstration fixture**: 7-event evidence bundle for a Stripe test-mode refund workflow
- **Generator script**: `scripts/generate_stripe_demo_fixture.py` - reproducible E4 bundle generator
- **README**: Clear statement of what offline verification proves vs. what it does not

### Changed

- **Version bump**: 0.1.0 → 0.2.0

## 0.1.0 (2026-06-27)

Initial public release of the WitnessOS standalone open-source verifier.

### Features

- **CLI**: `witnessos-verifier verify ./bundle/` command
- **Event loading**: Parse canonical JSON events with hash computation
- **Case hash chain**: Verify prev_hash links across events
- **Ledger verification**: Validate monotonic sequence numbers and head consistency
- **Merkle proofs**: CT Merkle tree inclusion and consistency proof verification
- **Manifest verification**: Ed25519 signature verification on signed batch manifests
- **Timestamp verification**: RFC 3161 timestamp token parsing and imprint verification
- **WORM integrity**: Evidence bundle hash comparison against stored records
- **Grade derivation**: E1-E4 evidence grading
- **Offline fixture**: Sanitised E4-grade evidence bundle for testing
- **Zero network requirement**: All verification runs entirely offline

### Dependencies

- Python 3.10+
- PyNaCl >= 1.5.0 (sole external dependency)

### Known limitations

- Certificate chain validation in timestamps is not yet implemented (imprint verification only)
- Only Ed25519 signatures are supported
- No WASM/JavaScript build for browser verification (planned)

---

[Unreleased]: https://github.com/narko4u/witnessos-verifier/compare/v0.3.4...HEAD
[0.3.4]: https://github.com/narko4u/witnessos-verifier/releases/tag/v0.3.4
[0.3.3]: https://github.com/narko4u/witnessos-verifier/releases/tag/v0.3.3
[0.3.2]: https://github.com/narko4u/witnessos-verifier/releases/tag/v0.3.2
[0.3.1]: https://github.com/narko4u/witnessos-verifier/releases/tag/v0.3.1
[0.3.0]: https://github.com/narko4u/witnessos-verifier/releases/tag/v0.3.0
[0.2.0]: https://github.com/narko4u/witnessos-verifier/releases/tag/v0.2.0
[0.1.0]: https://github.com/narko4u/witnessos-verifier/releases/tag/v0.1.0
