# SBOM workflow demo for Secure AI Development Kit

This repository tests, in real GitHub Actions runs, the example SBOM workflow from
[Secure AI Development Kit](https://github.com/michalarchitect/secure-ai-development-kit)
(`examples/sbom/`, release v0.5.1). The application is a deliberately tiny Python module with two
hash-pinned third-party dependencies (`python-dateutil`, `six`), so that the SBOM has real components.

The workflow ([`.github/workflows/sbom-release.yml`](.github/workflows/sbom-release.yml)) runs the
SBOM lifecycle described in ENISA's *Technical Advisory for Software Bill of Materials*:

1. build an artifact (`dist/app.tar.gz`);
2. generate a CycloneDX SBOM with Syft ([`syft.yaml`](syft.yaml) keeps `.github/` and working
   directories out, so CI actions are not listed as product components);
3. collect package data from the hash-pinned `requirements.txt` (`pip download` and
   `pip install --dry-run --report`, both with `--require-hashes`);
4. fill required fields with [`scripts/enrich_sbom.py`](scripts/enrich_sbom.py) (standard library
   only): SBOM and component creators, declared licences, SHA-512 of packages and of the artifact,
   source and download URLs, BSI properties, dependency graph. What cannot be determined is not
   guessed: it is listed in `sbom-known-unknowns.txt`;
5. validate the SBOM against the CycloneDX schema (fails on errors);
6. check required fields against BSI TR-03183-2 with `sbomqs` (report only);
7. record the artifact digest and create a signed SBOM attestation (Sigstore, keyless);
8. scan the SBOM for known vulnerabilities with Grype (fails from "high");
9. store the SBOM, reports, digest and known unknowns as workflow artifacts.

Run it from **Actions → sbom-release → Run workflow**, or by publishing a release.
Results of each run are in the Actions tab (artifact `sbom-evidence`); attestations under the
repository's **Attestations** view.

## Results (1 December 2026)

| Run | BSI TR-03183-2 required fields (sbomqs) | Notes |
|---|---|---|
| 1: Syft only | 2.9 / 10 | no SBOM author, creators, licences, SHA-512, URLs or dependency graph; GitHub Actions listed as components |
| 2: dependency enrichment | 6.4 / 10 | product's own fields missing; `requirements.txt` counted as a component |
| 3: current workflow | **9.7 / 10** | see remaining gaps below |

Schema validation, the attestation and the vulnerability scan (0 vulnerabilities) passed in every run.
The attestation was also verified independently with the `sigstore` tool: the correct digest and
repository were accepted; a wrong digest or another repository were rejected.

Remaining gaps are deliberate:

- no signature embedded in the SBOM file (a Sigstore attestation is attached instead);
- no concluded licences: they need a human review, the SBOM carries declared licences only;
- `python-dateutil` declares "Dual License" without an SPDX identifier, so its licence is recorded
  as text and listed as a known unknown;
- no source-code hashes (optional in BSI TR-03183-2).

The score depends on the metadata that packages publish; a different project may score differently.

## Verify an attestation

With the artifact file built by the workflow:

```bash
gh attestation verify dist/app.tar.gz --repo michalarchitect/secure-ai-kit-sbom-demo --predicate-type https://cyclonedx.org/bom
```

Educational demo, not legal advice. It shows how an SBOM process can be automated; it does not
confirm that any product meets legal requirements. Licence: Apache 2.0.
