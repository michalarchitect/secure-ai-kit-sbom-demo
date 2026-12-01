# SBOM workflow demo for Secure AI Development Kit

This repository tests, in a real GitHub Actions run, the example SBOM workflow from
[Secure AI Development Kit](https://github.com/michalarchitect/secure-ai-development-kit)
(`examples/sbom/`, release v0.5.0). The application is a deliberately tiny Python module with two
pinned third-party dependencies, so that the SBOM has real components.

The workflow ([`.github/workflows/sbom-release.yml`](.github/workflows/sbom-release.yml)) runs the
SBOM lifecycle described in ENISA's *Technical Advisory for Software Bill of Materials*:

1. build an artifact (`dist/app.tar.gz`);
2. generate a CycloneDX SBOM with Syft;
3. validate it against the CycloneDX schema (fails on errors);
4. check required fields against BSI TR-03183-2 with `sbomqs` (report only);
5. record the artifact digest and create a signed SBOM attestation (Sigstore, keyless);
6. scan the SBOM for known vulnerabilities with Grype (fails from "high");
7. store the SBOM and reports as workflow artifacts.

Run it from **Actions → sbom-release → Run workflow**, or by publishing a release.
Results of each run are visible in the Actions tab; attestations under the repository's
**Attestations** view.

Verify an attestation locally:

```bash
gh attestation verify dist/app.tar.gz --repo michalarchitect/secure-ai-kit-sbom-demo --predicate-type https://cyclonedx.org/bom
```

Educational demo, not legal advice. It shows how an SBOM process can be automated; it does not
confirm that any product meets legal requirements. Licence: Apache 2.0.
