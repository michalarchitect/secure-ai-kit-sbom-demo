#!/usr/bin/env python3
"""Fill SBOM fields that generators often leave empty (CycloneDX JSON, Python projects).

Part of the Secure AI Development Kit example in examples/sbom/ (Apache 2.0).

Inputs come only from the build itself, never from guesses:
  --sbom         CycloneDX JSON produced by the generator (for example Syft)
  --pip-report   output of: pip install --dry-run --ignore-installed --report <file> -r requirements.txt
  --wheels       directory filled by: pip download --require-hashes --only-binary=:all: --no-deps -d <dir> -r requirements.txt
  --requirements the project's requirements.txt (top-level dependencies)
  --author-name / --author-url   who produces the SBOM (BSI: e-mail or URL)

What it adds, per CycloneDX field names read by BSI TR-03183-2 checkers such as sbomqs:
  metadata.manufacturer (SBOM creator), metadata.component name/version,
  component authors (creator e-mail from package metadata), licences (SPDX id only when unambiguous),
  externalReferences "distribution" with the download URL and a SHA-512 of the downloaded file
  (for the product only when --artifact-url is given; otherwise its hashes go on the component),
  externalReferences "vcs" (source URL from package metadata), properties bsi:component:filename /
  executable / archive / structured, and the dependency graph.

Anything that cannot be determined is not invented: it is listed in the known-unknowns report.
Standard library only.
"""
import argparse
import hashlib
import json
import pathlib
import re
import sys
import zipfile

# Unambiguous trove classifiers only. "BSD License" is deliberately absent: it does not say which BSD.
CLASSIFIER_TO_SPDX = {
    "License :: OSI Approved :: MIT License": "MIT",
    "License :: OSI Approved :: Apache Software License": "Apache-2.0",
    "License :: OSI Approved :: ISC License (ISCL)": "ISC",
    "License :: OSI Approved :: Mozilla Public License 2.0 (MPL 2.0)": "MPL-2.0",
    "License :: OSI Approved :: Python Software Foundation License": "PSF-2.0",
}
SPDX_IDS = {"MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC", "MPL-2.0", "PSF-2.0", "LGPL-3.0-only", "GPL-3.0-only"}
SOURCE_KEYS = ("source", "source code", "repository", "code", "github")


def norm(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def parse_args():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--sbom", required=True)
    p.add_argument("--pip-report", required=True)
    p.add_argument("--wheels", required=True)
    p.add_argument("--requirements", required=True)
    p.add_argument("--author-name", required=True)
    p.add_argument("--author-url", required=True)
    p.add_argument("--component-name", required=True)
    p.add_argument("--component-version", required=True)
    p.add_argument("--component-license", help="SPDX id or expression of the product itself")
    p.add_argument("--component-purl", help="package URL of the product, e.g. pkg:github/OWNER/REPO@SHA")
    p.add_argument("--artifact", help="path to the built artifact the SBOM describes")
    p.add_argument("--artifact-url", help="URL where that artifact is published, if any")
    p.add_argument("--known-unknowns", default="sbom-known-unknowns.txt")
    return p.parse_args()


def top_level(requirements):
    names = []
    for line in pathlib.Path(requirements).read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip().rstrip("\\").strip()
        if not line or line.startswith("-"):
            continue
        m = re.match(r"([A-Za-z0-9][A-Za-z0-9._-]*)", line)
        if m:
            names.append(norm(m.group(1)))
    return names


def licence_of(meta):
    expr = (meta.get("license_expression") or "").strip()
    if expr:
        return {"expression": expr, "acknowledgement": "declared"}, None
    lic = (meta.get("license") or "").strip()
    if lic in SPDX_IDS:
        return {"license": {"id": lic, "acknowledgement": "declared"}}, None
    classifiers = [c for c in meta.get("classifier", []) if c.startswith("License ::")]
    mapped = {CLASSIFIER_TO_SPDX[c] for c in classifiers if c in CLASSIFIER_TO_SPDX}
    unmapped = [c for c in classifiers if c not in CLASSIFIER_TO_SPDX]
    if len(mapped) == 1 and not unmapped:
        return {"license": {"id": mapped.pop(), "acknowledgement": "declared"}}, None
    text = lic or "; ".join(classifiers) or "not declared"
    return {"license": {"name": text[:200], "acknowledgement": "declared"}}, f"licence not machine-identifiable ({text[:80]})"


def source_url(meta):
    for entry in meta.get("project_url", []):
        label, _, url = entry.partition(",")
        if label.strip().lower() in SOURCE_KEYS and url.strip().startswith("https://"):
            return url.strip()
    home = (meta.get("home_page") or "").strip()
    return home if re.match(r"https://(github\.com|gitlab\.com|codeberg\.org)/", home) else None


def creator_email(meta):
    for field in ("author_email", "maintainer_email"):
        m = re.search(r"[\w.+-]+@[\w-]+(\.[\w-]+)+", meta.get(field) or "")
        if m:
            return m.group(0)
    return None


def main():
    a = parse_args()
    sbom = json.loads(pathlib.Path(a.sbom).read_text(encoding="utf-8"))
    report = json.loads(pathlib.Path(a.pip_report).read_text(encoding="utf-8"))
    wheels = {p.name: p for p in pathlib.Path(a.wheels).iterdir() if p.is_file()}
    unknowns = []

    installs = {}
    for item in report.get("install", []):
        meta = item.get("metadata", {})
        installs[(norm(meta.get("name", "")), meta.get("version"))] = item

    # Manifest files (e.g. requirements.txt) that some generators list as "file" components
    # describe the build, not the product: keep them out of the component list.
    dropped = {c.get("bom-ref") for c in sbom.get("components", []) if c.get("type") == "file"}
    sbom["components"] = [c for c in sbom.get("components", []) if c.get("type") != "file"]

    md = sbom.setdefault("metadata", {})
    md["manufacturer"] = {"name": a.author_name, "url": [a.author_url]}
    md["authors"] = [{"name": a.author_name}]
    root = md.setdefault("component", {"type": "application"})
    root.update({"type": "application", "name": a.component_name, "version": a.component_version})
    root_ref = root.setdefault("bom-ref", "root-component")
    root["supplier"] = {"name": a.author_name, "url": [a.author_url]}
    root_refs = [{"type": "vcs", "url": a.author_url}]
    root_props = []
    if a.component_purl:
        root["purl"] = a.component_purl
    if a.component_license:
        root["licenses"] = [{"expression": a.component_license, "acknowledgement": "declared"}]
    else:
        unknowns.append("product: licence not given (--component-license)")
    if a.artifact and pathlib.Path(a.artifact).is_file():
        art = pathlib.Path(a.artifact)
        data = art.read_bytes()
        hashes = [{"alg": "SHA-512", "content": hashlib.sha512(data).hexdigest()},
                  {"alg": "SHA-256", "content": hashlib.sha256(data).hexdigest()}]
        root["hashes"] = hashes
        if a.artifact_url:
            root_refs.append({"type": "distribution", "url": a.artifact_url, "hashes": hashes})
        else:
            # No published location yet: record the hash on the component, never a substitute URL.
            unknowns.append("product: artifact not published at a URL (--artifact-url); no distribution reference")
        archive = zipfile.is_zipfile(art) or art.name.endswith((".tar.gz", ".tgz", ".zip", ".whl"))
        root_props = [{"name": "bsi:component:filename", "value": art.name},
                      {"name": "bsi:component:executable", "value": "non-executable" if archive else "executable"},
                      {"name": "bsi:component:archive", "value": "archive" if archive else "no archive"},
                      {"name": "bsi:component:structured", "value": "structured" if archive else "unstructured"}]
    else:
        unknowns.append("product: built artifact not given (--artifact); no deployable hash")
    root["externalReferences"] = root_refs
    root["properties"] = [p for p in root.get("properties", []) if not p.get("name", "").startswith("bsi:component:")] + root_props

    ref_by_name = {}
    for comp in sbom.get("components", []):
        purl = comp.get("purl", "")
        if not purl.startswith("pkg:pypi/"):
            continue
        name, version = norm(comp["name"]), comp.get("version")
        ref_by_name[name] = comp["bom-ref"]
        item = installs.get((name, version))
        if not item:
            unknowns.append(f"{name} {version}: not found in pip report; fields left empty")
            continue
        meta = item["metadata"]
        url = item.get("download_info", {}).get("url", "")
        filename = url.rsplit("/", 1)[-1]
        wheel = wheels.get(filename)

        email = creator_email(meta)
        if email:
            comp["authors"] = [{"name": meta.get("author") or email, "email": email}]
        else:
            unknowns.append(f"{name} {version}: no creator e-mail in package metadata")

        licence, gap = licence_of(meta)
        comp["licenses"] = [licence]
        if gap:
            unknowns.append(f"{name} {version}: {gap}")

        refs = [r for r in comp.get("externalReferences", []) if r.get("type") not in ("distribution", "vcs")]
        if wheel:
            refs.append({"type": "distribution", "url": url,
                         "hashes": [{"alg": "SHA-512", "content": hashlib.sha512(wheel.read_bytes()).hexdigest()},
                                    {"alg": "SHA-256", "content": hashlib.sha256(wheel.read_bytes()).hexdigest()}]})
        else:
            unknowns.append(f"{name} {version}: downloaded file {filename or '?'} not found; no deployable hash")
        src = source_url(meta)
        if src:
            refs.append({"type": "vcs", "url": src})
        else:
            unknowns.append(f"{name} {version}: no source repository URL in package metadata")
        comp["externalReferences"] = refs

        props = [p for p in comp.get("properties", []) if not p.get("name", "").startswith("bsi:component:")]
        if filename:
            is_zip = wheel is not None and zipfile.is_zipfile(wheel)
            # Pure-Python wheels (tag "none-any") hold no compiled code; platform wheels do.
            pure = filename.endswith("-none-any.whl")
            if filename.endswith(".whl") and not pure:
                unknowns.append(f"{name} {version}: platform wheel with compiled code; marked executable")
            props += [{"name": "bsi:component:filename", "value": filename},
                      {"name": "bsi:component:executable", "value": "non-executable" if pure else "executable"},
                      {"name": "bsi:component:archive", "value": "archive" if is_zip or filename.endswith((".tar.gz", ".zip")) else "no archive"},
                      {"name": "bsi:component:structured", "value": "structured" if filename.endswith(".whl") else "unstructured"}]
        comp["properties"] = props

    deps = {root_ref: [ref_by_name[n] for n in top_level(a.requirements) if n in ref_by_name]}
    marker_edges = []
    for (name, _), item in installs.items():
        if name not in ref_by_name:
            continue
        needs = []
        for req in item["metadata"].get("requires_dist", []):
            if "extra ==" in req:
                continue
            if ";" in req:
                # Environment markers are not evaluated (standard library only); the edge is kept
                # only when its target was resolved for this build.
                marker_edges.append(f"{name} -> {req.split(';', 1)[0].strip()}")
            m = re.match(r"([A-Za-z0-9][A-Za-z0-9._-]*)", req)
            if m and norm(m.group(1)) in ref_by_name:
                needs.append(ref_by_name[norm(m.group(1))])
        deps[ref_by_name[name]] = needs
    for ref in ref_by_name.values():
        deps.setdefault(ref, [])
    sbom["dependencies"] = [{"ref": r, "dependsOn": [x for x in d if x not in dropped]}
                            for r, d in deps.items() if r not in dropped]
    kept = [e for e in marker_edges if norm(re.match(r"[A-Za-z0-9._-]+", e.split(" -> ")[1]).group(0)) in ref_by_name]
    if kept:
        unknowns.append("dependency edges with environment markers (not evaluated): " + ", ".join(kept))
    unknowns.append("all components: licences are as declared in package metadata; no concluded licence (needs human review)")
    unknowns.append("all components: no source code hash (BSI optional field)")

    pathlib.Path(a.sbom).write_text(json.dumps(sbom, indent=2) + "\n", encoding="utf-8")
    pathlib.Path(a.known_unknowns).write_text(
        "Known unknowns (fields that could not be determined from the build):\n"
        + ("".join(f"- {u}\n" for u in unknowns) if unknowns else "- none\n"), encoding="utf-8")
    print(f"enriched {len(ref_by_name)} Python components; {len(unknowns)} known unknowns")
    return 0


if __name__ == "__main__":
    sys.exit(main())
