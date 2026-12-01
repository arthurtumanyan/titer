#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
"""The software bill of materials of a release, as an SPDX 2.3 document in JSON.

It describes the source of titer at one commit (its version, its licence, where it is downloaded from), the
third-party components the source contains (the rows of the table of THIRD-PARTY-NOTICES whose last column starts
with "titer"; a component of the static binaries or of the container image is no part of these packages), and
every file of the release directory with its SHA-256 as a package generated from that source (the list of checksums,
its signature and an SPDX document are no such files). titer links the C library of the system only, so no other
dependency is named.
The creation time is SOURCE_DATE_EPOCH when that is set (the time of the released commit), so that a second run
on the same files writes the same document.

usage: .github/scripts/sbom.py VERSION COMMIT REPOSITORY_URL DIR OUT     (run in the top directory of the tree)
"""
import datetime, hashlib, json, os, re, sys


def components(path):
    """(name, licence) of the table rows of the notices whose component is contained in titer itself"""
    rows, table = [], False
    with open(path, encoding="utf-8") as f:
        for line in f:
            if re.match(r"Component\s{2,}Licence\s{2,}Contained in", line):
                table = True
            elif table and line.startswith("==="):
                break
            elif table and line.strip():
                cols = re.split(r"\s{2,}", line.strip())
                if len(cols) != 3:
                    sys.exit(f"sbom: a row of the component table of {path} has not three columns: {line.strip()}")
                if re.match(r"titer\b", cols[2]):
                    rows.append((cols[0], cols[1]))
    if not table:
        sys.exit(f"sbom: no component table in {path}")
    return rows


def purpose(name):
    if name.endswith((".tar.gz", ".src.rpm")):
        return "SOURCE"
    if name.endswith((".deb", ".ddeb", ".rpm", ".apk")):
        return "INSTALL"
    return "FILE"


def main(argv):
    if len(argv) != 6:
        sys.exit(__doc__.strip().split("\n")[-1])
    version, commit, repo, directory, out = argv[1:]
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        sys.exit(f"sbom: {commit} is not a commit id")
    epoch = int(os.environ.get("SOURCE_DATE_EPOCH") or datetime.datetime.now(datetime.timezone.utc).timestamp())
    created = datetime.datetime.fromtimestamp(epoch, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    names = sorted(n for n in os.listdir(directory) if os.path.isfile(os.path.join(directory, n))
                   and not n.startswith("SHA256SUMS") and not n.endswith(".spdx.json"))
    if not names:
        sys.exit(f"sbom: no file in {directory}")
    packages = [{
        "SPDXID": "SPDXRef-titer", "name": "titer", "versionInfo": version,
        "supplier": "Person: Arthur Tumanyan", "downloadLocation": f"git+{repo}.git@{commit}",
        "filesAnalyzed": False, "licenseConcluded": "NOASSERTION", "licenseDeclared": "AGPL-3.0-only",
        "copyrightText": "Copyright (c) 2026 Arthur Tumanyan", "primaryPackagePurpose": "SOURCE",
    }]
    relations = [{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES",
                  "relatedSpdxElement": "SPDXRef-titer"}]
    for i, (name, licence) in enumerate(components("THIRD-PARTY-NOTICES"), 1):
        packages.append({
            "SPDXID": f"SPDXRef-component-{i}", "name": name, "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False, "licenseConcluded": "NOASSERTION", "licenseDeclared": licence,
            "copyrightText": "NOASSERTION",
        })
        relations.append({"spdxElementId": "SPDXRef-titer", "relationshipType": "CONTAINS",
                          "relatedSpdxElement": f"SPDXRef-component-{i}"})
    for i, name in enumerate(names, 1):
        with open(os.path.join(directory, name), "rb") as f:
            digest = hashlib.sha256(f.read()).hexdigest()
        packages.append({
            "SPDXID": f"SPDXRef-file-{i}", "name": name, "versionInfo": version, "packageFileName": name,
            "supplier": "Person: Arthur Tumanyan", "downloadLocation": f"{repo}/releases/download/v{version}/{name}",
            "filesAnalyzed": False, "checksums": [{"algorithm": "SHA256", "checksumValue": digest}],
            "licenseConcluded": "NOASSERTION", "licenseDeclared": "AGPL-3.0-only",
            "copyrightText": "Copyright (c) 2026 Arthur Tumanyan", "primaryPackagePurpose": purpose(name),
        })
        relations.append({"spdxElementId": f"SPDXRef-file-{i}", "relationshipType": "GENERATED_FROM",
                          "relatedSpdxElement": "SPDXRef-titer"})
    doc = {
        "spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"titer-{version}", "documentNamespace": f"{repo}/releases/tag/v{version}/spdx/{commit}",
        "creationInfo": {"created": created, "creators": ["Person: Arthur Tumanyan", "Tool: titer-sbom"]},
        "packages": packages, "relationships": relations,
    }
    with open(out, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=1, sort_keys=True)
        f.write("\n")
    print(f"sbom: {out}: titer {version}, {len(packages) - 1 - len(names)} components, {len(names)} files")


if __name__ == "__main__":
    main(sys.argv)
