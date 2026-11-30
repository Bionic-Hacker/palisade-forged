#!/usr/bin/env python3
"""CI only: write synthetic findings into the Wazuh lab's vulnerability state index.

A brand-new Wazuh spends its first half hour or more downloading its vulnerability feed, so CI
cannot wait for real findings. This writes 1,500 documents shaped exactly like Wazuh 4.14's
(its index template, src/wazuh_modules/vulnerability_scanner/indexer/template) into a separate
index that matches the same pattern, ``wazuh-states-vulnerabilities-palisade-ci``, so the end to
end test reads them through the real indexer, as the read-only ``palisade`` user, across more than
one scroll page. Every package is named ``palisade-ci-synthetic-*``: nobody can take them for real.

Never run this against a lab you use: its findings would appear in your Vulnerabilities page.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys

INDEX = "wazuh-states-vulnerabilities-palisade-ci"
COUNT = 1500
SEVERITIES = (("Critical", 9.8), ("High", 7.5), ("Medium", 5.3), ("Low", 3.1))


def main() -> int:
    if os.environ.get("CI") != "true":
        sys.exit("CI only: this writes synthetic findings into the Wazuh lab's indexer.")
    lines = []
    for n in range(COUNT):
        severity, score = SEVERITIES[n % 4]
        package = f"palisade-ci-synthetic-{n // 3}"
        cve = f"CVE-2099-{n:05d}"
        doc_id = f"001_ci{n:05d}_{cve}"
        lines.append(json.dumps({"index": {"_index": INDEX, "_id": doc_id}}))
        lines.append(
            json.dumps(
                {
                    "agent": {"id": "001", "name": "lab-linux-01", "type": "Wazuh"},
                    "package": {
                        "name": package,
                        "version": "1.0.0",
                        "architecture": "x86_64",
                        "path": f"/opt/{package}",
                        "type": "rpm",
                    },
                    "vulnerability": {
                        "id": cve,
                        "severity": severity,
                        "score": {"base": score, "version": "3.1"},
                        "category": "Packages",
                        "classification": "CVSS",
                        "enumeration": "CVE",
                        "description": "Synthetic CI finding: not a real vulnerability.",
                        "detected_at": "2026-11-30T00:00:00.000Z",
                        "published_at": "2099-01-01T00:00:00Z",
                        "reference": "https://example.invalid/synthetic",
                        "under_evaluation": False,
                        "scanner": {
                            "vendor": "Wazuh",
                            "condition": "Package less than 1.0.1",
                            "source": "Palisade Forged CI",
                        },
                    },
                    "wazuh": {"cluster": {"name": "wazuh.manager"}, "schema": {"version": "1.0"}},
                }
            )
        )
    body = "\n".join(lines) + "\n"
    password = os.environ["WAZUH_INDEXER_ADMIN_PASSWORD"]
    # A fixed docker command (from the runner's PATH), CI only.
    result = subprocess.run(  # noqa: S603
        [  # noqa: S607
            "docker",
            "compose",
            "-p",
            "palisade-wazuh",
            "exec",
            "-T",
            "wazuh.indexer",
            "curl",
            "-s",
            "--cacert",
            "/usr/share/wazuh-indexer/config/certs/root-ca.pem",
            "--resolve",
            "wazuh.indexer:9200:127.0.0.1",
            "-u",
            f"admin:{password}",
            "-H",
            "Content-Type: application/x-ndjson",
            "-X",
            "POST",
            "https://wazuh.indexer:9200/_bulk?refresh=true",
            "--data-binary",
            "@-",
        ],
        input=body,
        capture_output=True,
        text=True,
        check=False,
    )
    answer = json.loads(result.stdout or "{}")
    if result.returncode != 0 or answer.get("errors") is not False:
        sys.exit(f"seeding failed: {result.stderr.strip() or result.stdout[:400]}")
    print(f"seeded {COUNT} synthetic findings into {INDEX}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
