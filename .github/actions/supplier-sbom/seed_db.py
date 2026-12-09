"""Prepare cve-bin-tool's database for detection-only use (issue #233).

cve-bin-tool refuses to scan with --update never against an empty database.
Dependency-Track does the CVE matching, so instead of downloading the NVD
this creates the schema and adds one placeholder row. It uses cve-bin-tool
internals (CVEDB, the cve_severity table): the version is pinned in
requirements-generate.txt, and the CI zlib run catches a break on a bump.
action.yml points HOME at an empty directory first, so a real cve-bin-tool
database on the runner is never used or changed; "or ignore" lets a second
generate run in the same job reuse the seeded database.
"""

from cve_bin_tool.cvedb import CVEDB

db = CVEDB()
db.init_database()
con = db.db_open_and_get_cursor().connection
con.execute(
    "insert or ignore into cve_severity (cve_number, data_source, severity, description, score) values (?, ?, ?, ?, ?)",
    ("PLACEHOLDER", "NONE", "NONE", "component detection only", 0),
)
con.commit()
