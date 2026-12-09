# Anonymised fixtures

SecOps plan Step 36 Standard (issue #123): "anonymised or synthetic data for dev and test", so no production personal data reaches a lower environment. `anonymise-fixtures.yml` masks a production dump in place with [postgresql_anonymizer](https://postgresql-anonymizer.readthedocs.io/) and lets it out only after presidio (#97) confirms the dump holds no structured personal data. It suits the PostGIS-first stack: the masking is declarative SQL, and geometry columns get a geohash truncation so location trails cannot be re-identified.

## Flow

1. The caller produces a dump in a trusted environment (`pg_dump -Fc`, or plain SQL) in an earlier job of the same run and uploads it as an artefact with `retention-days: 1`. Owner, `GRANT` and `REVOKE` statements are skipped on restore, so `--no-owner --no-privileges` is not required.
2. A preflight job refuses `pull_request` events (call the workflow from `workflow_dispatch`, `schedule` or `push`), checks that `actions-ref` is a commit SHA and that the `environment` input names an environment with required reviewers (#35); it fails otherwise, because GitHub creates a missing environment on first use with no protection.
3. After approval, the workflow restores the dump into a throwaway container from the digest-pinned anonymizer image (PostgreSQL 18, anon 3.2). PostGIS and the matching PostgreSQL minor are installed from PGDG first, then the container is restarted and taken off the network before the dump is mounted read-only. It applies the rules file, fails on any text, JSON, array, date or time, or geometry column with no label (`fail-on-unlabelled`), runs `anon.anonymize_database()` (static masking), and dumps without owners, privileges, security labels, planner statistics or the anon extension. Database errors print in terse form, without the failing row.
4. presidio scans the dump in chunks under its per-file limit, with `CREDIT_CARD`, `US_SSN`, `CA_SIN`, `IBAN_CODE`, `EMAIL_ADDRESS` and `PHONE_NUMBER` blocking (the fake-value placeholders are allowlisted by [`policies/pii/anon-allowlist.yml`](../policies/pii/anon-allowlist.yml), which CODEOWNERS protects). Every chunk must be scanned; only a clean dump is published as `fixtures-anonymised`, kept for `retention-days` (default 7).
5. The source dump artefact is deleted when the job ends, pass or fail (`delete-source-artifact`; the job's token needs `actions: write`).

The source dump is on the runner for the job and in the source artefact until step 5. Until then, anyone who can read the caller repository's Actions artefacts can download it. Run the workflow from a repository with a restricted read audience, keep `retention-days: 1` on the upload, and do not turn `delete-source-artifact` off.

## Writing rules

Start from [`examples/anon-rules.sql`](examples/anon-rules.sql). One `SECURITY LABEL FOR anon ON COLUMN table.column IS 'MASKED WITH ...'` per personal-data column; every column the RoPA (#119) lists under `data_categories` identity, contact, location, financial, credentials, government_id, health or biometric needs one. A text, JSON, array, date or time, or geometry column that is not personal data gets `IS 'NOT MASKED'`, so the unlabelled-column check passes and the decision is on record. Rules of thumb:

| Column kind | Rule | Why |
|---|---|---|
| names | `anon.fake_first_name()`, `anon.fake_last_name()` | realistic for UI testing, unlinkable |
| email | `anon.fake_email()` | reserved `example.*` domains |
| phone | `anon.random_phone_with_format('+1 604 555 01##')` | the reserved fictional range, so the gitleaks and presidio rules stay quiet |
| free text (notes, comments, addresses) | `anon.lorem_ipsum( words := N )` | replace, never redact in place: a redacted note keeps its length and shape |
| government ids, card numbers, credentials | `MASKED WITH VALUE NULL` | there is no safe realistic fake |
| dates of birth | `anon.random_date_between('1950-01-01', '2005-12-31')` or year only | age bands keep analytics usable |
| numeric amounts | `anon.noise(amount, 0.2)` or `anon.random_int_between` | keeps distributions roughly |
| foreign keys, ids | leave as is | referential integrity; ids are not personal data on their own |
| timestamps | `pg_catalog.date_trunc('hour', at)` | exact times re-identify a trail |
| geometry (points) | `public.anon_geo_truncate(geom)` | snaps to the geohash cell centre at `anon_geo.precision`; keeps the column SRID (other SRIDs go through 4326 and back) |

Custom masking functions must live in a schema anon trusts: define them in `public` and label them `SECURITY LABEL FOR anon ON FUNCTION ... IS 'TRUSTED'`, as the example does for `anon_geo_truncate`. Keep the rules file in the repository next to the schema (`db/anon-rules.sql`) and review it with the privacy owner.

## Geohash precision

`geohash-precision` (1-12) sets the cell size every point is snapped to. All readings inside a cell become the same point, so a trail becomes a set of cell centres with no order inside a cell.

| Precision | Cell (lat × lon at the equator) | Use |
|---|---|---|
| 3 | 156 km × 156 km | national-level analytics, nothing finer |
| 4 | 39 km × 20 km | regional dashboards |
| 5 | 4.9 km × 4.9 km | the default: city-district level, home and work still merge |
| 6 | 1.2 km × 0.6 km | neighbourhood; only with low-frequency data (one point per user per day) |
| 7 | 153 m × 153 m | street level: re-identifiable for anyone with a second dataset; not for fixtures |

Trails are the risk, not single points: four cell-level points at typical times re-identify most people. Keep location histories at 5 or coarser, drop timestamps to the hour or day in the same rules file, and never keep home and work for the same subject below 5.

## When ARX is the better tool

postgresql_anonymizer masks each value independently; it cannot promise k-anonymity, so a rare combination (one person over 90 in a small postal code) can still single someone out in a tabular export. For a dataset that leaves the database as a table (a CSV for a partner, an analytical extract) use [ARX](https://arx.deidentifier.org/) (Apache-2.0): define quasi-identifiers, choose k, apply generalisation hierarchies, and export; then run the same presidio scan on the export. Use the anonymizer for fixtures that must keep the schema and the row structure; use ARX for releases of statistics.

## Re-identification spot check

Documented for the sample schema in [`tests/anonymise/fixtures/schema.sql`](../tests/anonymise/fixtures/schema.sql) (two users, one with a three-point morning trail across Vancouver; the test `tests/anonymise/run.sh` runs it in CI):

1. Direct identifiers: no field in a user row equals that user's seed value (names, email, phone, SIN, note text), no event field equals any seed value, and the distinctive ones do not appear anywhere in the dump. Bob's seed phone is the exception: it is in the 555-01xx range the mask draws from, so it is checked by format only (step 2).
2. Shapes: emails end in a reserved example domain, phones are in the 555-01xx range, the SIN column is null, notes are twelve words of lorem ipsum, event times are cut to the hour, and the `NOT MASKED` plan column is unchanged.
3. Trail: every point is the centre of its raw value's geohash cell, with SRID 4326 kept. At precision 5 the three readings land on at most two cell centres (a cell edge can split them); at precision 3 they and the home share one. The kept `user_id` still links each event to its user row, so the dump shows that user's trail at cell level; the precision is what protects it.
4. Independent check: presidio over the chunked dump reports nothing; over the raw schema it reports the emails (the control that the scan can see what it is meant to see).

The test also runs a custom-format dump through the `pg_restore` path, and checks that an unlabelled column and a rule on a missing column each stop the run with no dump. Repeat the first four steps on a real dump before the first publish, and after any schema change.

## Consuming

```yaml
jobs:
  anonymise:
    needs: dump                          # a job of this run that uploaded prod-dump with retention-days: 1
    permissions:
      contents: read
      actions: write                     # read the environment's rules, delete the source artefact
    uses: sparkgeo/github-actions/.github/workflows/anonymise-fixtures.yml@<SHA>
    with:
      actions-ref: <SHA>                 # same SHA as above; refused unless a 40-character SHA
      source-dump-artifact: prod-dump
      masking-rules: db/anon-rules.sql
      geohash-precision: 5
      environment: anonymise
```

Set up the environment before the first run: Settings → Environments → New environment `anonymise`, add required reviewers (the privacy owner), and turn on "Prevent self-review". The preflight job refuses to run without required reviewers. Where the plan has no environment reviewers for private repositories, set `require-reviewers: false` and gate the run another way, for example a `workflow_dispatch` trigger limited to maintainers.

Other inputs: `dump-file` (name inside the artefact when it holds more than one dump), `fail-on-unlabelled` (default true), `retention-days` (default 7), `delete-source-artifact` (default true), `allowlist-path`, `postgis-package` (`package=version` pins it), `runs-on` (default `ubuntu-latest`) and `timeout-minutes` (default 60).

The anonymizer image is `registry.gitlab.com/dalibo/postgresql_anonymizer` pinned by digest (PostgreSQL 18); a dump from an older major restores fine. Static masking by the superuser needs `anon.nosuperuser` off for the session, which the composite sets.

PostGIS is not in the image. The composite installs `postgresql-<major>` and the PostGIS package from PGDG at run time, then restarts the server, because a current PGDG PostGIS build needs the current PostgreSQL minor. These packages are not pinned: an accepted risk, since apt checks the PGDG signature, the install runs before the dump is mounted, and the container has no network once the dump is in it. Pin with `postgis-package: postgresql-18-postgis-3=<version>` when a run must be reproducible.
