# Testing access controls and audit integrity in PostgreSQL

Moad Morchid · ENSA Oujda · December 2026

[Read the six-page case study](SecureBank-Lab.pdf) · [Tested revision](https://github.com/secbymorchid/securebank-lab/tree/70fba6d27d7f392a7f613b8d4e26ee3868e157ca) · [GitHub Actions run 17](https://github.com/secbymorchid/securebank-lab/actions/runs/49952532908)

A branch query can return exactly one record and still return the wrong customer. T09 compares the client and account IDs from two synthetic branches under the same service role. The paper explains why this still leaves a question about the employee's actual assignment. The second case reconstructs an earlier collision between two audit writers.

## Evidence

| Evidence | What to look for |
| --- | --- |
| [PostgreSQL 15 workflow](https://github.com/secbymorchid/securebank-lab/actions/runs/49952532908) | Both deployments completed with 31 passing tests. The restore drill ran the SQL checks on the source after dropping the restored copy. |
| [Local results](replay-results.json) | Two passes with PGlite 0.6.3 on PostgreSQL 19.0. Each list contains the passing test IDs and the details for T09, T19, T24, T26 and T31. |
| [Test inventory](table-1.csv) | Seven domains and 31 unique test IDs. T12 counts once under audit triggers. |
| [Original trace](https://github.com/secbymorchid/securebank-lab/blob/70fba6d27d7f392a7f613b8d4e26ee3868e157ca/scratchpad/hmac_chain_race_notes.txt) | The two writers in Figure 2 came from a development trace. The single-connection replay below cannot reproduce simultaneous writes. |
| [Constructed review](https://github.com/secbymorchid/securebank-lab/blob/70fba6d27d7f392a7f613b8d4e26ee3868e157ca/06_grc_compliance/sample_audit_evidence_pack.md) | The employee transfer, tickets and signatures are fictional. |

## Reproduce the results

For the PostgreSQL 15 deployment, follow the [repository setup instructions](https://github.com/secbymorchid/securebank-lab/tree/70fba6d27d7f392a7f613b8d4e26ee3868e157ca#try-it-locally) on a disposable instance. The deployment creates roles and changes privileges.

To repeat the local checks, copy the companion files to a temporary folder. Set the SQL directory argument below to the `03_database_core` folder from the tested revision. The replay uses Node.js 24 and an in-memory database. It follows the eight includes in the deployment script and skips the psql pager setting. It exits with an error if any test fails or the inventory changes.

```sh
npm install --ignore-scripts --no-save --package-lock=false @electric-sql/pglite@0.6.3
node replay.mjs /path/to/securebank-lab/03_database_core
```

Compare T09 with the expected IDs for each branch and T24 with its expected log ID. The sequences advance across rollbacks, so the numeric IDs differ between passes.

To regenerate Table 1 with Python 3, run the following in the folder containing the script. This counts test definitions without running SQL.

```sh
python3 summarize_tests.py /path/to/securebank-lab/03_database_core/08_security_test_suite.sql
```

## Build the paper

Keep `main.tex` and `figures.tex` together. Compile `main.tex` twice with XeLaTeX or run `tectonic main.tex`. On Overleaf, select XeLaTeX. The diagrams use the same TeX Gyre fonts as the paper. The Python and JavaScript files are optional for typesetting.
