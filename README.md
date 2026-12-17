# SecureBank Lab

[![SecureBank CI](https://github.com/secbymorchid/securebank-lab/actions/workflows/securebank-ci.yml/badge.svg)](https://github.com/secbymorchid/securebank-lab/actions/workflows/securebank-ci.yml)

A branch adviser moves from Rabat to Tangier. Could they still see records from Rabat?

I built this lab to see how much of that question PostgreSQL can answer. A row policy can restrict a query to the supplied branch. If the adviser keeps both assignments, the database can enforce the policy exactly as written and still return the wrong customers. That's where the [sample access review](06_grc_compliance/sample_audit_evidence_pack.md) comes in.

The lab uses synthetic data. The access reviews, sign-offs and incident tickets are examples. I built the database controls, Ubuntu scripts and command-line clients as an engineering project in the MGSI program at ENSA Oujda.

[Read the six-page case study](docs/case-study/SecureBank-Lab.pdf) · [Review the test results and LaTeX source](docs/case-study/)

## Follow one control through the lab

1. Start with [the branch policy](03_database_core/03_rls_isolation.sql). It checks the branch attached to the transaction. Ten tables across two schemas use row-level security.
2. Read [the branch views](03_database_core/06_masked_views.sql). They use the caller's permissions and mask fields such as the account number.
3. Look for T09, T19 and T26 in [the SQL tests](03_database_core/08_security_test_suite.sql). T09 uses one service role for two synthetic branches. An empty branch ID returns no clients. Each valid ID returns exactly the client and account seeded for that branch. A count alone could miss an exchange of the two clients. T19 checks the masked values, and T26 covers malformed input.
4. Compare the results with the simulated review above. For a real transfer, I'd also ask for the approved change, its effective date and confirmation that the old branch is no longer accessible.

## Try it locally

For a preview, run these commands from the repository root with Bash and Python 3.10 or later. They don't require a running database or root privileges.

```bash
python3 07_app_services/banking_service.py --mode branch --agency-id 1 --dry-run
python3 -m unittest discover -s 05_ops_automation
bash 05_ops_automation/run_ci_checks.sh
bash 07_app_services/verify_integration.sh
bash 06_grc_compliance/collect_audit_evidence.sh --dry-run
```

For the SQL suite, use a **disposable PostgreSQL 15 instance** with the pgcrypto extension available. The scripts create cluster roles and reset grants. They expect a database named `securebank` with an empty audit log. Run the first command only when creating that database.

```bash
createdb -h localhost -U postgres securebank
psql -h localhost -U postgres -d securebank -v ON_ERROR_STOP=1 -f 03_database_core/00_deploy_all.sql
```

The runner installs the schema, roles and functions, then executes 31 tests. The tests roll back their fixtures. The installation persists. To rerun just the tests on the empty lab database, use `08_security_test_suite.sql` in place of `00_deploy_all.sql`.

The [Ubuntu scripts](04_host_hardening/) change accounts, SSH, firewall rules and PostgreSQL configuration. Use a disposable VM for host changes. To inspect the planned stages first, run `bash 05_ops_automation/orchestrate.sh --stage all --dry-run`.

## Two details worth checking

**Concurrent audit entries.** In the [two-session trace](scratchpad/hmac_chain_race_notes.txt), both writers read position 13 and choose 14. The [audit trigger](03_database_core/07_hmac_audit_chain.sql) now takes a transaction-level advisory lock before reading the previous entry. The trade-off is that writers wait for each other. T24 checks whether the verifier locates an altered entry. Measuring write latency under contention is still open.

**Restoring a backup.** The [restore drill](05_ops_automation/backup_restore_drill.sh) loads a snapshot into a temporary database and drops it. The SQL tests then run on the source. Checking permissions on the restored database and recording recovery time are separate tasks. The [client version notes](scratchpad/pg15_ci_restore_notes.txt) explain why CI uses PostgreSQL 15 tools.

## What runs and what is proposed

| Area | Where to look |
| --- | --- |
| Data model | [PowerDesigner model, dictionary and classification](01_data_modeling/) |
| Architecture | [Diagrams and design assumptions](02_architecture/README.md) and [STRIDE model](02_architecture/threat_model_stride.md) |
| Database | [SQL scripts](03_database_core/) for grants, row policies, masking, encryption and audit records |
| Operations | [Python and Bash tools](05_ops_automation/) and [the CI workflow](.github/workflows/securebank-ci.yml) |
| Governance | [Risk register](06_grc_compliance/risk_register_iso27005.md), [control mapping](06_grc_compliance/control_mapping_notes.md), [responsibilities](06_grc_compliance/iso27001_soa_and_itgc_raci.md) and [privacy records](06_grc_compliance/ropa_law0908_gdpr.md) |
| Clients | [Python command-line tools](07_app_services/) for banking, identity, audit and privacy operations |

The diagrams include a web application, FastAPI, a reverse proxy, Vault and a SIEM. The repository doesn't deploy those services. The [key helper](07_app_services/vault_session_helper.py) reads environment variables and previews a parameterized query.

The branch role trusts the branch ID supplied for the transaction. A caller able to issue arbitrary SQL as that role can select another branch's scope. The policy has no independent staff assignment to compare against. In a deployed system, a trusted service would need to derive the branch from an authenticated employee's current assignment and restrict direct database access.

The application also supplies the audit key. A database superuser can override controls. The HMAC chain can detect changes to retained entries, but a local checkpoint alone cannot establish that the latest entries are still present. An independent copy of the expected chain tip would make that comparison possible.

See the [threat analysis](06_grc_compliance/stride_threat_analysis.md) and [response runbooks](06_grc_compliance/ir_and_key_rotation_runbook.md) for the assumptions behind these cases. The framework mappings describe this lab's design. They do not establish regulatory compliance.

Moad Morchid · [MIT license](LICENSE)
