# Data model

The [PowerDesigner model](SecureBank_CDM.cdm) describes 15 conceptual entities. The [diagram](diagrams/MCD.png) shows how clients, accounts and branches relate to users, roles and audit records.

One distinction matters when reading the SQL. A client holds accounts. A user signs in. The physical model calls the login table `iam.app_user` and allows a login to reference a client or an employee, never both. The [table definitions](../03_database_core/01_core_tables.sql) also include the association tables and audit checkpoints used by the implementation.

## Tracing a field

For a card number, start in the [data dictionary](data_dictionary.md), then check the [classification matrix](classification.md). The `enc_` prefix flags a sensitive field for review. Its actual protection depends on the code that writes it and the grants that control access.

- [Naming conventions](00_naming_conventions.md) explain the field names in the model.
- [Encryption helpers](../03_database_core/05_pgcrypto_vault.sql) handle the banking and identity keys separately.
- [Masked views](../03_database_core/06_masked_views.sql) define what branch staff see.
- [Test T19](../03_database_core/08_security_test_suite.sql) checks the displayed card number and the denial of direct access to the encrypted column.
