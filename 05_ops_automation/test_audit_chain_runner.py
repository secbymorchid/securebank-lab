import unittest

from audit_chain_runner import _parse_psql_report


class PsqlReportTests(unittest.TestCase):
    def test_checkpoint_id_is_separate_from_the_row_count(self):
        output = "BEGIN\ntrue|19||OK\nCHECKPOINT|4\nCOMMIT\n"
        self.assertEqual(_parse_psql_report(output), (True, 19, None, "OK", 4))

    def test_failure_keeps_the_log_id_and_the_entire_reason(self):
        output = "false|12|87|hash mismatch | row 12\n"
        self.assertEqual(_parse_psql_report(output), (False, 12, 87, "hash mismatch | row 12", None))

    def test_transaction_status_alone_is_no_verification_result(self):
        with self.assertRaisesRegex(RuntimeError, "No verification output"):
            _parse_psql_report("BEGIN\nCOMMIT\n")
