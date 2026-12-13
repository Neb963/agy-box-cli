"""Redacted AVC classification must not discard native domain evidence."""
from pathlib import Path
import runpy
import unittest

audit = runpy.run_path(str(Path(__file__).resolve().parents[1] / "integration/audit_ci.py"))
parse = audit["parse_avc"]


class AuditClassificationTests(unittest.TestCase):
    def test_hex_comm_and_transition(self):
        for command in ('comm="(unbound)"', "comm=28756e626f756e6429"):
            fields, resolver = parse("avc: denied { nnp_transition } " + command +
                                     " scontext=system_u:system_r:init_t:s0"
                                     " tcontext=system_u:system_r:named_t:s0 tclass=process2")
            self.assertEqual(fields, ("(unbound)", "nnp_transition", "init_t", "named_t", "process2"))
            self.assertTrue(resolver)

    def test_missing_fields_do_not_hide_resolver_denial(self):
        fields, resolver = parse('avc: denied { open } exe="/usr/sbin/unbound" name="synthetic-private"')
        self.assertTrue(resolver)
        self.assertNotIn("synthetic-private", fields)
        self.assertEqual(fields[0], "UNKNOWN")

    def test_unrelated_native_denial(self):
        fields, resolver = parse('avc: denied { read write } comm="unix_chkpwd"'
                                 " scontext=system_u:system_r:chkpwd_t:s0"
                                 " tcontext=system_u:object_r:user_devpts_t:s0 tclass=chr_file")
        self.assertFalse(resolver)
        self.assertFalse(audit["relevant"](fields, resolver))
        self.assertEqual(fields, ("unix_chkpwd", "read write", "chkpwd_t", "user_devpts_t", "chr_file"))
        self.assertIsNone(parse("type=USER msg=synthetic sentinel"))

    def test_native_service_denial_requires_disposition(self):
        fields, resolver = parse('avc: denied { connectto } comm="weston" name="private-synthetic"'
                                 " scontext=system_u:system_r:unconfined_service_t:s0"
                                 " tcontext=system_u:system_r:unconfined_service_t:s0 tclass=unix_stream_socket")
        self.assertFalse(resolver)
        self.assertTrue(audit["relevant"](fields, resolver))
        self.assertNotIn("private-synthetic", fields)
