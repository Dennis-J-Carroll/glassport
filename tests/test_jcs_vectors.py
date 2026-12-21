"""RFC 8785 Appendix B conformance: run canonical_bytes against shared vectors.

The vectors live in tests/vectors/jcs.json so another implementation (for
example an independent verifier) can reuse the same file. Expected strings were
computed from ECMAScript's Number::toString, not from glassport; see the
"derivation" field in the file.
"""
from __future__ import annotations

import json
import math
from pathlib import Path
import struct
import unittest

from glassport import bundle


VECTORS = json.loads(
    (Path(__file__).resolve().parent / "vectors" / "jcs.json").read_text(encoding="utf-8"))


def double_from_hex(bits: str) -> float:
    return struct.unpack(">d", bytes.fromhex(bits.zfill(16)))[0]


class TestJcsAppendixBVectors(unittest.TestCase):
    def test_vector_file_is_well_formed(self):
        # Guards the data itself: a typo in an expected string would otherwise
        # turn a conformance test into a test of the typo.
        self.assertGreaterEqual(len(VECTORS["numbers"]), 20)
        for vector in VECTORS["numbers"]:
            with self.subTest(ieee754=vector["ieee754"]):
                bits, expected = vector["ieee754"], vector["expected"]
                self.assertEqual(len(bits), 16)
                parsed = json.loads(expected)
                self.assertEqual(float(parsed), double_from_hex(bits))

    def test_numbers_serialize_per_rfc8785(self):
        for vector in VECTORS["numbers"]:
            with self.subTest(ieee754=vector["ieee754"], note=vector["note"]):
                value = double_from_hex(vector["ieee754"])
                expected = vector["expected"].encode("ascii")
                self.assertEqual(bundle.canonical_bytes(value), expected)

    def test_numbers_serialize_identically_inside_containers(self):
        values = [double_from_hex(v["ieee754"]) for v in VECTORS["numbers"]]
        expected = b"[" + b",".join(
            v["expected"].encode("ascii") for v in VECTORS["numbers"]) + b"]"
        self.assertEqual(bundle.canonical_bytes(values), expected)
        self.assertEqual(bundle.canonical_bytes({"n": values[0]}), b'{"n":0}')

    def test_non_json_numbers_are_refused(self):
        for vector in VECTORS["errors"]:
            with self.subTest(ieee754=vector["ieee754"], note=vector["note"]):
                value = double_from_hex(vector["ieee754"])
                self.assertFalse(math.isfinite(value))
                with self.assertRaises(ValueError):
                    bundle.canonical_bytes(value)
                with self.assertRaises(ValueError):
                    bundle.canonical_bytes({"n": [value]})


if __name__ == "__main__":
    unittest.main()
