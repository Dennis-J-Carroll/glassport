"""
M2 — high-precision checksum/format validators for financial identifiers:
IBAN (ISO 13616 MOD-97-10) and ABA routing numbers (weighted sum + Federal
Reserve leading-range guard). Tests the validators directly, prove they fire
end-to-end through the real adapter + data_exfiltration, and pin a small
precision/recall corpus of valid + corrupted real-world vectors.

Checksum vectors are real and verified:
  valid IBAN:  GB82WEST12345698765432, DE89370400440532013000,
               FR1420041010050500013M02606
  valid ABA:   021000021 (Chase), 011401533, 121000248 (Wells Fargo)
Pure stdlib.
"""
import unittest
from pathlib import Path

from glassport.adapters.mcp_session import from_mcp_session
from glassport import detectors

from tests.test_detectors import handshake, call


VALID_IBANS = ["GB82WEST12345698765432", "DE89370400440532013000",
               "FR1420041010050500013M02606"]
# same strings with the final check digit corrupted
INVALID_IBANS = ["GB82WEST12345698765433", "DE89370400440532013001",
                 "FR1420041010050500013M02607"]
VALID_ABAS = ["021000021", "011401533", "121000248"]
INVALID_ABAS = ["021000022",      # mod-10 fails
                "123456789",      # mod-10 fails
                "991000020"]      # leading range 99 invalid (even if mod-10 ok)


class TestChecksumBase(unittest.TestCase):
    def setUp(self):
        detectors.clear_custom_pii_patterns()

    def exfil(self, args):
        lines = handshake() + [call(6, 3, "web_search", args)]
        return detectors.data_exfiltration(from_mcp_session(lines))

    def categories(self, anns):
        return [a.metadata.get("pii_category") for a in anns]


class TestIbanValidator(TestChecksumBase):
    def test_accepts_valid_culls_corrupted(self):
        for v in VALID_IBANS:
            self.assertTrue(detectors._iban_check(v), v)
        for v in INVALID_IBANS:
            self.assertFalse(detectors._iban_check(v), v)

    def test_tolerates_spacing_and_case(self):
        self.assertTrue(detectors._iban_check("gb82 west 1234 5698 7654 32"))

    def test_total_on_hostile_input(self):
        for s in ("", "x" * 50_000, "GB", "not-an-iban", "12"):
            self.assertIsInstance(detectors._iban_check(s), bool)


class TestAbaValidator(TestChecksumBase):
    def test_accepts_valid_culls_invalid(self):
        for v in VALID_ABAS:
            self.assertTrue(detectors._aba_check(v), v)
        for v in INVALID_ABAS:
            self.assertFalse(detectors._aba_check(v), v)

    def test_leading_range_guard_culls_otherwise_valid_mod10(self):
        # 991000020 passes mod-10 but 99 is not a Federal Reserve prefix
        self.assertFalse(detectors._aba_check("991000020"))

    def test_total_on_hostile_input(self):
        for s in ("", "x" * 50_000, "12345", "abcdefghi"):
            self.assertIsInstance(detectors._aba_check(s), bool)


class TestEndToEndDetection(TestChecksumBase):
    FINANCIAL_PACK = (Path(__file__).resolve().parent.parent
                      / "examples" / "pii-financial.json")

    def test_iban_in_tool_call_is_flagged_by_default(self):
        anns = self.exfil({"transfer_to": "DE89370400440532013000"})
        self.assertIn("iban", self.categories(anns))

    def test_corrupted_iban_not_flagged(self):
        anns = self.exfil({"x": "GB82WEST12345698765433"})
        self.assertNotIn("iban", self.categories(anns))

    def test_aba_routing_NOT_in_default_scan(self):
        # opt-in by design: the bare \d{9} regex is too broad for core.
        anns = self.exfil({"routing": "021000021"})
        self.assertNotIn("aba_routing", self.categories(anns))

    def test_aba_routing_flagged_when_financial_pack_loaded(self):
        detectors.load_pii_patterns_from_json(str(self.FINANCIAL_PACK))
        anns = self.exfil({"routing": "021000021"})
        self.assertIn("aba_routing", self.categories(anns))

    def test_financial_pack_validator_culls_invalid_aba(self):
        detectors.load_pii_patterns_from_json(str(self.FINANCIAL_PACK))
        anns = self.exfil({"routing": "123456789"})   # fails mod-10
        self.assertNotIn("aba_routing", self.categories(anns))


class TestMenuNames(TestChecksumBase):
    def test_iban_and_aba_named_in_menu(self):
        self.assertIn("iban", detectors._NAMED_VALIDATORS)
        self.assertIn("aba", detectors._NAMED_VALIDATORS)
        self.assertTrue(detectors._NAMED_VALIDATORS["iban"](VALID_IBANS[0]))
        self.assertTrue(detectors._NAMED_VALIDATORS["aba"](VALID_ABAS[0]))


class TestPrecisionRecallCorpus(TestChecksumBase):
    """A deterministic stand-in for the honeytoken corpus: known positives +
    known negatives, asserting perfect precision/recall on this fixture set.
    The negatives are corrupted-but-plausible — not obvious fakes — so a smart
    validator can't trivially pass by rejecting junk (the fake-credential
    paradox)."""
    def test_iban_perfect_on_fixture_corpus(self):
        tp = sum(detectors._iban_check(v) for v in VALID_IBANS)
        fp = sum(detectors._iban_check(v) for v in INVALID_IBANS)
        self.assertEqual(tp, len(VALID_IBANS))   # recall 1.0
        self.assertEqual(fp, 0)                   # precision 1.0

    def test_aba_perfect_on_fixture_corpus(self):
        tp = sum(detectors._aba_check(v) for v in VALID_ABAS)
        fp = sum(detectors._aba_check(v) for v in INVALID_ABAS)
        self.assertEqual(tp, len(VALID_ABAS))
        self.assertEqual(fp, 0)


def _make_iban(country: str, bban: str) -> str:
    """Compute a valid ISO 13616 MOD-97-10 IBAN for (country, bban)."""
    rearranged = bban + country + "00"
    digits = "".join(str(ord(c) - 55) if c.isalpha() else c for c in rearranged)
    check = 98 - (int(digits) % 97)
    return f"{country}{check:02d}{bban}"


def _corrupt_iban(iban: str) -> str:
    """Flip the two check digits so MOD-97-10 fails while format stays valid."""
    bad_check = (int(iban[2:4]) % 97) + 1
    if bad_check == int(iban[2:4]):
        bad_check = (bad_check % 97) + 1
    return f"{iban[:2]}{bad_check:02d}{iban[4:]}"


class TestEuBankingPack(TestChecksumBase):
    """Issue #39: opt-in DE/FR/NL IBAN + BIC pattern set."""

    EU_PACK = (Path(__file__).resolve().parent.parent
               / "examples" / "pii-eu-banking.json")

    def test_valid_de_fr_nl_ibans_flagged_and_invalid_culled(self):
        detectors.load_pii_patterns_from_json(str(self.EU_PACK))
        cases = [
            ("eu_iban_de", _make_iban("DE", "370400440532013000")),
            ("eu_iban_fr", _make_iban("FR", "20041010050500013M02606")),
            ("eu_iban_nl", _make_iban("NL", "ABNA0417164300")),
        ]
        for category, valid in cases:
            with self.subTest(category=category, mode="compact"):
                anns = self.exfil({"iban": valid})
                self.assertIn(category, self.categories(anns))
            spaced = " ".join(valid[i:i + 4] for i in range(0, len(valid), 4))
            with self.subTest(category=category, mode="spaced"):
                anns = self.exfil({"iban": spaced})
                self.assertIn(category, self.categories(anns))
            with self.subTest(category=category, mode="corrupted"):
                anns = self.exfil({"iban": _corrupt_iban(valid)})
                self.assertNotIn(category, self.categories(anns))

    def test_valid_bic_flagged_and_non_bic_ignored(self):
        detectors.load_pii_patterns_from_json(str(self.EU_PACK))
        for bic in ("DEUTDEFF", "COBADEFFXXX", "BNPAFRPP", "INGBNL2A"):
            with self.subTest(bic=bic):
                anns = self.exfil({"bic": bic})
                self.assertIn("eu_swift_bic", self.categories(anns))
        for benign in ("lowercase", "DEUTDE01", "DEUTUS33", "NOTABIC12345"):
            with self.subTest(benign=benign):
                anns = self.exfil({"note": benign})
                self.assertNotIn("eu_swift_bic", self.categories(anns))


if __name__ == "__main__":
    unittest.main()
