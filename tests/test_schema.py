"""Unit tests for canonical feature schema and label mapping."""

import unittest

from src.features.schema import (
    CLASS_NAMES,
    FEATURE_NAMES,
    FEATURE_SPECS,
    ID_TO_LABEL,
    LABEL_TO_ID,
    NUM_FEATURES,
    map_cicids_label,
)


class TestFeatureSchema(unittest.TestCase):
    def test_feature_count_and_uniqueness(self) -> None:
        self.assertEqual(NUM_FEATURES, 20)
        self.assertEqual(len(FEATURE_NAMES), 20)
        self.assertEqual(len(set(FEATURE_NAMES)), 20)
        cic_cols = [s.cicids_column for s in FEATURE_SPECS]
        self.assertEqual(len(set(cic_cols)), 20)

    def test_duration_and_iat_units_are_ms(self) -> None:
        ms_features = {
            "flow_duration_ms",
            "flow_iat_mean_ms",
            "flow_iat_std_ms",
            "flow_iat_max_ms",
        }
        for spec in FEATURE_SPECS:
            if spec.name in ms_features:
                self.assertAlmostEqual(spec.scale_to_canonical, 1e-3)
            else:
                self.assertAlmostEqual(spec.scale_to_canonical, 1.0)

    def test_label_bijection(self) -> None:
        self.assertEqual(LABEL_TO_ID["Benign"], 0)
        for idx, name in enumerate(CLASS_NAMES):
            self.assertEqual(LABEL_TO_ID[name], idx)
            self.assertEqual(ID_TO_LABEL[idx], name)

    def test_cicids_label_mapping(self) -> None:
        self.assertEqual(map_cicids_label("Benign"), "Benign")
        self.assertEqual(map_cicids_label(" BENIGN "), "Benign")
        self.assertEqual(map_cicids_label("DDoS attacks-LOIC-HTTP"), "DoS_DDoS")
        self.assertEqual(map_cicids_label("DoS attacks-Hulk"), "DoS_DDoS")
        self.assertEqual(map_cicids_label("SSH-Bruteforce"), "BruteForce")
        self.assertEqual(map_cicids_label("Infilteration"), "PortScan_Infiltration")
        self.assertEqual(map_cicids_label("SQL Injection"), "WebAttack")
        self.assertEqual(map_cicids_label("Bot"), "Bot")
        # Repeated CSV header artifact should return None
        self.assertIsNone(map_cicids_label("Label"))
        self.assertIsNone(map_cicids_label("UnknownCategory"))


if __name__ == "__main__":
    unittest.main()
