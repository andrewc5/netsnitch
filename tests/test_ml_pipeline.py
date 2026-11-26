"""Integration tests for ml_pipeline preprocessing (skipped if polars/sklearn absent)."""

import tempfile
import unittest
from pathlib import Path

try:
    import polars as pl
    from ml_pipeline.preprocess import (
        _clean_single_dataframe,
        generate_synthetic_dataset,
        split_and_save,
    )

    HAS_ML_DEPS = True
except ImportError:
    HAS_ML_DEPS = False

from src.features.schema import FEATURE_NAMES, FEATURE_SPECS


@unittest.skipUnless(HAS_ML_DEPS, "Requires polars and scikit-learn")
class TestPreprocess(unittest.TestCase):
    def test_synthetic_dataset_and_split(self) -> None:
        df = generate_synthetic_dataset(n_samples=600, seed=42)
        self.assertGreater(df.height, 500)
        for col in FEATURE_NAMES:
            self.assertIn(col, df.columns)

        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            counts = split_and_save(df, out_dir, seed=42)
            self.assertEqual(sum(counts.values()), df.height)
            self.assertTrue((out_dir / "train.parquet").exists())
            self.assertTrue((out_dir / "val.parquet").exists())
            self.assertTrue((out_dir / "test.parquet").exists())
            self.assertTrue((out_dir / "metadata.json").exists())

    def test_clean_single_dataframe_handles_cicids_quirks(self) -> None:
        row_valid = {spec.cicids_column: "1000" for spec in FEATURE_SPECS}
        row_valid["Label"] = "Benign"

        row_header = {spec.cicids_column: spec.cicids_column for spec in FEATURE_SPECS}
        row_header["Label"] = "Label"

        row_inf = {spec.cicids_column: "500" for spec in FEATURE_SPECS}
        row_inf["Flow Byts/s"] = "Infinity"
        row_inf["Label"] = "DoS attacks-Hulk"

        raw = pl.DataFrame([row_valid, row_header, row_inf])
        cleaned = _clean_single_dataframe(raw)

        # Only row_valid survives (header artifact and Infinity row dropped)
        self.assertEqual(cleaned.height, 1)
        # 1000 us -> 1.0 ms
        self.assertAlmostEqual(cleaned["flow_duration_ms"][0], 1.0)
        self.assertEqual(cleaned["label"][0], "Benign")


if __name__ == "__main__":
    unittest.main()
