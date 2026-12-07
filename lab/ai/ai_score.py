"""Skor AI Lab Deduxion: model LightGBM EMBER2024 (PE) — kebarangkalian fail program Windows berbahaya.

Model: EMBER2024_PE.model daripada https://huggingface.co/joyce8/EMBER2024-benchmark-models (Apache-2.0).
Ciri fail dikira dengan ember_features.py (salinan thrember). Fail TIDAK PERNAH dijalankan: hanya dibaca sebagai bait.
"""
import hashlib, os, sys

MODEL_SHA256 = "4252027863492ac138785c8c18576f43dad77d00faddc14e8c0072e8db419f99"
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))


class AiScorer:
    def __init__(self, model_path):
        with open(model_path, "rb") as f:
            raw = f.read()
        if hashlib.sha256(raw).hexdigest() != MODEL_SHA256:
            raise ValueError("hash model AI tidak sepadan")
        import lightgbm as lgb  # noqa: PLC0415
        import numpy as np  # noqa: PLC0415
        from ember_features import PEFeatureExtractor  # noqa: PLC0415
        self.np = np
        self.model = lgb.Booster(model_str=raw.decode("utf-8"))
        self.extractor = PEFeatureExtractor()
        if self.model.num_feature() != self.extractor.dim:
            raise ValueError(f"model mengharapkan {self.model.num_feature()} ciri, pengekstrak memberi {self.extractor.dim}")

    def score(self, data):
        """Pulangkan skor 0..1 bagi fail PE, atau None jika bukan fail program Windows."""
        if data[:2] != b"MZ":
            return None
        vec = self.np.array(self.extractor.feature_vector(data), dtype=self.np.float32)
        return float(self.model.predict([vec])[0])


def load(path=None):
    """Muat model daripada EMBER_MODEL. Pulangkan (scorer atau None, nota)."""
    path = path or os.environ.get("EMBER_MODEL", "")
    if not path or not os.path.isfile(path):
        return None, "model AI tiada"
    try:
        return AiScorer(path), None
    except ImportError:
        return None, "pustaka AI tiada"
    except Exception as e:  # noqa: BLE001
        return None, "model AI gagal dimuat: " + type(e).__name__
