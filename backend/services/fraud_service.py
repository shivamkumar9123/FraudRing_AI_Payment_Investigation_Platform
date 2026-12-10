"""
Transaction-level Machine Learning & Deep Learning Inference Service.

Supports 5 trained models on creditcard.csv:
1. Logistic Regression (baseline linear classifier)
2. Random Forest (ensemble classifier)
3. XGBoost (gradient boosted trees)
4. Isolation Forest (unsupervised anomaly detector)
5. PyTorch Deep Autoencoder (reconstruction MSE anomaly detector)
"""
import os
os.environ.setdefault("OMP_NUM_THREADS", "1")
os.environ.setdefault("OPENBLAS_NUM_THREADS", "1")
os.environ.setdefault("MKL_NUM_THREADS", "1")

# Import xgboost before torch on macOS ARM64 to prevent OpenMP runtime collision
import xgboost as _xgb  # noqa: F401
import json
import math
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

import joblib
import numpy as np
import pandas as pd
import torch

torch.set_num_threads(1)

from backend.ml_models.architectures import TransactionAutoencoder

PROJECT_ROOT = Path(__file__).resolve().parents[2]
MODELS_DIR = PROJECT_ROOT / "models"
MODEL_PATH = MODELS_DIR / "fraud_model.joblib"
RF_MODEL_PATH = MODELS_DIR / "random_forest_model.joblib"
XGB_MODEL_PATH = MODELS_DIR / "xgboost_model.joblib"
IF_MODEL_PATH = MODELS_DIR / "isolation_forest_model.joblib"
AE_MODEL_PATH = MODELS_DIR / "autoencoder_model.pt"
BENCHMARK_PATH = MODELS_DIR / "creditcard_benchmark.json"

if not MODEL_PATH.exists():
    raise FileNotFoundError(f"Model file not found: {MODEL_PATH}")

_saved = joblib.load(MODEL_PATH)

if isinstance(_saved, dict):
    model = _saved["model"]
    FEATURES = list(_saved.get("features") or getattr(model, "feature_names_in_", []))
    DEFAULT_THRESHOLD = float(_saved.get("threshold", 0.5))
else:
    model = _saved
    FEATURES = list(getattr(model, "feature_names_in_", []))
    DEFAULT_THRESHOLD = 0.5

if not FEATURES:
    raise RuntimeError(
        "Feature names not found. Save them with the model, e.g. "
        "joblib.dump({'model': model, 'features': list(X.columns), 'threshold': 0.5}, path)"
    )

# Lazy-loaded registry for additional ML & DL models
_extra_models_cache: Dict[str, Any] = {}


def _load_joblib_bundle(key: str, path: Path) -> Optional[Dict[str, Any]]:
    if key in _extra_models_cache:
        return _extra_models_cache[key]
    if not path.exists():
        return None
    bundle = joblib.load(path)
    # Force single-thread inference so scikit-learn/XGBoost never clash with PyTorch OpenMP pool
    pipe = bundle.get("model")
    if hasattr(pipe, "named_steps"):
        for step in pipe.named_steps.values():
            if hasattr(step, "n_jobs"):
                step.n_jobs = 1
    _extra_models_cache[key] = bundle
    return bundle


def _load_autoencoder_bundle() -> Optional[Dict[str, Any]]:
    if "autoencoder" in _extra_models_cache:
        return _extra_models_cache["autoencoder"]
    if not AE_MODEL_PATH.exists():
        return None
    ckpt = torch.load(AE_MODEL_PATH, map_location="cpu", weights_only=False)
    ae_model = TransactionAutoencoder(
        input_dim=int(ckpt["input_dim"]),
        latent_dim=int(ckpt.get("latent_dim", 6)),
    )
    ae_model.load_state_dict(ckpt["state_dict"])
    ae_model.eval()
    bundle = {
        "model": ae_model,
        "features": list(ckpt["features"]),
        "scaler_mean": np.array(ckpt["scaler_mean"], dtype=np.float32),
        "scaler_scale": np.where(np.array(ckpt["scaler_scale"], dtype=np.float32) == 0, 1.0, np.array(ckpt["scaler_scale"], dtype=np.float32)),
        "threshold": float(ckpt["reconstruction_threshold"]),
        "err_scale_max": float(ckpt.get("err_scale_max", ckpt["reconstruction_threshold"] * 2.0)),
    }
    _extra_models_cache["autoencoder"] = bundle
    return bundle


def _validate_and_build_row(transaction: dict, expected_features: List[str]) -> Dict[str, float]:
    missing = [f for f in expected_features if f not in transaction]
    if missing:
        raise ValueError("Missing required features: " + ", ".join(missing))

    try:
        row = {f: float(transaction[f]) for f in expected_features}
    except (TypeError, ValueError) as exc:
        raise ValueError("All features must contain valid numbers.") from exc

    if not all(math.isfinite(v) for v in row.values()):
        raise ValueError("Features must contain finite numbers.")
    return row


def predict_credit_card_fraud(transaction: dict) -> dict:
    """Predict fraud using the trained Logistic Regression baseline model."""
    row = _validate_and_build_row(transaction, FEATURES)
    input_df = pd.DataFrame([row], columns=FEATURES)

    probability = float(model.predict_proba(input_df)[0, 1])
    prediction = int(probability >= DEFAULT_THRESHOLD)

    return {
        "model_type": "Logistic Regression",
        "prediction": "FRAUD" if prediction else "LEGITIMATE",
        "fraud_probability": round(probability, 6),
        "fraud_probability_percent": round(probability * 100, 2),
        "threshold": DEFAULT_THRESHOLD,
        "threshold_percent": round(DEFAULT_THRESHOLD * 100, 2),
    }


def predict_with_model(transaction: dict, model_name: str) -> dict:
    """Predict transaction fraud/anomaly using any of the 5 trained ML & DL models."""
    normalized = model_name.strip().lower()
    t0 = time.perf_counter()

    if normalized in ("logistic_regression", "lr"):
        res = predict_credit_card_fraud(transaction)
        res["model_id"] = "logistic_regression"
        res["latency_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
        return res

    if normalized in ("random_forest", "rf"):
        bundle = _load_joblib_bundle("random_forest", RF_MODEL_PATH)
        if not bundle:
            raise FileNotFoundError("Random Forest model artifact not trained yet.")
        feats = bundle["features"]
        row = _validate_and_build_row(transaction, feats)
        input_df = pd.DataFrame([row], columns=feats)
        prob = float(bundle["model"].predict_proba(input_df)[0, 1])
        thresh = float(bundle.get("threshold", 0.5))
        pred = int(prob >= thresh)
        return {
            "model_id": "random_forest",
            "model_type": "Random Forest",
            "prediction": "FRAUD" if pred else "LEGITIMATE",
            "fraud_probability": round(prob, 6),
            "fraud_probability_percent": round(prob * 100, 2),
            "threshold": thresh,
            "threshold_percent": round(thresh * 100, 2),
            "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }

    if normalized in ("xgboost", "xgb"):
        bundle = _load_joblib_bundle("xgboost", XGB_MODEL_PATH)
        if not bundle:
            raise FileNotFoundError("XGBoost model artifact not trained yet.")
        feats = bundle["features"]
        row = _validate_and_build_row(transaction, feats)
        input_df = pd.DataFrame([row], columns=feats)
        prob = float(bundle["model"].predict_proba(input_df)[0, 1])
        thresh = float(bundle.get("threshold", 0.5))
        pred = int(prob >= thresh)
        return {
            "model_id": "xgboost",
            "model_type": "XGBoost",
            "prediction": "FRAUD" if pred else "LEGITIMATE",
            "fraud_probability": round(prob, 6),
            "fraud_probability_percent": round(prob * 100, 2),
            "threshold": thresh,
            "threshold_percent": round(thresh * 100, 2),
            "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }

    if normalized in ("isolation_forest", "iforest"):
        bundle = _load_joblib_bundle("isolation_forest", IF_MODEL_PATH)
        if not bundle:
            raise FileNotFoundError("Isolation Forest model artifact not trained yet.")
        feats = bundle["features"]
        row = _validate_and_build_row(transaction, feats)
        input_df = pd.DataFrame([row], columns=feats)
        raw_anomaly = float(-bundle["model"].decision_function(input_df)[0])
        is_anomaly = int(bundle["model"].predict(input_df)[0] == -1)
        s_min = float(bundle.get("score_min", -0.25))
        s_max = float(bundle.get("score_max", 0.15))
        norm_score = float(np.clip((raw_anomaly - s_min) / max(s_max - s_min, 1e-6), 0.0, 1.0))
        return {
            "model_id": "isolation_forest",
            "model_type": "Isolation Forest",
            "prediction": "ANOMALY" if is_anomaly else "NORMAL",
            "anomaly_score": round(raw_anomaly, 6),
            "fraud_probability": round(norm_score, 6),
            "fraud_probability_percent": round(norm_score * 100, 2),
            "threshold": 0.0,
            "threshold_percent": 50.0,
            "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }

    if normalized in ("autoencoder", "ae", "pytorch_autoencoder"):
        bundle = _load_autoencoder_bundle()
        if not bundle:
            raise FileNotFoundError("PyTorch Autoencoder artifact not trained yet.")
        feats = bundle["features"]
        row = _validate_and_build_row(transaction, feats)
        vec = np.array([[row[f] for f in feats]], dtype=np.float32)
        vec_scaled = (vec - bundle["scaler_mean"]) / bundle["scaler_scale"]
        tensor_x = torch.tensor(vec_scaled, dtype=torch.float32)
        mse = float(bundle["model"].reconstruction_error(tensor_x)[0].item())
        thresh = bundle["threshold"]
        is_anomaly = int(mse >= thresh)
        norm_score = float(np.clip(mse / max(bundle["err_scale_max"], thresh * 1.5), 0.0, 1.0))
        return {
            "model_id": "autoencoder",
            "model_type": "PyTorch Deep Autoencoder",
            "prediction": "ANOMALY" if is_anomaly else "NORMAL",
            "reconstruction_mse": round(mse, 6),
            "fraud_probability": round(norm_score, 6),
            "fraud_probability_percent": round(norm_score * 100, 2),
            "threshold": round(thresh, 4),
            "threshold_percent": round(float(np.clip(thresh / max(bundle["err_scale_max"], thresh * 1.5), 0.0, 1.0)) * 100, 2),
            "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }

    raise ValueError(
        f"Unknown model '{model_name}'. Supported models: "
        "logistic_regression, random_forest, xgboost, isolation_forest, autoencoder."
    )


def compare_transaction_models(transaction: dict) -> dict:
    """Run all 5 transaction-level ML & DL models on one transaction and summarize consensus."""
    model_ids = [
        "logistic_regression",
        "random_forest",
        "xgboost",
        "isolation_forest",
        "autoencoder",
    ]
    results = []
    flagged_votes = 0

    for mid in model_ids:
        try:
            res = predict_with_model(transaction, mid)
            is_flagged = res["prediction"] in ("FRAUD", "ANOMALY")
            if is_flagged:
                flagged_votes += 1
            res["flagged"] = is_flagged
            results.append(res)
        except FileNotFoundError as exc:
            results.append({"model_id": mid, "error": str(exc), "flagged": False})

    return {
        "models_evaluated": len(results),
        "flagged_votes": flagged_votes,
        "consensus": "HIGH RISK / FRAUD" if flagged_votes >= 3 else ("SUSPICIOUS" if flagged_votes >= 1 else "LEGITIMATE"),
        "results": results,
    }


def get_ml_catalog() -> dict:
    """Return full benchmark metrics, trained status, and sample payloads for all ML/DL models."""
    if BENCHMARK_PATH.exists():
        with open(BENCHMARK_PATH, "r", encoding="utf-8") as f:
            benchmark = json.load(f)
    else:
        benchmark = {"dataset": "creditcard.csv", "models": {}, "features": FEATURES, "samples": {}}

    return {
        "tabular_benchmark": benchmark,
        "available_models": {
            "logistic_regression": MODEL_PATH.exists(),
            "random_forest": RF_MODEL_PATH.exists(),
            "xgboost": XGB_MODEL_PATH.exists(),
            "isolation_forest": IF_MODEL_PATH.exists(),
            "autoencoder": AE_MODEL_PATH.exists(),
        },
    }


def preload_all_models() -> None:
    """Warm up ML and PyTorch models at startup so first UI request returns immediately."""
    _load_joblib_bundle("random_forest", RF_MODEL_PATH)
    _load_joblib_bundle("xgboost", XGB_MODEL_PATH)
    _load_joblib_bundle("isolation_forest", IF_MODEL_PATH)
    _load_autoencoder_bundle()
