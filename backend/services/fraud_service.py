from pathlib import Path
import math

import joblib
import pandas as pd


PROJECT_ROOT = Path(__file__).resolve().parents[2]
MODEL_PATH = PROJECT_ROOT / "models" / "fraud_model.joblib"

if not MODEL_PATH.exists():
    raise FileNotFoundError(f"Model file not found: {MODEL_PATH}")

_saved = joblib.load(MODEL_PATH)

if isinstance(_saved, dict):
    # Saved as {"model": ..., "features": [...], "threshold": ...}
    model = _saved["model"]
    FEATURES = list(_saved.get("features") or getattr(model, "feature_names_in_", []))
    DEFAULT_THRESHOLD = float(_saved.get("threshold", 0.5))
else:
    # Saved as a bare model or Pipeline
    model = _saved
    FEATURES = list(getattr(model, "feature_names_in_", []))
    DEFAULT_THRESHOLD = 0.5

if not FEATURES:
    raise RuntimeError(
        "Feature names not found. Save them with the model, e.g. "
        "joblib.dump({'model': model, 'features': list(X.columns), 'threshold': 0.5}, path)"
    )


def predict_credit_card_fraud(transaction: dict) -> dict:
    """Predict fraud using the trained Logistic Regression model."""

    missing = [f for f in FEATURES if f not in transaction]
    if missing:
        raise ValueError("Missing required features: " + ", ".join(missing))

    try:
        row = {f: float(transaction[f]) for f in FEATURES}
    except (TypeError, ValueError) as exc:
        raise ValueError("All features must contain valid numbers.") from exc

    if not all(math.isfinite(v) for v in row.values()):
        raise ValueError("Features must contain finite numbers.")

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
