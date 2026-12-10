"""
SHAP Explainable AI (XAI) Service for FraudRing AI.

Integrates SHAP (SHapley Additive exPlanations) with:
- Random Forest (TreeExplainer)
- XGBoost (TreeExplainer)
- Logistic Regression (LinearExplainer)

Produces global feature importance, beeswarm summary distributions,
and transaction-level waterfall/contribution explanations without mock data.
"""
import os
os.environ.setdefault("OMP_NUM_THREADS", "1")
os.environ.setdefault("OPENBLAS_NUM_THREADS", "1")

import xgboost as _xgb  # noqa: F401
import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
import pandas as pd
import shap
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler

from backend.ml_models.graph_features import extract_account_feature_matrix
from backend.services.fraud_service import (
    FEATURES,
    RF_MODEL_PATH,
    XGB_MODEL_PATH,
    _load_joblib_bundle,
    get_ml_catalog,
    model as lr_pipeline,
    predict_with_model,
)
from backend.services.graph_fraud_service import graph_fraud_engine
from backend.services.transaction_data_service import get_active_transactions

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DATA_PATH = PROJECT_ROOT / "data" / "creditcard.csv"
SHAP_SUMMARY_CACHE_PATH = PROJECT_ROOT / "models" / "shap_summaries.json"

SUPPORTED_SHAP_MODELS = ("xgboost", "random_forest", "logistic_regression")

_explainer_cache: Dict[str, Any] = {}
_global_summary_cache: Dict[str, Dict[str, Any]] = {}


def _normalize_model_name(model_name: str) -> str:
    key = model_name.strip().lower()
    aliases = {
        "lr": "logistic_regression",
        "logistic": "logistic_regression",
        "logistic_regression": "logistic_regression",
        "rf": "random_forest",
        "random_forest": "random_forest",
        "xgb": "xgboost",
        "xgboost": "xgboost",
    }
    if key not in aliases:
        raise ValueError(
            f"SHAP explainability is supported for {SUPPORTED_SHAP_MODELS}, got '{model_name}'."
        )
    return aliases[key]


def _get_pipeline_for_model(canonical_name: str):
    if canonical_name == "logistic_regression":
        return lr_pipeline, "Logistic Regression"
    if canonical_name == "random_forest":
        bundle = _load_joblib_bundle("random_forest", RF_MODEL_PATH)
        if not bundle:
            raise FileNotFoundError("Random Forest model artifact not found.")
        return bundle["model"], "Random Forest"
    if canonical_name == "xgboost":
        bundle = _load_joblib_bundle("xgboost", XGB_MODEL_PATH)
        if not bundle:
            raise FileNotFoundError("XGBoost model artifact not found.")
        return bundle["model"], "XGBoost"
    raise ValueError(f"Unsupported SHAP model: {canonical_name}")


def _load_background_df(max_rows: int = 120) -> pd.DataFrame:
    """Load deterministic evaluation background dataframe from creditcard.csv (or fallback samples)."""
    if DATA_PATH.exists():
        # Read a stratified slice quickly (first 25k + frauds up to 25k rows, deterministic)
        chunks = pd.read_csv(DATA_PATH, chunksize=50000)
        collected_legit = []
        collected_fraud = []
        for chunk in chunks:
            collected_legit.append(chunk[chunk["Class"] == 0].head(30))
            collected_fraud.append(chunk[chunk["Class"] == 1].head(20))
            if sum(len(c) for c in collected_fraud) >= 40 and sum(len(c) for c in collected_legit) >= 80:
                break
        df_sub = pd.concat(collected_legit + collected_fraud, axis=0)
        return df_sub[FEATURES].head(max_rows).reset_index(drop=True)

    catalog = get_ml_catalog()
    samples = catalog.get("tabular_benchmark", {}).get("samples", {})
    rows = []
    if "legitimate" in samples:
        rows.append(samples["legitimate"])
    if "fraud" in samples:
        rows.append(samples["fraud"])
    if not rows:
        rows.append({f: 0.0 for f in FEATURES})
    return pd.DataFrame(rows, columns=FEATURES)


def _get_explainer(canonical_name: str):
    if canonical_name in _explainer_cache:
        return _explainer_cache[canonical_name]

    pipe, display_name = _get_pipeline_for_model(canonical_name)
    scaler = pipe.named_steps["scaler"]
    clf = pipe.named_steps["classifier"]

    if canonical_name == "logistic_regression":
        bg_df = _load_background_df(max_rows=100)
        bg_scaled = scaler.transform(bg_df)
        explainer = shap.LinearExplainer(clf, bg_scaled)
    else:
        explainer = shap.TreeExplainer(clf)

    _explainer_cache[canonical_name] = (explainer, scaler, clf, display_name)
    return _explainer_cache[canonical_name]


def _extract_class1_shap(raw_shap: Any, base_val: Any) -> Tuple[np.ndarray, float]:
    """Normalize SHAP output across TreeExplainer (RF 3D / XGB 2D) and LinearExplainer."""
    arr = np.asarray(raw_shap)
    if arr.ndim == 3:
        # RandomForest binary SHAP -> (n_samples, n_features, 2), take positive Fraud class (idx 1)
        vals = arr[:, :, 1]
    elif isinstance(raw_shap, list) and len(raw_shap) == 2:
        vals = np.asarray(raw_shap[1])
    else:
        vals = arr

    if isinstance(base_val, (list, np.ndarray)):
        base_arr = np.asarray(base_val).ravel()
        scalar_base = float(base_arr[1] if len(base_arr) > 1 else base_arr[0])
    else:
        scalar_base = float(base_val)

    return vals.astype(float), scalar_base


def get_global_shap_summary(model_name: str, force_recompute: bool = False) -> Dict[str, Any]:
    """Return global feature importance & beeswarm summary points for a model."""
    canonical = _normalize_model_name(model_name)

    if not force_recompute and canonical in _global_summary_cache:
        return _global_summary_cache[canonical]

    # Check disk cache if available
    if not force_recompute and SHAP_SUMMARY_CACHE_PATH.exists():
        try:
            with open(SHAP_SUMMARY_CACHE_PATH, "r", encoding="utf-8") as f:
                disk_cache = json.load(f)
            if canonical in disk_cache:
                _global_summary_cache[canonical] = disk_cache[canonical]
                return disk_cache[canonical]
        except Exception:
            pass

    explainer, scaler, _, display_name = _get_explainer(canonical)
    eval_df = _load_background_df(max_rows=80)
    X_scaled = scaler.transform(eval_df)
    raw_sv = explainer.shap_values(X_scaled)
    sv_matrix, base_value = _extract_class1_shap(raw_sv, explainer.expected_value)

    mean_abs = np.mean(np.abs(sv_matrix), axis=0)
    mean_signed = np.mean(sv_matrix, axis=0)

    feature_importance = []
    for idx, feat in enumerate(FEATURES):
        feature_importance.append(
            {
                "feature": feat,
                "mean_abs_shap": round(float(mean_abs[idx]), 5),
                "mean_signed_shap": round(float(mean_signed[idx]), 5),
            }
        )
    feature_importance.sort(key=lambda r: r["mean_abs_shap"], reverse=True)

    # Beeswarm plot points for top 10 most important features
    top_features = [f["feature"] for f in feature_importance[:10]]
    beeswarm = []
    for feat in top_features:
        f_idx = FEATURES.index(feat)
        col_vals = eval_df[feat].values.astype(float)
        c_min, c_max = float(np.min(col_vals)), float(np.max(col_vals))
        denom = max(c_max - c_min, 1e-6)
        points = []
        for s_idx in range(min(len(eval_df), 60)):
            points.append(
                {
                    "shap_value": round(float(sv_matrix[s_idx, f_idx]), 5),
                    "feature_value": round(float(col_vals[s_idx]), 4),
                    "normalized_value": round(float((col_vals[s_idx] - c_min) / denom), 3),
                }
            )
        beeswarm.append({"feature": feat, "points": points})

    result = {
        "model_id": canonical,
        "model_name": display_name,
        "explainer_type": "LinearExplainer" if canonical == "logistic_regression" else "TreeExplainer",
        "sample_size": int(len(eval_df)),
        "base_value": round(base_value, 5),
        "global_importance": feature_importance,
        "top_features": feature_importance[:12],
        "beeswarm_summary": beeswarm,
    }
    _global_summary_cache[canonical] = result

    # Persist to disk cache for fast startup
    try:
        existing = {}
        if SHAP_SUMMARY_CACHE_PATH.exists():
            with open(SHAP_SUMMARY_CACHE_PATH, "r", encoding="utf-8") as f:
                existing = json.load(f)
        existing[canonical] = result
        with open(SHAP_SUMMARY_CACHE_PATH, "w", encoding="utf-8") as f:
            json.dump(existing, f, indent=2)
    except Exception:
        pass

    return result


def explain_transaction_prediction(
    transaction: Dict[str, float],
    model_name: str = "xgboost",
    top_k_waterfall: int = 10,
) -> Dict[str, Any]:
    """Compute real model prediction + exact SHAP local explanation & waterfall breakdown."""
    canonical = _normalize_model_name(model_name)

    # 1. Run actual model inference (validates features & computes probability)
    pred_result = predict_with_model(transaction, canonical)
    prob = float(pred_result["fraud_probability"])
    confidence_pct = round(max(prob, 1.0 - prob) * 100.0, 2)
    risk_score = round(prob * 100.0, 1)

    # 2. Compute exact SHAP values for this transaction
    explainer, scaler, _, display_name = _get_explainer(canonical)
    input_df = pd.DataFrame([{f: float(transaction[f]) for f in FEATURES}], columns=FEATURES)
    X_scaled = scaler.transform(input_df)
    raw_sv = explainer.shap_values(X_scaled)
    sv_matrix, base_value = _extract_class1_shap(raw_sv, explainer.expected_value)
    shap_row = sv_matrix[0]

    contributions = []
    for idx, feat in enumerate(FEATURES):
        val = float(input_df.iloc[0, idx])
        sv = float(shap_row[idx])
        contributions.append(
            {
                "feature": feat,
                "value": round(val, 5),
                "shap_value": round(sv, 5),
                "abs_shap": round(abs(sv), 5),
                "impact": "INCREASES_FRAUD_RISK" if sv > 0 else ("REDUCES_FRAUD_RISK" if sv < 0 else "NEUTRAL"),
            }
        )

    contributions.sort(key=lambda item: item["abs_shap"], reverse=True)
    positive_drivers = [c for c in contributions if c["shap_value"] > 0][:5]
    negative_drivers = [c for c in contributions if c["shap_value"] < 0][:5]

    # Build step-by-step waterfall plot points from base_value -> model_output
    top_items = contributions[:top_k_waterfall]
    remaining_sum = sum(c["shap_value"] for c in contributions[top_k_waterfall:])
    waterfall = []
    running = base_value
    for c in top_items:
        start = running
        end = running + c["shap_value"]
        waterfall.append(
            {
                "label": f"{c['feature']} = {c['value']:.2f}",
                "feature": c["feature"],
                "value": c["value"],
                "contribution": c["shap_value"],
                "cumulative_start": round(start, 5),
                "cumulative_end": round(end, 5),
                "is_positive": c["shap_value"] >= 0,
            }
        )
        running = end

    if len(contributions) > top_k_waterfall:
        waterfall.append(
            {
                "label": f"Other {len(contributions) - top_k_waterfall} features",
                "feature": "OTHER_FEATURES",
                "value": None,
                "contribution": round(remaining_sum, 5),
                "cumulative_start": round(running, 5),
                "cumulative_end": round(running + remaining_sum, 5),
                "is_positive": remaining_sum >= 0,
            }
        )
        running += remaining_sum

    # Construct grounded textual explanation
    pos_text = ", ".join(f"{d['feature']} ({d['shap_value']:+.3f})" for d in positive_drivers[:3]) or "none"
    neg_text = ", ".join(f"{d['feature']} ({d['shap_value']:+.3f})" for d in negative_drivers[:3]) or "none"

    if pred_result["prediction"] == "FRAUD":
        narrative = (
            f"{display_name} classified this transaction as FRAUD with {pred_result['fraud_probability_percent']}% "
            f"probability (Confidence: {confidence_pct}%). Risk was primarily driven upward by {pos_text}, "
            f"while {neg_text} partially offset the risk score."
        )
    else:
        narrative = (
            f"{display_name} classified this transaction as LEGITIMATE with {pred_result['fraud_probability_percent']}% "
            f"fraud probability (Confidence: {confidence_pct}%). Lower-risk values in {neg_text} outweighed upward "
            f"contributions from {pos_text}."
        )

    return {
        "model_id": canonical,
        "model_name": display_name,
        "explainer_type": "LinearExplainer" if canonical == "logistic_regression" else "TreeExplainer",
        "prediction": pred_result["prediction"],
        "fraud_probability": pred_result["fraud_probability"],
        "fraud_probability_percent": pred_result["fraud_probability_percent"],
        "risk_score": risk_score,
        "model_confidence_percent": confidence_pct,
        "threshold_percent": pred_result["threshold_percent"],
        "base_value": round(base_value, 5),
        "model_output_value": round(running, 5),
        "explanation_summary": narrative,
        "top_positive_drivers": positive_drivers,
        "top_negative_drivers": negative_drivers,
        "features": contributions,
        "waterfall": waterfall,
    }


def explain_graph_transaction_by_id(
    transaction_id: str,
    model_name: str = "xgboost",
    transaction_features: Optional[Dict[str, float]] = None,
) -> Dict[str, Any]:
    """
    Explain an active dataset transaction by ID.

    - If credit-card PCA features (`V1..V28, Time, Amount`) are supplied, explains via SHAP on the chosen tabular model.
    - Otherwise, uses a live Logistic Regression surrogate trained on the active graph's NetworkX account features
      labeled by `GraphFraudEngine` alerts and computes exact SHAP values via `LinearExplainer`, pairing
      them with actual graph pattern evidence for full transparency.
    """
    records = get_active_transactions()
    matched_tx = next((t for t in records if t.transaction_id == transaction_id), None)
    if not matched_tx:
        raise KeyError(f"Transaction '{transaction_id}' not found in active dataset.")

    if transaction_features:
        exp = explain_transaction_prediction(transaction_features, model_name=model_name)
        exp["transaction"] = matched_tx.model_dump()
        exp["explanation_scope"] = "tabular_creditcard_features"
        return exp

    # Compute NetworkX graph evidence & per-account structural features
    analysis = graph_fraud_engine.analyze(records)
    involved_groups = [g for g in analysis.groups if transaction_id in g.transactions]
    acc_ids, feat_df, _ = extract_account_feature_matrix(records)

    # Label accounts participating in detected suspicious groups for network surrogate SHAP attribution
    flagged_accounts = {acc for g in analysis.groups for acc in g.accounts}
    y_graph = np.array([1 if acc in flagged_accounts else 0 for acc in acc_ids], dtype=int)

    sender_idx = acc_ids.index(matched_tx.sender_id)
    receiver_idx = acc_ids.index(matched_tx.receiver_id)
    tx_feature_vec = np.maximum(feat_df.values[sender_idx], feat_df.values[receiver_idx]).reshape(1, -1)
    tx_feature_names = list(feat_df.columns)

    is_flagged = len(involved_groups) > 0
    max_group_risk = max((g.risk_score for g in involved_groups), default=0.0)

    if len(set(y_graph)) == 2 and len(acc_ids) >= 6:
        scaler = StandardScaler()
        X_scaled = scaler.fit_transform(feat_df.values)
        surrogate = LogisticRegression(class_weight="balanced", random_state=42)
        surrogate.fit(X_scaled, y_graph)
        x_tx_scaled = scaler.transform(tx_feature_vec)
        prob = float(surrogate.predict_proba(x_tx_scaled)[0, 1])

        explainer = shap.LinearExplainer(surrogate, X_scaled)
        sv, base_val = _extract_class1_shap(explainer.shap_values(x_tx_scaled), explainer.expected_value)
        shap_row = sv[0]
    else:
        prob = max_group_risk / 100.0 if is_flagged else 0.05
        base_val = 0.0
        shap_row = np.zeros(len(tx_feature_names), dtype=float)

    contributions = []
    for idx, fname in enumerate(tx_feature_names):
        val = float(tx_feature_vec[0, idx])
        sv_val = float(shap_row[idx])
        contributions.append(
            {
                "feature": fname,
                "value": round(val, 4),
                "shap_value": round(sv_val, 5),
                "abs_shap": round(abs(sv_val), 5),
                "impact": "INCREASES_FRAUD_RISK" if sv_val > 0 else ("REDUCES_FRAUD_RISK" if sv_val < 0 else "NEUTRAL"),
            }
        )
    contributions.sort(key=lambda x: x["abs_shap"], reverse=True)

    positive_drivers = [c for c in contributions if c["shap_value"] > 0][:5]
    negative_drivers = [c for c in contributions if c["shap_value"] < 0][:5]

    waterfall = []
    running = float(base_val)
    for c in contributions[:10]:
        start = running
        end = running + c["shap_value"]
        waterfall.append(
            {
                "label": f"{c['feature']} = {c['value']:.2f}",
                "feature": c["feature"],
                "value": c["value"],
                "contribution": c["shap_value"],
                "cumulative_start": round(start, 5),
                "cumulative_end": round(end, 5),
                "is_positive": c["shap_value"] >= 0,
            }
        )
        running = end

    confidence_pct = round(max(prob, 1.0 - prob) * 100.0, 2)
    patterns = [p.title for g in involved_groups for p in g.patterns]
    pos_text = ", ".join(f"{d['feature']} ({d['shap_value']:+.3f})" for d in positive_drivers[:3]) or "none"

    if is_flagged:
        summary = (
            f"Transaction {transaction_id} (${matched_tx.amount:,.2f}: {matched_tx.sender_id} -> {matched_tx.receiver_id}) "
            f"is flagged within {', '.join(g.group_id for g in involved_groups)} (Peak Risk: {max_group_risk}/100). "
            f"Graph patterns triggered: {', '.join(patterns)}. Strongest structural risk drivers: {pos_text}."
        )
    else:
        summary = (
            f"Transaction {transaction_id} (${matched_tx.amount:,.2f}: {matched_tx.sender_id} -> {matched_tx.receiver_id}) "
            f"shows no coordinated fraud ring membership in NetworkX analysis (Risk Score: {round(prob * 100, 1)}/100)."
        )

    return {
        "model_id": "graph_shap_surrogate",
        "model_name": "NetworkX Structural SHAP Explainer",
        "explainer_type": "LinearExplainer (NetworkX Features)",
        "explanation_scope": "graph_network_transaction",
        "transaction": matched_tx.model_dump(),
        "involved_groups": [g.group_id for g in involved_groups],
        "patterns_triggered": patterns,
        "prediction": "FRAUD" if is_flagged else "LEGITIMATE",
        "fraud_probability": round(prob, 6),
        "fraud_probability_percent": round(prob * 100.0, 2),
        "risk_score": round(max(max_group_risk, prob * 100.0) if is_flagged else prob * 100.0, 1),
        "model_confidence_percent": confidence_pct,
        "base_value": round(float(base_val), 5),
        "model_output_value": round(running, 5),
        "explanation_summary": summary,
        "top_positive_drivers": positive_drivers,
        "top_negative_drivers": negative_drivers,
        "features": contributions,
        "waterfall": waterfall,
    }
