"""
Reproducible training and benchmarking pipeline for FraudRing AI tabular ML & PyTorch Autoencoder models.

Trains on data/creditcard.csv using a strict stratified 80/20 train/test split BEFORE fitting scalers/models:
1. Logistic Regression (baseline fraud classification)
2. Random Forest (ensemble tree fraud prediction)
3. XGBoost (gradient-boosted advanced fraud classification)
4. Isolation Forest (unsupervised tree anomaly detection)
5. PyTorch Deep Autoencoder (unsupervised reconstruction-error anomaly detection)
"""
import json
import os
import sys
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
# Import xgboost before torch on macOS ARM64 to avoid OpenMP library initialization conflict
from xgboost import XGBClassifier
import torch
import torch.nn as nn
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from torch.utils.data import DataLoader, TensorDataset

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.ml_models.architectures import TransactionAutoencoder

DATA_PATH = PROJECT_ROOT / "data" / "creditcard.csv"
MODELS_DIR = PROJECT_ROOT / "models"


def _compute_classification_metrics(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    y_score: np.ndarray,
    train_time: float,
    infer_time: float,
) -> dict:
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    return {
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "roc_auc": round(float(roc_auc_score(y_true, y_score)), 4),
        "pr_auc": round(float(average_precision_score(y_true, y_score)), 4),
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        "training_time_sec": round(train_time, 2),
        "test_inference_ms": round(infer_time * 1000.0, 2),
    }


def train_and_evaluate_all() -> dict:
    torch.set_num_threads(1)
    torch.manual_seed(42)
    np.random.seed(42)

    if not DATA_PATH.exists():
        raise FileNotFoundError(f"Training dataset not found at {DATA_PATH}")

    print(f"[1/6] Loading {DATA_PATH}...")
    df = pd.read_csv(DATA_PATH)
    missing_count = int(df.isna().sum().sum())
    if missing_count > 0:
        df = df.dropna()

    X = df.drop(columns=["Class"])
    y = df["Class"].astype(int).values
    features = X.columns.tolist()

    from sklearn.model_selection import train_test_split

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )
    fraud_rate = float(y_train.mean())
    neg_count = int((y_train == 0).sum())
    pos_count = int((y_train == 1).sum())
    scale_pos_weight = float(neg_count / max(pos_count, 1))

    print(
        f"Dataset loaded: {len(df)} rows | Missing cells: {missing_count} | "
        f"Train: {len(X_train)} | Test: {len(X_test)} | Fraud rate: {fraud_rate:.4%}"
    )

    os.makedirs(MODELS_DIR, exist_ok=True)
    benchmark_results = {}

    # 1. Logistic Regression (Baseline)
    print("\n[2/6] Training Logistic Regression (Baseline)...")
    t0 = time.time()
    lr_pipeline = Pipeline([
        ("scaler", StandardScaler()),
        (
            "classifier",
            LogisticRegression(max_iter=1000, class_weight="balanced", random_state=42),
        ),
    ])
    lr_pipeline.fit(X_train, y_train)
    lr_train_t = time.time() - t0

    t_inf = time.time()
    lr_probs = lr_pipeline.predict_proba(X_test)[:, 1]
    lr_preds = (lr_probs >= 0.5).astype(int)
    lr_inf_t = time.time() - t_inf

    benchmark_results["logistic_regression"] = {
        "name": "Logistic Regression",
        "category": "Supervised ML (Baseline)",
        "metrics": _compute_classification_metrics(y_test, lr_preds, lr_probs, lr_train_t, lr_inf_t),
    }
    joblib.dump(
        {"model": lr_pipeline, "features": features, "target": "Class", "threshold": 0.5},
        MODELS_DIR / "fraud_model.joblib",
    )
    print("  -> Logistic Regression metrics:", benchmark_results["logistic_regression"]["metrics"])

    # 2. Random Forest
    print("\n[3/6] Training Random Forest...")
    t0 = time.time()
    rf_pipeline = Pipeline([
        ("scaler", StandardScaler()),
        (
            "classifier",
            RandomForestClassifier(
                n_estimators=100,
                max_depth=12,
                min_samples_leaf=2,
                class_weight="balanced_subsample",
                n_jobs=-1,
                random_state=42,
            ),
        ),
    ])
    rf_pipeline.fit(X_train, y_train)
    rf_train_t = time.time() - t0

    t_inf = time.time()
    rf_probs = rf_pipeline.predict_proba(X_test)[:, 1]
    rf_preds = (rf_probs >= 0.5).astype(int)
    rf_inf_t = time.time() - t_inf

    benchmark_results["random_forest"] = {
        "name": "Random Forest",
        "category": "Supervised ML (Ensemble)",
        "metrics": _compute_classification_metrics(y_test, rf_preds, rf_probs, rf_train_t, rf_inf_t),
    }
    joblib.dump(
        {"model": rf_pipeline, "features": features, "target": "Class", "threshold": 0.5},
        MODELS_DIR / "random_forest_model.joblib",
    )
    print("  -> Random Forest metrics:", benchmark_results["random_forest"]["metrics"])

    # 3. XGBoost
    print("\n[4/6] Training XGBoost...")
    t0 = time.time()
    xgb_pipeline = Pipeline([
        ("scaler", StandardScaler()),
        (
            "classifier",
            XGBClassifier(
                n_estimators=160,
                max_depth=5,
                learning_rate=0.1,
                subsample=0.85,
                colsample_bytree=0.85,
                scale_pos_weight=scale_pos_weight,
                tree_method="hist",
                eval_metric="aucpr",
                n_jobs=-1,
                random_state=42,
            ),
        ),
    ])
    xgb_pipeline.fit(X_train, y_train)
    xgb_train_t = time.time() - t0

    t_inf = time.time()
    xgb_probs = xgb_pipeline.predict_proba(X_test)[:, 1]
    xgb_preds = (xgb_probs >= 0.5).astype(int)
    xgb_inf_t = time.time() - t_inf

    benchmark_results["xgboost"] = {
        "name": "XGBoost",
        "category": "Supervised ML (Gradient Boosting)",
        "metrics": _compute_classification_metrics(y_test, xgb_preds, xgb_probs, xgb_train_t, xgb_inf_t),
    }
    joblib.dump(
        {"model": xgb_pipeline, "features": features, "target": "Class", "threshold": 0.5},
        MODELS_DIR / "xgboost_model.joblib",
    )
    print("  -> XGBoost metrics:", benchmark_results["xgboost"]["metrics"])

    # 4. Isolation Forest (Unsupervised Anomaly Detection — fit without labels)
    print("\n[5/6] Training Isolation Forest (Unsupervised)...")
    t0 = time.time()
    if_pipeline = Pipeline([
        ("scaler", StandardScaler()),
        (
            "detector",
            IsolationForest(
                n_estimators=150,
                max_samples=min(20000, len(X_train)),
                contamination=max(0.002, min(0.05, fraud_rate * 2.0)),
                n_jobs=1,
                random_state=42,
            ),
        ),
    ])
    if_pipeline.fit(X_train)
    if_train_t = time.time() - t0

    t_inf = time.time()
    # decision_function: negative values = anomalies; negate so higher = more anomalous
    if_raw_scores = -if_pipeline.decision_function(X_test)
    if_preds = (if_pipeline.predict(X_test) == -1).astype(int)
    if_inf_t = time.time() - t_inf

    # Store train anomaly score range for bounded 0-1 normalization at inference
    train_scores = -if_pipeline.decision_function(X_train.iloc[:20000])
    score_min = float(np.percentile(train_scores, 1))
    score_max = float(np.percentile(train_scores, 99.9))

    benchmark_results["isolation_forest"] = {
        "name": "Isolation Forest",
        "category": "Unsupervised ML (Anomaly Detection)",
        "metrics": _compute_classification_metrics(y_test, if_preds, if_raw_scores, if_train_t, if_inf_t),
    }
    joblib.dump(
        {
            "model": if_pipeline,
            "features": features,
            "score_min": score_min,
            "score_max": score_max,
            "threshold": 0.0,
        },
        MODELS_DIR / "isolation_forest_model.joblib",
    )
    print("  -> Isolation Forest metrics:", benchmark_results["isolation_forest"]["metrics"])

    # 5. PyTorch Deep Autoencoder (Trained strictly on Legitimate train transactions)
    print("\n[6/6] Training PyTorch Deep Autoencoder...")
    t0 = time.time()
    ae_scaler = StandardScaler()
    X_train_scaled = ae_scaler.fit_transform(X_train)
    X_test_scaled = ae_scaler.transform(X_test)

    X_train_normal = X_train_scaled[y_train == 0]
    train_tensor = torch.tensor(X_train_normal, dtype=torch.float32)

    autoencoder = TransactionAutoencoder(input_dim=len(features), latent_dim=6)
    optimizer = torch.optim.Adam(autoencoder.parameters(), lr=2e-3, weight_decay=1e-5)
    criterion = nn.MSELoss()

    epochs = 12
    batch_size = 4096
    n_normal = train_tensor.size(0)
    loss_history = []
    autoencoder.train()
    for epoch in range(epochs):
        perm = torch.randperm(n_normal)
        epoch_loss = 0.0
        batches = 0
        for start in range(0, n_normal, batch_size):
            batch_x = train_tensor[perm[start : start + batch_size]]
            if batch_x.size(0) < 2:
                continue
            optimizer.zero_grad()
            recon = autoencoder(batch_x)
            loss = criterion(recon, batch_x)
            loss.backward()
            optimizer.step()
            epoch_loss += float(loss.item())
            batches += 1
        avg_loss = epoch_loss / max(batches, 1)
        loss_history.append(round(avg_loss, 5))
    ae_train_t = time.time() - t0

    # Calibrate reconstruction threshold at 99th percentile on normal training samples
    autoencoder.eval()
    with torch.no_grad():
        normal_sample_err = autoencoder.reconstruction_error(train_tensor[:30000]).numpy()
    recon_threshold = float(np.percentile(normal_sample_err, 99.0))
    err_scale_max = float(np.percentile(normal_sample_err, 99.9))

    t_inf = time.time()
    test_tensor = torch.tensor(X_test_scaled, dtype=torch.float32)
    test_errors = autoencoder.reconstruction_error(test_tensor).numpy()
    ae_preds = (test_errors >= recon_threshold).astype(int)
    ae_inf_t = time.time() - t_inf

    benchmark_results["autoencoder"] = {
        "name": "PyTorch Deep Autoencoder",
        "category": "Deep Learning (Reconstruction Anomaly Detection)",
        "metrics": _compute_classification_metrics(y_test, ae_preds, test_errors, ae_train_t, ae_inf_t),
        "epochs": epochs,
        "final_train_mse": loss_history[-1],
        "loss_history": loss_history,
        "reconstruction_threshold": round(recon_threshold, 4),
    }

    torch.save(
        {
            "state_dict": autoencoder.state_dict(),
            "input_dim": len(features),
            "latent_dim": 6,
            "features": features,
            "scaler_mean": ae_scaler.mean_.tolist(),
            "scaler_scale": ae_scaler.scale_.tolist(),
            "reconstruction_threshold": recon_threshold,
            "err_scale_max": err_scale_max,
            "loss_history": loss_history,
        },
        MODELS_DIR / "autoencoder_model.pt",
    )
    print("  -> PyTorch Autoencoder metrics:", benchmark_results["autoencoder"]["metrics"])

    # Pick one anonymized test legitimate row and one test fraud row for UI demo testing
    legit_idx = int(np.where(y_test == 0)[0][0])
    fraud_idx = int(np.where(y_test == 1)[0][0])
    legit_sample = {col: round(float(X_test.iloc[legit_idx][col]), 6) for col in features}
    fraud_sample = {col: round(float(X_test.iloc[fraud_idx][col]), 6) for col in features}

    summary_payload = {
        "dataset": "creditcard.csv",
        "total_rows": int(len(df)),
        "train_rows": int(len(X_train)),
        "test_rows": int(len(X_test)),
        "missing_values": missing_count,
        "test_fraud_count": int(y_test.sum()),
        "features": features,
        "models": benchmark_results,
        "samples": {
            "legitimate": legit_sample,
            "fraud": fraud_sample,
        },
    }

    with open(MODELS_DIR / "creditcard_benchmark.json", "w", encoding="utf-8") as f:
        json.dump(summary_payload, f, indent=2)

    print(f"\nSaved all 5 models & benchmark report to {MODELS_DIR}")
    return summary_payload


if __name__ == "__main__":
    train_and_evaluate_all()
