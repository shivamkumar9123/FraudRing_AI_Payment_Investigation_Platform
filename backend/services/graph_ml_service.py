"""
Graph Machine Learning & Deep Learning Service for FraudRing AI:
- K-Means: Customer segmentation with automatic silhouette optimization & PCA 2D projection
- DBSCAN: Density-based suspicious group & outlier discovery
- Isolation Forest: Account-level behavioral anomaly detection
- PyTorch Geometric GNN (FraudRingGNN): GraphSAGE node-level coordinated fraud risk scoring
"""
import os
os.environ.setdefault("OMP_NUM_THREADS", "1")
os.environ.setdefault("OPENBLAS_NUM_THREADS", "1")

from pathlib import Path
from typing import Any, Dict, List, Optional

import numpy as np
import torch

torch.set_num_threads(1)
from sklearn.cluster import DBSCAN, KMeans
from sklearn.decomposition import PCA
from sklearn.ensemble import IsolationForest
from sklearn.metrics import silhouette_score
from sklearn.preprocessing import StandardScaler

from backend.ml_models.architectures import FraudRingGNN
from backend.ml_models.graph_features import (
    ACCOUNT_FEATURE_NAMES,
    build_pyg_graph_data,
    extract_account_feature_matrix,
)
from backend.schemas.transaction import TransactionRecord

PROJECT_ROOT = Path(__file__).resolve().parents[2]
GNN_MODEL_PATH = PROJECT_ROOT / "models" / "gnn_model.pt"

_gnn_cache: Optional[Dict[str, Any]] = None


def _load_gnn_bundle() -> Optional[Dict[str, Any]]:
    global _gnn_cache
    if _gnn_cache is not None:
        return _gnn_cache
    if not GNN_MODEL_PATH.exists():
        return None

    checkpoint = torch.load(GNN_MODEL_PATH, map_location="cpu", weights_only=False)
    model = FraudRingGNN(
        in_channels=int(checkpoint["in_channels"]),
        hidden_channels=int(checkpoint.get("hidden_channels", 32)),
        dropout=0.0,
    )
    model.load_state_dict(checkpoint["state_dict"])
    model.eval()

    _gnn_cache = {
        "model": model,
        "scaler_mean": np.array(checkpoint["scaler_mean"], dtype=np.float32),
        "scaler_scale": np.array(checkpoint["scaler_scale"], dtype=np.float32),
        "threshold": float(checkpoint.get("threshold", 0.5)),
        "dataset_note": checkpoint.get("dataset_note", ""),
        "metrics": checkpoint.get("metrics", {}),
        "loss_history": checkpoint.get("loss_history", []),
    }
    return _gnn_cache


def get_gnn_metadata() -> Dict[str, Any]:
    bundle = _load_gnn_bundle()
    if not bundle:
        return {"available": False}
    return {
        "available": True,
        "name": "FraudRingGNN (PyTorch Geometric GraphSAGE)",
        "category": "Deep Learning / Graph Neural Network",
        "features": ACCOUNT_FEATURE_NAMES,
        "dataset_note": bundle["dataset_note"],
        "metrics": bundle["metrics"],
        "loss_history": bundle["loss_history"],
    }


def _describe_kmeans_segment(centroid_df_row: Dict[str, float]) -> str:
    rapid = centroid_df_row["rapid_activity_score"]
    passthrough = centroid_df_row["passthrough_ratio"]
    in_deg = centroid_df_row["in_degree"]
    out_deg = centroid_df_row["out_degree"]

    if rapid >= 0.15 and passthrough >= 0.45:
        return "High-Velocity Passthrough / Potential Layering Mules"
    if in_deg >= 3.0 and out_deg <= 1.5 and rapid >= 0.08:
        return "Concentrated Fan-In Collectors"
    if in_deg >= 3.0 and rapid < 0.08:
        return "Distributed Merchants / High-Volume Receivers"
    if rapid >= 0.15:
        return "Rapid-Burst Active Accounts"
    return "Standard Retail / Peer Accounts"


def run_graph_ml_analytics(
    transactions: List[TransactionRecord],
    k_clusters: Optional[int] = None,
    dbscan_eps: float = 1.6,
    dbscan_min_samples: int = 3,
) -> Dict[str, Any]:
    """Execute K-Means, DBSCAN, Account Isolation Forest, and PyG GNN on active transaction network."""
    if not transactions:
        return {
            "accounts_count": 0,
            "pca_variance_explained": [0.0, 0.0],
            "kmeans": {"optimal_k": 0, "silhouette_score": None, "silhouette_curve": [], "segments": []},
            "dbscan": {"eps": dbscan_eps, "min_samples": dbscan_min_samples, "clusters_found": 0, "noise_outliers_count": 0, "silhouette_score": None, "clusters": []},
            "gnn": {"available": bool(_load_gnn_bundle()), "flagged_accounts_count": 0},
            "accounts": [],
        }

    account_ids, feat_df, G = extract_account_feature_matrix(transactions)
    n_accounts = len(account_ids)

    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(feat_df.values)

    # 2D PCA projection for scatter plot visualization
    if n_accounts >= 2 and X_scaled.shape[1] >= 2:
        pca = PCA(n_components=2, random_state=42)
        coords_2d = pca.fit_transform(X_scaled)
        var_explained = [round(float(v), 4) for v in pca.explained_variance_ratio_]
    else:
        coords_2d = np.zeros((n_accounts, 2), dtype=float)
        var_explained = [0.0, 0.0]

    # 1. K-Means Customer Segmentation
    silhouette_curve: List[Dict[str, Any]] = []
    if n_accounts >= 3:
        max_k = min(6, n_accounts - 1)
        best_k = 2
        best_sil = -1.0
        for candidate_k in range(2, max_k + 1):
            km_cand = KMeans(n_clusters=candidate_k, n_init=10, random_state=42)
            cand_labels = km_cand.fit_predict(X_scaled)
            if len(set(cand_labels)) > 1:
                sil = float(silhouette_score(X_scaled, cand_labels))
                silhouette_curve.append({"k": candidate_k, "silhouette": round(sil, 4)})
                if sil > best_sil:
                    best_sil = sil
                    best_k = candidate_k

        chosen_k = max(2, min(k_clusters, max_k)) if k_clusters is not None else best_k
        km_final = KMeans(n_clusters=chosen_k, n_init=10, random_state=42)
        km_labels = km_final.fit_predict(X_scaled)
        km_sil = round(float(silhouette_score(X_scaled, km_labels)), 4) if len(set(km_labels)) > 1 else None
    else:
        chosen_k = 1
        km_labels = np.zeros(n_accounts, dtype=int)
        km_sil = None

    segment_profiles: List[Dict[str, Any]] = []
    for seg_id in sorted(set(int(x) for x in km_labels)):
        mask = km_labels == seg_id
        sub_df = feat_df.iloc[mask]
        centroid_mean = sub_df.mean().to_dict()
        seg_accounts = [account_ids[i] for i in range(n_accounts) if mask[i]]
        segment_profiles.append(
            {
                "segment_id": seg_id,
                "label": _describe_kmeans_segment(centroid_mean),
                "account_count": int(mask.sum()),
                "avg_in_degree": round(float(centroid_mean["in_degree"]), 2),
                "avg_out_degree": round(float(centroid_mean["out_degree"]), 2),
                "avg_rapid_score": round(float(centroid_mean["rapid_activity_score"]), 3),
                "avg_passthrough": round(float(centroid_mean["passthrough_ratio"]), 3),
                "sample_accounts": seg_accounts[:5],
            }
        )

    # 2. DBSCAN Suspicious Group Discovery
    if n_accounts >= 2:
        db = DBSCAN(eps=float(dbscan_eps), min_samples=int(dbscan_min_samples))
        db_labels = db.fit_predict(X_scaled)
    else:
        db_labels = np.array([-1] * n_accounts, dtype=int)

    unique_db = set(int(x) for x in db_labels)
    non_noise_clusters = [c for c in unique_db if c != -1]
    if len(unique_db) >= 2 and len(unique_db) < n_accounts:
        db_sil = round(float(silhouette_score(X_scaled, db_labels)), 4)
    else:
        db_sil = None

    dbscan_clusters: List[Dict[str, Any]] = []
    for cid in sorted(unique_db):
        mask = db_labels == cid
        sub_df = feat_df.iloc[mask]
        mean_stats = sub_df.mean().to_dict()
        is_noise = cid == -1
        is_suspicious_cluster = bool(
            is_noise
            or mean_stats["rapid_activity_score"] >= 0.12
            or mean_stats["passthrough_ratio"] >= 0.45
        )
        c_accounts = [account_ids[i] for i in range(n_accounts) if mask[i]]
        dbscan_clusters.append(
            {
                "cluster_id": cid,
                "cluster_name": "Density Outliers (Anomalous Accounts)" if is_noise else f"Dense Group #{cid}",
                "is_outlier_group": is_noise,
                "is_suspicious": is_suspicious_cluster,
                "account_count": int(mask.sum()),
                "avg_rapid_score": round(float(mean_stats["rapid_activity_score"]), 3),
                "avg_passthrough": round(float(mean_stats["passthrough_ratio"]), 3),
                "accounts": c_accounts,
            }
        )

    # 3. Account-level Isolation Forest (unsupervised anomaly score)
    if n_accounts >= 4:
        acc_if = IsolationForest(n_estimators=100, contamination=0.2, random_state=42)
        acc_if.fit(X_scaled)
        acc_if_scores = -acc_if.decision_function(X_scaled)
        acc_if_flags = acc_if.predict(X_scaled) == -1
    else:
        acc_if_scores = np.zeros(n_accounts, dtype=float)
        acc_if_flags = np.zeros(n_accounts, dtype=bool)

    # 4. PyTorch Geometric GraphSAGE (FraudRingGNN) Node Risk Scoring
    gnn_bundle = _load_gnn_bundle()
    gnn_probs = np.zeros(n_accounts, dtype=float)
    gnn_flags = np.zeros(n_accounts, dtype=bool)
    gnn_available = gnn_bundle is not None

    if gnn_bundle is not None:
        mean_arr = gnn_bundle["scaler_mean"]
        scale_arr = np.where(gnn_bundle["scaler_scale"] == 0, 1.0, gnn_bundle["scaler_scale"])
        X_gnn_scaled = (feat_df.values - mean_arr) / scale_arr
        pyg_data = build_pyg_graph_data(account_ids, X_gnn_scaled, G)
        with torch.no_grad():
            logits = gnn_bundle["model"](pyg_data.x, pyg_data.edge_index)
            probs = torch.sigmoid(logits).numpy()
        gnn_probs = probs
        gnn_flags = probs >= gnn_bundle["threshold"]

    # Assemble per-account enriched view
    accounts_out: List[Dict[str, Any]] = []
    seg_label_map = {s["segment_id"]: s["label"] for s in segment_profiles}

    for i, acc in enumerate(account_ids):
        row = feat_df.iloc[i]
        km_seg = int(km_labels[i])
        db_cid = int(db_labels[i])
        accounts_out.append(
            {
                "account_id": acc,
                "pca_x": round(float(coords_2d[i, 0]), 4),
                "pca_y": round(float(coords_2d[i, 1]), 4),
                "kmeans_segment": km_seg,
                "kmeans_label": seg_label_map.get(km_seg, "Segment"),
                "dbscan_cluster": db_cid,
                "dbscan_outlier": bool(db_cid == -1),
                "isolation_anomaly_score": round(float(acc_if_scores[i]), 4),
                "isolation_flagged": bool(acc_if_flags[i]),
                "gnn_fraud_probability": round(float(gnn_probs[i]), 4) if gnn_available else None,
                "gnn_fraud_percent": round(float(gnn_probs[i] * 100.0), 1) if gnn_available else None,
                "gnn_flagged": bool(gnn_flags[i]) if gnn_available else False,
                "in_degree": int(row["in_degree"]),
                "out_degree": int(row["out_degree"]),
                "total_tx_count": int(row["total_tx_count"]),
                "passthrough_ratio": round(float(row["passthrough_ratio"]), 3),
                "rapid_activity_score": round(float(row["rapid_activity_score"]), 3),
                "pagerank": round(float(row["pagerank"]), 4),
            }
        )

    # Sort highest GNN risk first (or isolation score)
    accounts_out.sort(
        key=lambda a: (a["gnn_fraud_probability"] if a["gnn_fraud_probability"] is not None else a["isolation_anomaly_score"]),
        reverse=True,
    )

    return {
        "accounts_count": n_accounts,
        "pca_variance_explained": var_explained,
        "kmeans": {
            "optimal_k": chosen_k,
            "silhouette_score": km_sil,
            "silhouette_curve": silhouette_curve,
            "segments": segment_profiles,
        },
        "dbscan": {
            "eps": float(dbscan_eps),
            "min_samples": int(dbscan_min_samples),
            "clusters_found": len(non_noise_clusters),
            "noise_outliers_count": int((db_labels == -1).sum()),
            "silhouette_score": db_sil,
            "clusters": dbscan_clusters,
        },
        "gnn": {
            "available": gnn_available,
            "flagged_accounts_count": int(gnn_flags.sum()) if gnn_available else 0,
            "dataset_note": gnn_bundle["dataset_note"] if gnn_bundle else "",
            "test_metrics": gnn_bundle["metrics"] if gnn_bundle else {},
        },
        "accounts": accounts_out,
    }
