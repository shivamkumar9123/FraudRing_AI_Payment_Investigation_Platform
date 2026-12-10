"""
Trainable PyTorch Geometric Graph Neural Network (FraudRingGNN) training pipeline.

Generates a deterministic, strictly split synthetic payment network corpus
(90 training graphs / 30 unseen held-out test graphs) containing:
- Circular money laundering loops
- Smurfing collector funnels + offshore dispersion
- Multi-hop layering corridors
- High-frequency ping-pong account pairs
- Legitimate high-volume e-commerce merchants & normal peer-to-peer payments

Note: Trained strictly on simulated synthetic network graphs (not real customer data).
"""
import json
import os
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Dict, List, Tuple

import numpy as np
import torch
import torch.nn as nn
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.preprocessing import StandardScaler
from torch_geometric.data import Data

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.ml_models.architectures import FraudRingGNN
from backend.ml_models.graph_features import (
    ACCOUNT_FEATURE_NAMES,
    build_pyg_graph_data,
    extract_account_feature_matrix,
)
from backend.schemas.transaction import TransactionRecord

MODELS_DIR = PROJECT_ROOT / "models"


def generate_synthetic_network(
    seed: int,
) -> Tuple[List[TransactionRecord], Dict[str, int]]:
    """Generate one synthetic financial transfer graph with ground-truth suspicious account labels."""
    rng = np.random.default_rng(seed)
    txs: List[TransactionRecord] = []
    labels: Dict[str, int] = {}
    base_time = datetime(2026, 11, 1, 8, 0, 0, tzinfo=timezone.utc)
    tx_counter = 0

    def next_tx_id(prefix: str) -> str:
        nonlocal tx_counter
        tx_counter += 1
        return f"{prefix}_{seed}_{tx_counter:03d}"

    # 1. Circular laundering loop (3 to 5 accounts) - overlapping amounts $400-$9500
    if rng.random() < 0.75:
        ring_len = int(rng.integers(3, 6))
        ring_accs = [f"RING_{seed}_{i}" for i in range(ring_len)]
        amt = float(rng.uniform(400, 9500))
        t_cur = base_time + timedelta(minutes=int(rng.integers(0, 60)))
        for i in range(ring_len):
            u = ring_accs[i]
            v = ring_accs[(i + 1) % ring_len]
            labels[u] = 1
            labels[v] = 1
            txs.append(
                TransactionRecord(
                    transaction_id=next_tx_id("CYC"),
                    sender_id=u,
                    receiver_id=v,
                    amount=round(amt * (1.0 - 0.015 * i), 2),
                    timestamp=t_cur.isoformat(),
                )
            )
            t_cur += timedelta(minutes=int(rng.integers(2, 10)))

    # 2. Smurfing funnel (3 to 6 senders -> collector -> optional offshore cashout)
    if rng.random() < 0.75:
        n_mules = int(rng.integers(3, 7))
        collector = f"COLLECTOR_{seed}"
        labels[collector] = 1
        t_cur = base_time + timedelta(minutes=int(rng.integers(70, 150)))
        total_smurf = 0.0
        for m in range(n_mules):
            mule = f"MULE_{seed}_{m}"
            labels[mule] = 1
            amt = round(float(rng.uniform(350, 3200)), 2)
            total_smurf += amt
            txs.append(
                TransactionRecord(
                    transaction_id=next_tx_id("SMF"),
                    sender_id=mule,
                    receiver_id=collector,
                    amount=amt,
                    timestamp=t_cur.isoformat(),
                )
            )
            t_cur += timedelta(minutes=int(rng.integers(2, 8)))
        offshore = f"OFFSHORE_{seed}"
        labels[offshore] = 1
        txs.append(
            TransactionRecord(
                transaction_id=next_tx_id("SMF_OUT"),
                sender_id=collector,
                receiver_id=offshore,
                amount=round(total_smurf * 0.96, 2),
                timestamp=(t_cur + timedelta(minutes=int(rng.integers(3, 12)))).isoformat(),
            )
        )

    # 3. Multi-hop layering chain (4 to 5 accounts)
    if rng.random() < 0.7:
        chain_len = int(rng.integers(4, 6))
        chain_accs = [f"LAYER_{seed}_{i}" for i in range(chain_len)]
        amt = float(rng.uniform(500, 12000))
        t_cur = base_time + timedelta(minutes=int(rng.integers(160, 240)))
        for i in range(chain_len - 1):
            u, v = chain_accs[i], chain_accs[i + 1]
            labels[u] = 1
            labels[v] = 1
            txs.append(
                TransactionRecord(
                    transaction_id=next_tx_id("HOP"),
                    sender_id=u,
                    receiver_id=v,
                    amount=round(amt * (1.0 - 0.01 * i), 2),
                    timestamp=t_cur.isoformat(),
                )
            )
            t_cur += timedelta(minutes=int(rng.integers(2, 12)))

    # 4. Ping-pong repeated pair
    if rng.random() < 0.6:
        p1, p2 = f"PING_{seed}_A", f"PING_{seed}_B"
        labels[p1] = 1
        labels[p2] = 1
        t_cur = base_time + timedelta(minutes=int(rng.integers(250, 320)))
        n_ping = int(rng.integers(4, 7))
        for i in range(n_ping):
            u, v = (p1, p2) if i % 2 == 0 else (p2, p1)
            txs.append(
                TransactionRecord(
                    transaction_id=next_tx_id("PNG"),
                    sender_id=u,
                    receiver_id=v,
                    amount=round(float(rng.uniform(250, 2200)), 2),
                    timestamp=t_cur.isoformat(),
                )
            )
            t_cur += timedelta(minutes=int(rng.integers(2, 8)))

    # 5. Legitimate high-volume merchant (many senders spaced over hours, realistic high/medium amounts)
    n_merch_cust = int(rng.integers(7, 14))
    merchant = f"MERCH_LEGIT_{seed}"
    labels[merchant] = 0
    for c in range(n_merch_cust):
        cust = f"CUST_{seed}_{c}"
        labels[cust] = 0
        t_c = base_time + timedelta(minutes=45 * c + int(rng.integers(0, 35)))
        txs.append(
            TransactionRecord(
                transaction_id=next_tx_id("MRC"),
                sender_id=cust,
                receiver_id=merchant,
                amount=round(float(rng.uniform(25, 1800)), 2),
                timestamp=t_c.isoformat(),
            )
        )

    # 6. Normal isolated P2P payments & legitimate high-value bills (e.g. rent, freelance, invoice)
    n_norm = int(rng.integers(8, 15))
    for k in range(n_norm):
        u, v = f"USER_{seed}_{k}_A", f"USER_{seed}_{k}_B"
        labels[u] = 0
        labels[v] = 0
        t_n = base_time + timedelta(minutes=int(rng.integers(0, 600)))
        txs.append(
            TransactionRecord(
                transaction_id=next_tx_id("NRM"),
                sender_id=u,
                receiver_id=v,
                amount=round(float(rng.uniform(25, 5500)), 2),
                timestamp=t_n.isoformat(),
            )
        )

    # 7. Legitimate 2-hop payment (e.g., friend reimburses user -> user pays vendor 3 hours later)
    if rng.random() < 0.5:
        a, b, c_node = f"LEGIT_A_{seed}", f"LEGIT_B_{seed}", f"LEGIT_C_{seed}"
        labels[a] = 0
        labels[b] = 0
        labels[c_node] = 0
        t1 = base_time + timedelta(minutes=int(rng.integers(10, 90)))
        t2 = t1 + timedelta(minutes=int(rng.integers(120, 300)))
        amt_legit = round(float(rng.uniform(200, 3500)), 2)
        txs.append(TransactionRecord(transaction_id=next_tx_id("LEG"), sender_id=a, receiver_id=b, amount=amt_legit, timestamp=t1.isoformat()))
        txs.append(TransactionRecord(transaction_id=next_tx_id("LEG"), sender_id=b, receiver_id=c_node, amount=round(amt_legit * 0.9, 2), timestamp=t2.isoformat()))

    return txs, labels


def train_and_evaluate_gnn(num_train_graphs: int = 90, num_test_graphs: int = 30) -> dict:
    torch.manual_seed(42)
    np.random.seed(42)
    t0 = time.time()

    print(f"[1/4] Generating {num_train_graphs} train & {num_test_graphs} test synthetic payment networks...")
    train_raw = []
    train_feat_dfs = []
    for s in range(num_train_graphs):
        txs, labels_map = generate_synthetic_network(1000 + s)
        acc_ids, df, G = extract_account_feature_matrix(txs)
        y_vec = np.array([labels_map[a] for a in acc_ids], dtype=np.float32)
        train_raw.append((acc_ids, df, G, y_vec))
        train_feat_dfs.append(df)

    test_raw = []
    for s in range(num_test_graphs):
        txs, labels_map = generate_synthetic_network(5000 + s)
        acc_ids, df, G = extract_account_feature_matrix(txs)
        y_vec = np.array([labels_map[a] for a in acc_ids], dtype=np.float32)
        test_raw.append((acc_ids, df, G, y_vec))

    # Strict featurization ordering: fit scaler ONLY on training graph nodes
    import pandas as pd

    full_train_df = pd.concat(train_feat_dfs, axis=0)
    scaler = StandardScaler()
    scaler.fit(full_train_df.values)

    train_pyg_graphs: List[Data] = []
    all_train_y = []
    for acc_ids, df, G, y_vec in train_raw:
        scaled = scaler.transform(df.values)
        data = build_pyg_graph_data(acc_ids, scaled, G)
        data.y = torch.tensor(y_vec, dtype=torch.float32)
        train_pyg_graphs.append(data)
        all_train_y.append(y_vec)

    test_pyg_graphs: List[Data] = []
    for acc_ids, df, G, y_vec in test_raw:
        scaled = scaler.transform(df.values)
        data = build_pyg_graph_data(acc_ids, scaled, G)
        data.y = torch.tensor(y_vec, dtype=torch.float32)
        test_pyg_graphs.append(data)

    concat_y = np.concatenate(all_train_y)
    pos_count = float((concat_y == 1).sum())
    neg_count = float((concat_y == 0).sum())
    pos_weight = torch.tensor([neg_count / max(pos_count, 1.0)], dtype=torch.float32)

    print(
        f"[2/4] Training PyTorch Geometric GraphSAGE (FraudRingGNN) | "
        f"Train nodes: {len(concat_y)} (suspicious rate: {concat_y.mean():.2%})"
    )

    model = FraudRingGNN(in_channels=len(ACCOUNT_FEATURE_NAMES), hidden_channels=32, dropout=0.2)
    optimizer = torch.optim.Adam(model.parameters(), lr=5e-3, weight_decay=1e-4)
    criterion = nn.BCEWithLogitsLoss(pos_weight=pos_weight)

    epochs = 45
    loss_history = []
    model.train()
    for epoch in range(epochs):
        total_loss = 0.0
        for g_data in train_pyg_graphs:
            optimizer.zero_grad()
            logits = model(g_data.x, g_data.edge_index)
            loss = criterion(logits, g_data.y)
            loss.backward()
            optimizer.step()
            total_loss += float(loss.item())
        loss_history.append(round(total_loss / len(train_pyg_graphs), 5))

    train_time = time.time() - t0

    print("[3/4] Evaluating FraudRingGNN on unseen held-out test graphs...")
    model.eval()
    all_test_y = []
    all_test_probs = []
    t_inf = time.time()
    with torch.no_grad():
        for g_data in test_pyg_graphs:
            logits = model(g_data.x, g_data.edge_index)
            probs = torch.sigmoid(logits).numpy()
            all_test_y.append(g_data.y.numpy())
            all_test_probs.append(probs)
    infer_time = time.time() - t_inf

    y_true = np.concatenate(all_test_y).astype(int)
    y_prob = np.concatenate(all_test_probs)
    y_pred = (y_prob >= 0.5).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()

    metrics = {
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "roc_auc": round(float(roc_auc_score(y_true, y_prob)), 4),
        "pr_auc": round(float(average_precision_score(y_true, y_prob)), 4),
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        "train_graphs": num_train_graphs,
        "test_graphs": num_test_graphs,
        "test_nodes": int(len(y_true)),
        "epochs": epochs,
        "final_train_loss": loss_history[-1],
        "training_time_sec": round(train_time, 2),
        "test_inference_ms": round(infer_time * 1000.0, 2),
    }

    os.makedirs(MODELS_DIR, exist_ok=True)
    torch.save(
        {
            "state_dict": model.state_dict(),
            "in_channels": len(ACCOUNT_FEATURE_NAMES),
            "hidden_channels": 32,
            "feature_names": ACCOUNT_FEATURE_NAMES,
            "scaler_mean": scaler.mean_.tolist(),
            "scaler_scale": scaler.scale_.tolist(),
            "threshold": 0.5,
            "dataset_note": (
                "Trained and evaluated strictly on a simulated multi-scenario synthetic payment network corpus "
                "(not real PayPal customer labels)."
            ),
            "loss_history": loss_history,
            "metrics": metrics,
        },
        MODELS_DIR / "gnn_model.pt",
    )

    print("[4/4] PyTorch Geometric GNN saved -> models/gnn_model.pt")
    print("GNN Test Metrics (Synthetic Test Graphs):", json.dumps(metrics, indent=2))
    return metrics


if __name__ == "__main__":
    train_and_evaluate_gnn()
