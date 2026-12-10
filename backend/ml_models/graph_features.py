"""Shared NetworkX behavioral feature engineering and PyTorch Geometric graph conversion."""
import math
from collections import defaultdict
from datetime import datetime
from typing import Dict, List, Tuple

import networkx as nx
import numpy as np
import pandas as pd
import torch
from dateutil import parser as date_parser
from torch_geometric.data import Data

from backend.schemas.transaction import TransactionRecord

ACCOUNT_FEATURE_NAMES: List[str] = [
    "in_degree",
    "out_degree",
    "total_tx_count",
    "log_inflow",
    "log_outflow",
    "net_flow_ratio",
    "passthrough_ratio",
    "unique_counterparties",
    "avg_amount_log",
    "rapid_activity_score",
    "pagerank",
]


def _to_epoch(iso_timestamp: str) -> float:
    try:
        return date_parser.isoparse(iso_timestamp).timestamp()
    except Exception:
        return datetime.fromisoformat(iso_timestamp.replace("Z", "+00:00")).timestamp()


def extract_account_feature_matrix(
    transactions: List[TransactionRecord],
) -> Tuple[List[str], pd.DataFrame, nx.MultiDiGraph]:
    """Build NetworkX MultiDiGraph and compute deterministic behavioral + topological features per account."""
    G = nx.MultiDiGraph()
    simple_G = nx.DiGraph()

    inflow_sum = defaultdict(float)
    outflow_sum = defaultdict(float)
    counterparties = defaultdict(set)
    tx_amounts = defaultdict(list)
    tx_epochs = defaultdict(list)

    for tx in transactions:
        epoch = _to_epoch(tx.timestamp)
        G.add_node(tx.sender_id)
        G.add_node(tx.receiver_id)
        G.add_edge(
            tx.sender_id,
            tx.receiver_id,
            key=tx.transaction_id,
            transaction_id=tx.transaction_id,
            amount=tx.amount,
            timestamp=tx.timestamp,
            epoch=epoch,
        )
        simple_G.add_edge(tx.sender_id, tx.receiver_id)

        outflow_sum[tx.sender_id] += tx.amount
        inflow_sum[tx.receiver_id] += tx.amount
        counterparties[tx.sender_id].add(tx.receiver_id)
        counterparties[tx.receiver_id].add(tx.sender_id)
        tx_amounts[tx.sender_id].append(tx.amount)
        tx_amounts[tx.receiver_id].append(tx.amount)
        tx_epochs[tx.sender_id].append(epoch)
        tx_epochs[tx.receiver_id].append(epoch)

    account_ids = sorted(list(G.nodes()))
    if not account_ids:
        return [], pd.DataFrame(columns=ACCOUNT_FEATURE_NAMES), G

    try:
        pagerank_scores = nx.pagerank(simple_G, alpha=0.85, max_iter=100)
    except Exception:
        pagerank_scores = {acc: 1.0 / len(account_ids) for acc in account_ids}

    rows: List[Dict[str, float]] = []
    for acc in account_ids:
        in_deg = float(G.in_degree(acc))
        out_deg = float(G.out_degree(acc))
        total_tx = in_deg + out_deg
        inflow = inflow_sum[acc]
        outflow = outflow_sum[acc]
        total_flow = inflow + outflow

        net_ratio = (inflow - outflow) / (total_flow + 1e-6)
        max_side = max(inflow, outflow)
        passthrough = min(inflow, outflow) / max_side if max_side > 0 else 0.0

        epochs = sorted(tx_epochs[acc])
        if len(epochs) >= 2:
            deltas_min = [max(0.0, (epochs[i + 1] - epochs[i]) / 60.0) for i in range(len(epochs) - 1)]
            min_delta_min = min(deltas_min)
            rapid_score = 1.0 / (1.0 + min_delta_min)
        else:
            rapid_score = 0.0

        avg_amt = float(np.mean(tx_amounts[acc])) if tx_amounts[acc] else 0.0

        rows.append(
            {
                "in_degree": in_deg,
                "out_degree": out_deg,
                "total_tx_count": total_tx,
                "log_inflow": math.log1p(inflow),
                "log_outflow": math.log1p(outflow),
                "net_flow_ratio": net_ratio,
                "passthrough_ratio": passthrough,
                "unique_counterparties": float(len(counterparties[acc])),
                "avg_amount_log": math.log1p(avg_amt),
                "rapid_activity_score": rapid_score,
                "pagerank": float(pagerank_scores.get(acc, 0.0)),
            }
        )

    df = pd.DataFrame(rows, index=account_ids, columns=ACCOUNT_FEATURE_NAMES)
    return account_ids, df, G


def build_pyg_graph_data(
    account_ids: List[str],
    scaled_features: np.ndarray,
    G: nx.MultiDiGraph,
) -> Data:
    """Convert a NetworkX graph and node feature matrix into a PyTorch Geometric Data object."""
    node_to_idx = {acc: i for i, acc in enumerate(account_ids)}
    src_list: List[int] = []
    dst_list: List[int] = []

    for u, v in G.edges():
        if u in node_to_idx and v in node_to_idx:
            ui, vi = node_to_idx[u], node_to_idx[v]
            src_list.extend([ui, vi])
            dst_list.extend([vi, ui])

    # Add self-loops so isolated nodes still aggregate cleanly in GraphSAGE
    for i in range(len(account_ids)):
        src_list.append(i)
        dst_list.append(i)

    edge_index = torch.tensor([src_list, dst_list], dtype=torch.long)
    x = torch.tensor(scaled_features, dtype=torch.float32)
    return Data(x=x, edge_index=edge_index)
