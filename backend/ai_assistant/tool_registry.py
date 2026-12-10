"""
Controlled Read-Only AI Tool Registry for FraudRing AI Investigation Assistant.

Implements the 9 controlled investigative tools connecting the LLM layer to:
1. Transaction lookup (`get_transaction_details`)
2. Fraud ML/DL prediction (`predict_transaction_fraud`)
3. SHAP explanation (`explain_transaction_with_shap`)
4. Multi-model comparison (`compare_ml_models`)
5. Account risk telemetry (`get_account_risk`)
6. Connected accounts / paths (`find_connected_accounts`)
7. Fraud ring discovery (`discover_fraud_rings`)
8. Graph database & clustering statistics (`get_graph_statistics`)
9. Investigation report generation (`generate_investigation_report`)
"""
import json
from typing import Any, Callable, Dict, List, Optional

from backend.ai_assistant.report_service import generate_investigation_report as build_report
from backend.services.explainability_service import (
    explain_graph_transaction_by_id,
    explain_transaction_prediction,
)
from backend.services.fraud_service import (
    compare_transaction_models,
    get_ml_catalog,
    predict_with_model,
)
from backend.services.graph_fraud_service import graph_fraud_engine
from backend.services.graph_ml_service import run_graph_ml_analytics
from backend.services.neo4j_service import neo4j_service
from backend.services.transaction_data_service import get_active_transactions


def tool_get_transaction_details(transaction_id: str) -> Dict[str, Any]:
    """Retrieve transaction details, fraud ring membership, and triggered patterns."""
    tx_id = str(transaction_id).strip()
    if not tx_id:
        raise ValueError("transaction_id must be a non-empty string.")

    records = get_active_transactions()
    matched = next((t for t in records if t.transaction_id.lower() == tx_id.lower()), None)
    if not matched:
        analysis = graph_fraud_engine.analyze(records)
        flagged_samples = [tid for g in analysis.groups for tid in g.transactions][:6]
        return {
            "found": False,
            "requested_transaction_id": tx_id,
            "message": f"Transaction '{tx_id}' was not found in the active dataset ({len(records)} loaded records).",
            "available_flagged_transactions": flagged_samples,
        }

    analysis = graph_fraud_engine.analyze(records)
    involved_groups = [g for g in analysis.groups if matched.transaction_id in g.transactions]
    return {
        "found": True,
        "transaction": matched.model_dump(),
        "is_flagged": len(involved_groups) > 0,
        "involved_groups": [
            {
                "group_id": g.group_id,
                "risk_score": g.risk_score,
                "risk_level": g.risk_level,
                "status": g.status.value,
                "patterns": [p.title for p in g.patterns],
            }
            for g in involved_groups
        ],
    }


def tool_predict_transaction_fraud(
    transaction_id: Optional[str] = None,
    model_name: str = "xgboost",
    sample_preset: Optional[str] = None,
) -> Dict[str, Any]:
    """Predict transaction risk using trained ML/DL models or graph + GNN telemetry."""
    if sample_preset in ("fraud", "legitimate"):
        samples = get_ml_catalog().get("tabular_benchmark", {}).get("samples", {})
        if sample_preset in samples:
            return {
                "scope": f"creditcard_benchmark_{sample_preset}",
                "prediction": predict_with_model(samples[sample_preset], model_name),
            }

    if transaction_id:
        tx_info = tool_get_transaction_details(transaction_id)
        if not tx_info.get("found"):
            return tx_info
        tx = tx_info["transaction"]
        records = get_active_transactions()
        gml = run_graph_ml_analytics(records)
        acc_map = {a["account_id"]: a for a in gml.get("accounts", [])}
        sender_ml = acc_map.get(tx["sender_id"], {})
        receiver_ml = acc_map.get(tx["receiver_id"], {})
        return {
            "scope": "active_network_transaction",
            "transaction": tx,
            "graph_flagged": tx_info["is_flagged"],
            "involved_groups": tx_info["involved_groups"],
            "sender_gnn_risk_percent": sender_ml.get("gnn_fraud_percent"),
            "receiver_gnn_risk_percent": receiver_ml.get("gnn_fraud_percent"),
            "note": (
                "Active CSV transactions contain sender/receiver/amount/timestamp rather than V1-V28 credit-card PCA columns, "
                "so risk scoring uses GraphSAGE GNN + NetworkX pattern engine."
            ),
        }

    # Default: evaluate benchmark fraud vs legit sample on requested model
    samples = get_ml_catalog().get("tabular_benchmark", {}).get("samples", {})
    return {
        "scope": "creditcard_benchmark_samples",
        "fraud_sample_prediction": predict_with_model(samples["fraud"], model_name) if "fraud" in samples else None,
        "legitimate_sample_prediction": predict_with_model(samples["legitimate"], model_name) if "legitimate" in samples else None,
    }


def tool_explain_transaction_with_shap(
    transaction_id: Optional[str] = None,
    model_name: str = "xgboost",
    sample_preset: Optional[str] = None,
) -> Dict[str, Any]:
    """Retrieve exact SHAP feature attributions and waterfall contributions."""
    if transaction_id and sample_preset is None:
        records = get_active_transactions()
        matched = next((t for t in records if t.transaction_id.lower() == transaction_id.strip().lower()), None)
        if matched:
            return explain_graph_transaction_by_id(matched.transaction_id, model_name=model_name)
        tx_check = tool_get_transaction_details(transaction_id)
        return tx_check

    preset = sample_preset if sample_preset in ("fraud", "legitimate") else "fraud"
    samples = get_ml_catalog().get("tabular_benchmark", {}).get("samples", {})
    if preset not in samples:
        raise ValueError("No benchmark sample features available for tabular SHAP explanation.")
    exp = explain_transaction_prediction(samples[preset], model_name=model_name)
    exp["sample_preset"] = preset
    return exp


def tool_compare_ml_models(sample_preset: str = "fraud") -> Dict[str, Any]:
    """Compare trained Logistic Regression, Random Forest, XGBoost, Isolation Forest, PyTorch Autoencoder, and PyG GNN."""
    cat = get_ml_catalog()
    benchmark = cat.get("tabular_benchmark", {})
    models_metrics = {
        k: {
            "name": v["name"],
            "category": v["category"],
            "metrics": v["metrics"],
        }
        for k, v in benchmark.get("models", {}).items()
    }
    samples = benchmark.get("samples", {})
    preset_key = sample_preset if sample_preset in samples else "fraud"
    live_comparison = compare_transaction_models(samples[preset_key]) if preset_key in samples else None

    disagreements = []
    if live_comparison:
        preds = {r["model_type"]: r["prediction"] for r in live_comparison.get("results", []) if "prediction" in r}
        if len(set(preds.values())) > 1:
            disagreements.append(f"Models differed on the {preset_key} sample: {preds}")

    return {
        "benchmark_dataset": benchmark.get("dataset", "creditcard.csv"),
        "test_rows": benchmark.get("test_rows"),
        "models": models_metrics,
        "live_sample_preset": preset_key,
        "live_comparison": live_comparison,
        "disagreements": disagreements,
    }


def tool_get_account_risk(account_id: str) -> Dict[str, Any]:
    """Retrieve complete risk profile (NetworkX, GNN, K-Means, DBSCAN, Neo4j counterparties) for an account."""
    acc = str(account_id).strip()
    if not acc:
        raise ValueError("account_id is required.")

    try:
        return neo4j_service.get_account_details(acc)
    except KeyError:
        overview = neo4j_service.get_overview()
        high_risk = [
            {"account_id": n["account_id"], "risk_score": n["risk_score"]}
            for n in sorted(overview["nodes"], key=lambda x: x["risk_score"], reverse=True)[:5]
        ]
        return {
            "found": False,
            "requested_account_id": acc,
            "message": f"Account '{acc}' was not found in the active transaction network.",
            "highest_risk_accounts": high_risk,
        }


def tool_find_connected_accounts(account_id: Optional[str] = None) -> Dict[str, Any]:
    """Find connected suspicious accounts, counterparties, and path clusters."""
    if account_id:
        res = tool_get_account_risk(account_id)
        if res.get("found") is False:
            return res
        return {
            "account_id": res["account"]["account_id"],
            "entity_type": res["account"]["entity_type"],
            "risk_score": res["account"]["risk_score"],
            "connected_groups": res["connected_groups"],
            "counterparties": res["counterparties"],
            "incoming_count": len(res["incoming_transactions"]),
            "outgoing_count": len(res["outgoing_transactions"]),
        }

    rings = neo4j_service.get_fraud_rings()
    susp_txs = neo4j_service.get_suspicious_transactions()
    return {
        "scope": "full_network_connections",
        "coordinated_rings_count": len(rings["coordinated_fraud_rings"]),
        "rings_connections": [
            {
                "group_id": g["group_id"],
                "risk_score": g["risk_score"],
                "risk_level": g["risk_level"],
                "accounts": g["accounts"],
                "patterns": [p["title"] for p in g["patterns"]],
            }
            for g in rings["coordinated_fraud_rings"]
        ],
        "top_suspicious_paths": susp_txs["transactions"][:8],
    }


def tool_discover_fraud_rings() -> Dict[str, Any]:
    """Discover circular loops, smurfing funnels, intermediary chains, and DBSCAN clusters."""
    return neo4j_service.get_fraud_rings()


def tool_get_graph_statistics() -> Dict[str, Any]:
    """Retrieve Neo4j / NetworkX entity/relationship counts, K-Means/DBSCAN stats, and GNN flag counts."""
    overview = neo4j_service.get_overview()
    records = get_active_transactions()
    graph_ml = run_graph_ml_analytics(records)
    highest_accounts = sorted(overview["nodes"], key=lambda n: n["risk_score"], reverse=True)[:6]
    return {
        "neo4j_connected": overview["neo4j_connected"],
        "backend_mode": overview["backend_mode"],
        "summary": overview["summary"],
        "highest_risk_accounts": [
            {
                "account_id": n["account_id"],
                "risk_score": n["risk_score"],
                "risk_level": n["risk_level"],
                "gnn_fraud_percent": n["gnn_fraud_percent"],
                "group_ids": n["group_ids"],
            }
            for n in highest_accounts
        ],
        "kmeans_summary": {
            "optimal_k": graph_ml["kmeans"]["optimal_k"],
            "silhouette_score": graph_ml["kmeans"]["silhouette_score"],
            "segments": graph_ml["kmeans"]["segments"],
        },
        "dbscan_summary": {
            "clusters_found": graph_ml["dbscan"]["clusters_found"],
            "noise_outliers_count": graph_ml["dbscan"]["noise_outliers_count"],
        },
        "gnn_flagged_accounts_count": graph_ml["gnn"]["flagged_accounts_count"],
    }


def tool_generate_investigation_report(target_id: Optional[str] = None, scope: str = "full") -> Dict[str, Any]:
    """Generate a formal investigation report with observed facts, ML/SHAP analysis, and PDF export ID."""
    return build_report(target_id=target_id, scope=scope)


TOOL_DEFINITIONS: List[Dict[str, Any]] = [
    {
        "name": "get_transaction_details",
        "description": "Retrieve transaction attributes, fraud ring group memberships, and triggered graph patterns for a transaction ID.",
        "parameters": {
            "type": "object",
            "properties": {
                "transaction_id": {"type": "string", "description": "Transaction ID (e.g. TX_CYC_001)"},
            },
            "required": ["transaction_id"],
        },
        "fn": tool_get_transaction_details,
    },
    {
        "name": "predict_transaction_fraud",
        "description": "Run real fraud/anomaly prediction via trained ML/DL models (XGBoost, Random Forest, Logistic Regression, Isolation Forest, Autoencoder) or GraphSAGE GNN.",
        "parameters": {
            "type": "object",
            "properties": {
                "transaction_id": {"type": "string", "description": "Optional active dataset transaction ID"},
                "model_name": {"type": "string", "description": "xgboost, random_forest, logistic_regression, isolation_forest, or autoencoder"},
                "sample_preset": {"type": "string", "description": "Optional 'fraud' or 'legitimate' benchmark sample"},
            },
        },
        "fn": tool_predict_transaction_fraud,
    },
    {
        "name": "explain_transaction_with_shap",
        "description": "Get exact SHAP feature attributions, positive/negative drivers, waterfall values, and confidence for a transaction.",
        "parameters": {
            "type": "object",
            "properties": {
                "transaction_id": {"type": "string", "description": "Optional active dataset transaction ID"},
                "model_name": {"type": "string", "description": "xgboost, random_forest, or logistic_regression"},
                "sample_preset": {"type": "string", "description": "Optional 'fraud' or 'legitimate' credit-card sample"},
            },
        },
        "fn": tool_explain_transaction_with_shap,
    },
    {
        "name": "compare_ml_models",
        "description": "Compare Logistic Regression, Random Forest, XGBoost, Isolation Forest, PyTorch Autoencoder metrics and live sample predictions.",
        "parameters": {
            "type": "object",
            "properties": {
                "sample_preset": {"type": "string", "description": "'fraud' or 'legitimate'"},
            },
        },
        "fn": tool_compare_ml_models,
    },
    {
        "name": "get_account_risk",
        "description": "Retrieve account risk score, PyG GNN probability, K-Means segment, DBSCAN cluster, and Neo4j connections for an account ID.",
        "parameters": {
            "type": "object",
            "properties": {
                "account_id": {"type": "string", "description": "Account ID (e.g. ACC_COLLECTOR_99)"},
            },
            "required": ["account_id"],
        },
        "fn": tool_get_account_risk,
    },
    {
        "name": "find_connected_accounts",
        "description": "Find suspicious counterparties, intermediary connections, and transfer paths for a given account or across the network.",
        "parameters": {
            "type": "object",
            "properties": {
                "account_id": {"type": "string", "description": "Optional account ID to inspect neighbors"},
            },
        },
        "fn": tool_find_connected_accounts,
    },
    {
        "name": "discover_fraud_rings",
        "description": "Discover circular transaction rings, smurfing funnels, intermediary layering chains, high-frequency bursts, and DBSCAN clusters.",
        "parameters": {"type": "object", "properties": {}},
        "fn": tool_discover_fraud_rings,
    },
    {
        "name": "get_graph_statistics",
        "description": "Get Neo4j/NetworkX entity counts, relationship counts, highest-risk accounts, K-Means/DBSCAN summaries, and GNN statistics.",
        "parameters": {"type": "object", "properties": {}},
        "fn": tool_get_graph_statistics,
    },
    {
        "name": "generate_investigation_report",
        "description": "Generate a formal fraud investigation report with observed facts, ML/SHAP evidence, and downloadable PDF.",
        "parameters": {
            "type": "object",
            "properties": {
                "target_id": {"type": "string", "description": "Optional group_id, account_id, or transaction_id focus"},
                "scope": {"type": "string", "description": "full, group, account, or transaction"},
            },
        },
        "fn": tool_generate_investigation_report,
    },
]

TOOL_MAP: Dict[str, Callable[..., Dict[str, Any]]] = {t["name"]: t["fn"] for t in TOOL_DEFINITIONS}


def execute_tool(tool_name: str, args: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Validate tool name & inputs and safely execute read-only tool."""
    if tool_name not in TOOL_MAP:
        raise ValueError(f"Unauthorized or unknown tool '{tool_name}'.")
    fn = TOOL_MAP[tool_name]
    safe_args = args or {}
    return fn(**safe_args)
