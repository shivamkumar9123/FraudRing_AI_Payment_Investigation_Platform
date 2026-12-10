from fastapi.testclient import TestClient
import pytest

from backend.main import app
from backend.services.fraud_service import (
    FEATURES,
    compare_transaction_models,
    get_ml_catalog,
    predict_with_model,
)
from backend.services.graph_ml_service import run_graph_ml_analytics
from backend.services.transaction_data_service import load_sample_dataset

client = TestClient(app)


def test_ml_catalog_and_all_five_tabular_models():
    catalog = get_ml_catalog()
    avail = catalog["available_models"]
    for key in ["logistic_regression", "random_forest", "xgboost", "isolation_forest", "autoencoder"]:
        assert avail[key] is True, f"Model {key} artifact missing"

    samples = catalog["tabular_benchmark"]["samples"]
    assert "legitimate" in samples and "fraud" in samples

    # Compare all 5 models on legitimate and fraud benchmark samples
    comp_legit = compare_transaction_models(samples["legitimate"])
    assert comp_legit["models_evaluated"] == 5

    comp_fraud = compare_transaction_models(samples["fraud"])
    assert comp_fraud["models_evaluated"] == 5
    assert comp_fraud["flagged_votes"] >= 3

    # Verify individual model endpoints & validation
    for m_name in ["logistic_regression", "random_forest", "xgboost", "isolation_forest", "autoencoder"]:
        res = predict_with_model(samples["fraud"], m_name)
        assert 0.0 <= res["fraud_probability"] <= 1.0
        assert res["prediction"] in {"FRAUD", "LEGITIMATE", "ANOMALY", "NORMAL"}

    with pytest.raises(ValueError, match="Unknown model"):
        predict_with_model(samples["legitimate"], "nonexistent_model")


def test_graph_ml_kmeans_dbscan_and_pyg_gnn():
    sample_txs = load_sample_dataset()
    res = run_graph_ml_analytics(sample_txs, k_clusters=None, dbscan_eps=1.6, dbscan_min_samples=3)

    assert res["accounts_count"] == 43
    assert len(res["accounts"]) == 43
    assert res["kmeans"]["optimal_k"] >= 2
    assert len(res["kmeans"]["segments"]) == res["kmeans"]["optimal_k"]
    assert res["kmeans"]["silhouette_score"] is not None
    assert "clusters" in res["dbscan"]
    assert res["gnn"]["available"] is True
    assert res["gnn"]["flagged_accounts_count"] > 0

    # Ensure suspicious ring account gets elevated GNN score compared to normal account
    acc_map = {a["account_id"]: a for a in res["accounts"]}
    assert acc_map["ACC_COLLECTOR_99"]["gnn_fraud_probability"] > 0.5
    assert acc_map["ACC_USER_501"]["gnn_fraud_probability"] < 0.5

    # Empty dataset handling
    empty_res = run_graph_ml_analytics([])
    assert empty_res["accounts_count"] == 0
    assert empty_res["accounts"] == []


def test_ml_and_graph_ml_api_endpoints():
    resp_cat = client.get("/ml/catalog")
    assert resp_cat.status_code == 200
    cat_body = resp_cat.json()
    assert cat_body["graph_neural_network"]["available"] is True
    fraud_tx = cat_body["tabular_benchmark"]["samples"]["fraud"]

    resp_xgb = client.post("/ml/predict/xgboost", json=fraud_tx)
    assert resp_xgb.status_code == 200
    assert resp_xgb.json()["model_id"] == "xgboost"

    resp_ae = client.post("/ml/predict/autoencoder", json=fraud_tx)
    assert resp_ae.status_code == 200
    assert "reconstruction_mse" in resp_ae.json()

    resp_comp = client.post("/ml/compare-transaction", json=fraud_tx)
    assert resp_comp.status_code == 200
    assert resp_comp.json()["models_evaluated"] == 5

    resp_bad = client.post("/ml/predict/random_forest", json={FEATURES[0]: 1.0})
    assert resp_bad.status_code == 422

    # Ensure sample dataset is loaded before graph analytics API call
    client.post("/graph/load-sample")
    resp_gml = client.post(
        "/ml/graph-analytics/run",
        json={"k_clusters": 3, "dbscan_eps": 1.6, "dbscan_min_samples": 3},
    )
    assert resp_gml.status_code == 200
    gml_body = resp_gml.json()
    assert gml_body["kmeans"]["optimal_k"] == 3
    assert gml_body["gnn"]["available"] is True
