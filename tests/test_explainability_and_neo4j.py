from fastapi.testclient import TestClient
import pytest

from backend.main import app
from backend.services.explainability_service import (
    explain_graph_transaction_by_id,
    explain_transaction_prediction,
    get_global_shap_summary,
)
from backend.services.fraud_service import get_ml_catalog
from backend.services.neo4j_service import Neo4jFraudGraphService
from backend.services.transaction_data_service import load_sample_dataset

client = TestClient(app)


class _RecordingSession:
    def __init__(self, store):
        self.store = store

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        return False

    def run(self, query, **params):
        self.store["queries"].append((query.strip(), params))
        if "MERGE (a:Account" in query:
            for r in params.get("rows", []):
                self.store["accounts"][r["account_id"]] = r
        elif "MERGE (m:Merchant" in query:
            for r in params.get("rows", []):
                self.store["merchants"][r["account_id"]] = r
        elif "MERGE (t:Transaction" in query:
            for r in params.get("rows", []):
                self.store["transactions"][r["transaction_id"]] = r
        elif "SENT_TO" in query and "INITIATED" in query:
            for r in params.get("rows", []):
                self.store["relationships"].append(
                    ("SENT_TO", r["sender_id"], r["receiver_id"], r["transaction_id"])
                )
                self.store["relationships"].append(
                    ("RECEIVED_FROM", r["receiver_id"], r["sender_id"], r["transaction_id"])
                )
                self.store["relationships"].append(
                    ("INITIATED", r["sender_id"], r["transaction_id"], r["transaction_id"])
                )
                self.store["relationships"].append(
                    ("PAID_TO", r["transaction_id"], r["receiver_id"], r["transaction_id"])
                )


class _RecordingNeo4jDriver:
    def __init__(self):
        self.store = {
            "queries": [],
            "accounts": {},
            "merchants": {},
            "transactions": {},
            "relationships": [],
        }
        self.verified = False

    def verify_connectivity(self):
        self.verified = True

    def session(self, database="neo4j"):
        return _RecordingSession(self.store)


def test_shap_explanations_across_all_three_models():
    samples = get_ml_catalog()["tabular_benchmark"]["samples"]
    fraud_tx = samples["fraud"]
    legit_tx = samples["legitimate"]

    for model_name in ["xgboost", "random_forest", "logistic_regression"]:
        summary = get_global_shap_summary(model_name)
        assert summary["model_id"] == model_name
        assert len(summary["top_features"]) >= 10
        assert summary["top_features"][0]["mean_abs_shap"] > 0

        exp_fraud = explain_transaction_prediction(fraud_tx, model_name=model_name)
        assert exp_fraud["prediction"] == "FRAUD"
        assert exp_fraud["risk_score"] > 50.0
        assert 50.0 <= exp_fraud["model_confidence_percent"] <= 100.0
        assert len(exp_fraud["top_positive_drivers"]) > 0
        # Verify SHAP additivity: base_value + sum(all feature shap_values) ~= model_output_value
        shap_sum = sum(f["shap_value"] for f in exp_fraud["features"])
        assert exp_fraud["base_value"] + shap_sum == pytest.approx(
            exp_fraud["model_output_value"], abs=1e-2
        )

        exp_legit = explain_transaction_prediction(legit_tx, model_name=model_name)
        assert exp_legit["prediction"] == "LEGITIMATE"
        assert len(exp_legit["waterfall"]) >= 5


def test_shap_graph_transaction_explanation_and_api_endpoints():
    client.post("/graph/load-sample")
    samples = get_ml_catalog()["tabular_benchmark"]["samples"]

    resp_sum = client.get("/explainability/summary/xgboost")
    assert resp_sum.status_code == 200
    assert resp_sum.json()["explainer_type"] == "TreeExplainer"

    resp_bad_model = client.get("/explainability/summary/unsupported")
    assert resp_bad_model.status_code == 422

    resp_pred = client.post(
        "/explainability/predict",
        json={"model_name": "random_forest", "transaction": samples["fraud"]},
    )
    assert resp_pred.status_code == 200
    body = resp_pred.json()
    assert body["prediction"] == "FRAUD"
    assert len(body["waterfall"]) > 0

    resp_tx = client.post("/explainability/transaction/TX_CYC_001", json={"model_name": "xgboost"})
    assert resp_tx.status_code == 200
    tx_body = resp_tx.json()
    assert tx_body["prediction"] == "FRAUD"
    assert "GRP_RING_01" in tx_body["involved_groups"]

    resp_404 = client.post("/explainability/transaction/NON_EXISTENT")
    assert resp_404.status_code == 404


def test_neo4j_driver_crud_entities_and_relationships():
    driver = _RecordingNeo4jDriver()
    service = Neo4jFraudGraphService(driver=driver)
    txs = load_sample_dataset()

    sync_res = service.sync_transactions(txs)
    assert sync_res["neo4j_connected"] is True
    assert sync_res["backend_mode"] == "neo4j_bolt"
    assert driver.verified is True

    # Verify Account, Merchant, Transaction CRUD writes occurred
    assert len(driver.store["accounts"]) > 0
    assert "ACC_MERCHANT_ECOM" in driver.store["merchants"]
    assert len(driver.store["transactions"]) == len(txs)

    rel_types = {r[0] for r in driver.store["relationships"]}
    assert rel_types == {"SENT_TO", "RECEIVED_FROM", "INITIATED", "PAID_TO"}

    # Verify queries executed include constraints + Cypher MERGE statements
    cypher_texts = "\n".join(q for q, _ in driver.store["queries"])
    assert "CREATE CONSTRAINT account_id_unique" in cypher_texts
    assert "MERGE (t:Transaction" in cypher_texts


def test_neo4j_graph_api_endpoints():
    client.post("/graph/load-sample")

    resp_sync = client.post("/graph/sync")
    assert resp_sync.status_code == 200
    sync_body = resp_sync.json()
    assert sync_body["entities"]["Transaction"] == 39
    assert sync_body["entities"]["Merchant"] >= 1
    assert sync_body["relationships"]["SENT_TO"] == 39

    resp_ov = client.get("/graph/overview")
    assert resp_ov.status_code == 200
    ov = resp_ov.json()
    assert ov["summary"]["transactions_count"] == 39
    assert len(ov["sample_cypher_queries"]) >= 3

    resp_acc = client.get("/graph/accounts/ACC_COLLECTOR_99")
    assert resp_acc.status_code == 200
    acc_body = resp_acc.json()
    assert acc_body["account"]["is_suspicious"] is True
    assert acc_body["account"]["risk_score"] > 50

    assert client.get("/graph/accounts/UNKNOWN_999").status_code == 404

    resp_rings = client.get("/graph/fraud-rings")
    assert resp_rings.status_code == 200
    rings = resp_rings.json()
    assert len(rings["circular_patterns"]) >= 1
    assert len(rings["intermediary_funnel_and_layering"]) >= 1
    assert len(rings["coordinated_fraud_rings"]) >= 3

    resp_stx = client.get("/graph/suspicious-transactions")
    assert resp_stx.status_code == 200
    assert resp_stx.json()["total_suspicious"] > 0
