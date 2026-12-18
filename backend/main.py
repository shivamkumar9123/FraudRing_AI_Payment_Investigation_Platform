import os
os.environ.setdefault("OMP_NUM_THREADS", "1")
os.environ.setdefault("OPENBLAS_NUM_THREADS", "1")

from contextlib import asynccontextmanager
from pathlib import Path
from fastapi import FastAPI, HTTPException, UploadFile, File, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
from typing import Dict, Any, List, Optional

from backend.schemas.transaction import TransactionRecord, CsvUploadResponse, CsvValidationError
from backend.schemas.graph import (
    GraphAnalysisResponse,
    GraphAnalysisSummary,
    SuspiciousGroup,
)
from backend.schemas.investigation import InvestigationStatus, InvestigationStatusUpdate
from backend.schemas.dashboard import DashboardSummary

from backend.services.fraud_service import (
    DEFAULT_THRESHOLD,
    FEATURES,
    predict_credit_card_fraud,
    predict_with_model,
    compare_transaction_models,
    get_ml_catalog,
    preload_all_models,
)
from backend.services.graph_ml_service import (
    get_gnn_metadata,
    run_graph_ml_analytics,
)
from backend.services.explainability_service import (
    get_global_shap_summary,
    explain_transaction_prediction,
    explain_graph_transaction_by_id,
)
from backend.services.neo4j_service import neo4j_service
from backend.routes.ai_assistant import router as ai_assistant_router
from backend.routes.auth import router as auth_router
from backend.routes.admin import router as admin_router
from backend.routes.rbac_dashboards import investigator_router, user_router
from backend.auth.auth_service import bootstrap_admin_from_env
from backend.auth.email_service import validate_smtp_configuration
from backend.auth.firebase_service import get_firebase_status, init_firebase_admin
from backend.database.db import get_connection, init_db
from backend.services.transaction_data_service import (
    load_sample_dataset,
    get_active_transactions,
    set_active_transactions,
    reset_active_transactions,
    parse_and_validate_csv,
)
from backend.services.graph_fraud_service import graph_fraud_engine
from backend.services.investigation_service import update_group_status
from backend.services.paypal_sandbox_service import (
    get_paypal_credentials_status,
    create_sandbox_order,
    capture_sandbox_order,
)

@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    init_firebase_admin()
    bootstrap_admin_from_env()
    preload_all_models()
    yield


app = FastAPI(
    title="FraudRing AI",
    description="Detecting the connections behind payment fraud.",
    version="1.0.0",
    lifespan=lifespan,
)


# Enable explicit CORS origins so HTTP-only refresh cookies work in dev and production
_default_cors = (
    "http://127.0.0.1:5173,http://localhost:5173,"
    "http://127.0.0.1:8000,http://localhost:8000"
)
_raw_cors = os.getenv("CORS_ORIGINS", _default_cors)
_allowed_origins = [origin.strip() for origin in _raw_cors.split(",") if origin.strip()]
_render_external_url = os.getenv("RENDER_EXTERNAL_URL", "").strip()
if _render_external_url and _render_external_url not in _allowed_origins:
    _allowed_origins.append(_render_external_url)

app.add_middleware(
    CORSMiddleware,
    allow_origins=_allowed_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(ai_assistant_router)
app.include_router(auth_router)
app.include_router(admin_router)
app.include_router(investigator_router)
app.include_router(user_router)


FRONTEND_DIST_DIR = Path(__file__).resolve().parents[1] / "frontend" / "dist"
_SPA_NO_CACHE_HEADERS = {
    "Cache-Control": "no-cache, no-store, must-revalidate",
    "Pragma": "no-cache",
    "Expires": "0",
}


@app.get("/")
def root():
    if FRONTEND_DIST_DIR.exists() and (FRONTEND_DIST_DIR / "index.html").exists():
        return FileResponse(str(FRONTEND_DIST_DIR / "index.html"), headers=_SPA_NO_CACHE_HEADERS)
    return {
        "service": "FraudRing AI",
        "tagline": "Detecting the connections behind payment fraud.",
        "docs": "/docs",
        "status": "active",
    }


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/api/system/health")
def system_health():
    sqlite_ok = False
    try:
        with get_connection() as conn:
            conn.execute("SELECT 1").fetchone()
            sqlite_ok = True
    except Exception:
        sqlite_ok = False

    fb_status = get_firebase_status()
    smtp_diag = validate_smtp_configuration()
    active_store = "firestore" if fb_status["firestore_active"] else "sqlite"
    return {
        "status": "ok" if sqlite_ok else "degraded",
        "database": {
            "active_store": active_store,
            "sqlite_connected": sqlite_ok,
            "firestore_connected": fb_status["firestore_active"],
            "firebase_project_id": fb_status["project_id"],
        },
        "smtp": {
            "configured": smtp_diag["configured"],
            "tls_enabled": smtp_diag["tls_enabled"],
            "missing_fields": smtp_diag["missing_fields"],
        },
    }


@app.get("/fraud/features")
def fraud_features():
    """List features expected by the transaction-level ML model."""
    return {"features": FEATURES, "threshold": DEFAULT_THRESHOLD}


@app.post("/fraud/predict")
def fraud_predict(transaction: Dict[str, float]):
    """Predict transaction fraud using the trained scikit-learn model."""
    try:
        return predict_credit_card_fraud(transaction)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


@app.get("/graph/demo-data")
def get_demo_data():
    """Returns sample dataset metadata and sample records."""
    records = get_active_transactions()
    return {
        "dataset_name": "Synthetic Payment Network Dataset",
        "total_records": len(records),
        "records_sample": [r.model_dump() for r in records[:10]],
    }


@app.post("/graph/load-sample", response_model=GraphAnalysisResponse)
def load_sample_and_analyze():
    """Resets active data to the bundled sample dataset and executes analysis."""
    records = reset_active_transactions()
    return graph_fraud_engine.analyze(records)


@app.post("/graph/upload-csv", response_model=CsvUploadResponse)
async def upload_csv_dataset(file: UploadFile = File(...)):
    """Upload and validate a transaction CSV dataset."""
    if not file.filename.lower().endswith(".csv"):
        raise HTTPException(status_code=400, detail="Only CSV files (.csv) are accepted.")

    try:
        content_bytes = await file.read()
        csv_text = content_bytes.decode("utf-8")
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Failed to read CSV file: {str(exc)}")

    records, errors = parse_and_validate_csv(csv_text)

    if errors:
        return CsvUploadResponse(
            success=False,
            total_rows=len(records) + len(errors),
            valid_rows=len(records),
            errors=errors,
            message=f"Validation failed with {len(errors)} error(s).",
        )

    set_active_transactions(records)
    return CsvUploadResponse(
        success=True,
        total_rows=len(records),
        valid_rows=len(records),
        errors=[],
        message=f"Successfully loaded {len(records)} transaction records.",
    )


@app.post("/graph/analyze", response_model=GraphAnalysisResponse)
def run_graph_analysis():
    """Executes graph network analysis on currently active transaction dataset."""
    records = get_active_transactions()
    if not records:
        raise HTTPException(status_code=400, detail="No transaction records available. Please upload CSV or load sample data.")
    return graph_fraud_engine.analyze(records)


@app.get("/graph/summary", response_model=GraphAnalysisSummary)
def get_graph_summary():
    """Returns top-level metric counters for the active graph dataset."""
    records = get_active_transactions()
    analysis = graph_fraud_engine.analyze(records)
    return analysis.summary


@app.get("/graph/groups", response_model=List[SuspiciousGroup])
def list_suspicious_groups():
    """Lists all detected suspicious groups."""
    records = get_active_transactions()
    analysis = graph_fraud_engine.analyze(records)
    return analysis.groups


@app.get("/graph/groups/{group_id}", response_model=SuspiciousGroup)
def get_group_details(group_id: str):
    """Retrieves deep investigation details for a specific group."""
    records = get_active_transactions()
    analysis = graph_fraud_engine.analyze(records)
    for g in analysis.groups:
        if g.group_id == group_id:
            return g
    raise HTTPException(status_code=404, detail=f"Suspicious group '{group_id}' not found.")


@app.patch("/graph/groups/{group_id}/status", response_model=Dict[str, Any])
def update_investigation_status(group_id: str, payload: InvestigationStatusUpdate):
    """Persists workflow status changes for a suspicious group in SQLite."""
    # Verify group exists in current analysis
    records = get_active_transactions()
    analysis = graph_fraud_engine.analyze(records)
    matched = any(g.group_id == group_id for g in analysis.groups)
    if not matched:
        raise HTTPException(status_code=404, detail=f"Suspicious group '{group_id}' not found in current analysis.")

    updated = update_group_status(
        group_id=group_id,
        status=payload.status,
        notes=payload.notes,
        assigned_to=payload.assigned_to,
    )
    return updated


@app.get("/graph/transactions/{transaction_id}")
def get_transaction_evidence(transaction_id: str):
    """Returns transaction details, associated suspicious groups, and ML inference if applicable."""
    records = get_active_transactions()
    matched_tx = next((t for t in records if t.transaction_id == transaction_id), None)
    if not matched_tx:
        raise HTTPException(status_code=404, detail=f"Transaction '{transaction_id}' not found.")

    analysis = graph_fraud_engine.analyze(records)
    involved_groups = [g for g in analysis.groups if transaction_id in g.transactions]

    return {
        "transaction": matched_tx.model_dump(),
        "is_flagged": len(involved_groups) > 0,
        "involved_groups": [g.group_id for g in involved_groups],
        "primary_patterns": [p.pattern_type for g in involved_groups for p in g.patterns],
    }


@app.get("/dashboard/summary", response_model=DashboardSummary)
def get_dashboard_summary():
    """Provides high-level dashboard metrics, status distribution, and risk breakdown."""
    records = get_active_transactions()
    analysis = graph_fraud_engine.analyze(records)

    status_dist = {"NEW": 0, "UNDER_REVIEW": 0, "ESCALATED": 0, "RESOLVED": 0}
    risk_dist = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}

    for g in analysis.groups:
        status_dist[g.status.value] = status_dist.get(g.status.value, 0) + 1
        risk_dist[g.risk_level] = risk_dist.get(g.risk_level, 0) + 1

    return DashboardSummary(
        metrics=analysis.summary,
        recent_groups=analysis.groups[:5],
        status_distribution=status_dist,
        risk_distribution=risk_dist,
    )


# PayPal Sandbox Routes
class PayPalOrderRequest(BaseModel):
    amount: float = Field(..., gt=0)
    currency: str = "USD"


class PayPalCaptureRequest(BaseModel):
    order_id: str


@app.get("/paypal/status")
def paypal_status():
    """Checks whether PayPal Sandbox credentials are configured."""
    return get_paypal_credentials_status()


@app.post("/paypal/create-order")
async def paypal_create_order(request: PayPalOrderRequest):
    """Creates a payment order in PayPal Sandbox."""
    try:
        return await create_sandbox_order(amount=request.amount, currency=request.currency)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/paypal/capture-order")
async def paypal_capture_order(request: PayPalCaptureRequest):
    """Captures an approved PayPal order in Sandbox."""
    try:
        return await capture_sandbox_order(order_id=request.order_id)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc))


# ==============================================================================
# MACHINE LEARNING, DEEP LEARNING & PYG GRAPH ANALYTICS ROUTES
# ==============================================================================

class GraphMLParams(BaseModel):
    k_clusters: Optional[int] = Field(None, ge=2, le=10)
    dbscan_eps: float = Field(1.6, gt=0.1, le=10.0)
    dbscan_min_samples: int = Field(3, ge=2, le=20)


@app.get("/ml/catalog")
def ml_catalog():
    """Returns real benchmark metrics, trained model statuses, and sample payloads for all ML & DL models."""
    catalog = get_ml_catalog()
    catalog["graph_neural_network"] = get_gnn_metadata()
    return catalog


@app.post("/ml/predict/{model_name}")
def ml_predict_specific(model_name: str, transaction: Dict[str, float]):
    """Run transaction fraud/anomaly inference using a selected ML or Deep Learning model."""
    try:
        return predict_with_model(transaction, model_name)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    except FileNotFoundError as exc:
        raise HTTPException(status_code=503, detail=str(exc))


@app.post("/ml/compare-transaction")
def ml_compare_transaction(transaction: Dict[str, float]):
    """Compare all 5 trained transaction-level ML/DL models simultaneously on one transaction."""
    try:
        return compare_transaction_models(transaction)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


@app.get("/ml/graph-analytics")
def ml_graph_analytics_get(
    k_clusters: Optional[int] = Query(None, ge=2, le=10),
    dbscan_eps: float = Query(1.6, gt=0.1, le=10.0),
    dbscan_min_samples: int = Query(3, ge=2, le=20),
):
    """Runs NetworkX + K-Means + DBSCAN + Account Isolation Forest + PyTorch Geometric GNN on active dataset."""
    records = get_active_transactions()
    return run_graph_ml_analytics(
        transactions=records,
        k_clusters=k_clusters,
        dbscan_eps=dbscan_eps,
        dbscan_min_samples=dbscan_min_samples,
    )


@app.post("/ml/graph-analytics/run")
def ml_graph_analytics_post(params: GraphMLParams):
    """Runs interactive Graph ML clustering & PyTorch Geometric GNN scoring with tuned hyperparameters."""
    records = get_active_transactions()
    return run_graph_ml_analytics(
        transactions=records,
        k_clusters=params.k_clusters,
        dbscan_eps=params.dbscan_eps,
        dbscan_min_samples=params.dbscan_min_samples,
    )


# ==============================================================================
# MODULE 1: SHAP EXPLAINABLE AI (XAI) ROUTES
# ==============================================================================

class ExplainabilityPredictRequest(BaseModel):
    model_name: str = Field("xgboost", description="xgboost, random_forest, or logistic_regression")
    transaction: Dict[str, float]


class ExplainabilityTransactionRequest(BaseModel):
    model_name: str = Field("xgboost")
    transaction_features: Optional[Dict[str, float]] = None


@app.get("/explainability/summary/{model_name}")
def explainability_global_summary(model_name: str, refresh: bool = Query(False)):
    """Returns global SHAP feature importance and beeswarm summary distributions."""
    try:
        return get_global_shap_summary(model_name, force_recompute=refresh)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    except FileNotFoundError as exc:
        raise HTTPException(status_code=503, detail=str(exc))


@app.post("/explainability/predict")
def explainability_predict_transaction(payload: ExplainabilityPredictRequest):
    """Predict fraud & generate exact SHAP waterfall and feature contribution explanations."""
    try:
        return explain_transaction_prediction(payload.transaction, model_name=payload.model_name)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    except FileNotFoundError as exc:
        raise HTTPException(status_code=503, detail=str(exc))


@app.post("/explainability/transaction/{transaction_id}")
def explainability_by_transaction_id(
    transaction_id: str,
    payload: Optional[ExplainabilityTransactionRequest] = None,
):
    """Generates SHAP explanation for an active dataset transaction by ID."""
    model_name = payload.model_name if payload else "xgboost"
    tx_feats = payload.transaction_features if payload else None
    try:
        return explain_graph_transaction_by_id(
            transaction_id=transaction_id,
            model_name=model_name,
            transaction_features=tx_feats,
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


# ==============================================================================
# MODULE 2: NEO4J FRAUD RING VISUALIZATION & GRAPH QUERY ROUTES
# ==============================================================================

@app.get("/graph/overview")
def graph_overview():
    """Returns Neo4j/synced graph entity counts, relationships, nodes, edges, and Cypher queries."""
    return neo4j_service.get_overview()


@app.get("/graph/accounts/{account_id}")
def graph_account_details(account_id: str):
    """Retrieves Neo4j account/merchant profile, GNN/NetworkX risk scores, and connections."""
    try:
        return neo4j_service.get_account_details(account_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@app.get("/graph/fraud-rings")
def graph_fraud_rings():
    """Discovers circular cycles, high-frequency bursts, intermediary funnels, and DBSCAN clusters."""
    return neo4j_service.get_fraud_rings()


@app.get("/graph/suspicious-transactions")
def graph_suspicious_transactions():
    """Lists suspicious Transaction nodes enriched with risk labels and patterns."""
    return neo4j_service.get_suspicious_transactions()


@app.post("/graph/sync")
def graph_sync():
    """Imports and syncs active transactions + ML/GNN risk scores into Neo4j."""
    return neo4j_service.sync_transactions()


# Static files and Single-Page Application (SPA) serving for unified deployment
if FRONTEND_DIST_DIR.exists():
    if (FRONTEND_DIST_DIR / "assets").exists():
        app.mount("/assets", StaticFiles(directory=str(FRONTEND_DIST_DIR / "assets")), name="assets")

    @app.get("/{full_path:path}")
    def serve_frontend_spa(full_path: str):
        # Prevent intercepting backend API/docs routes while allowing SPA client routes like /dashboard
        if full_path == "api" or full_path.startswith((
            "api/",
            "docs",
            "openapi.json",
            "health",
            "fraud/",
            "graph/",
            "dashboard/summary",
            "paypal/",
            "ml/",
            "explainability/",
            "ai/",
        )):
            raise HTTPException(status_code=404, detail="Not Found")
        target_file = FRONTEND_DIST_DIR / full_path
        if full_path and target_file.is_file():
            return FileResponse(str(target_file))
        return FileResponse(str(FRONTEND_DIST_DIR / "index.html"), headers=_SPA_NO_CACHE_HEADERS)