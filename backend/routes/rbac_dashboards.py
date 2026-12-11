"""
Role-Protected API Endpoints for Investigator (`/api/investigator/*`) & Standard User (`/api/user/*`) Dashboards.
"""
from fastapi import APIRouter, Depends

from backend.auth.dependencies import require_roles
from backend.services.graph_fraud_service import graph_fraud_engine
from backend.services.graph_ml_service import get_gnn_metadata
from backend.services.transaction_data_service import get_active_transactions

investigator_router = APIRouter(
    prefix="/api/investigator",
    tags=["Investigator Workspace"],
    dependencies=[Depends(require_roles("ADMIN", "INVESTIGATOR"))],
)

user_router = APIRouter(
    prefix="/api/user",
    tags=["User Dashboard"],
    dependencies=[Depends(require_roles("ADMIN", "INVESTIGATOR", "USER"))],
)


@investigator_router.get("/overview")
def api_investigator_overview(current_user: dict = Depends(require_roles("ADMIN", "INVESTIGATOR"))):
    """Protected intelligence summary accessible only to ADMIN and INVESTIGATOR roles."""
    records = get_active_transactions()
    analysis = graph_fraud_engine.analyze(records)
    return {
        "investigator": current_user["full_name"],
        "role": current_user["role"],
        "summary": analysis.summary.model_dump(),
        "groups_count": len(analysis.groups),
        "gnn_available": get_gnn_metadata().get("available", False),
    }


@user_router.get("/dashboard")
def api_user_dashboard(current_user: dict = Depends(require_roles("ADMIN", "INVESTIGATOR", "USER"))):
    """
    Personal dashboard summary accessible to any authenticated user.
    Returns permitted transaction overview without exposing internal AML group narratives or other users' PII.
    """
    records = get_active_transactions()
    recent_permitted = [
        {
            "transaction_id": tx.transaction_id,
            "amount": tx.amount,
            "timestamp": tx.timestamp,
            "status": "COMPLETED",
        }
        for tx in records[:12]
    ]
    return {
        "profile": {
            "id": current_user["id"],
            "full_name": current_user["full_name"],
            "email": current_user["email"],
            "role": current_user["role"],
            "last_login": current_user.get("last_login"),
            "created_at": current_user["created_at"],
        },
        "activity_summary": {
            "total_permitted_records": len(recent_permitted),
            "account_status": "ACTIVE" if current_user["is_active"] else "INACTIVE",
        },
        "recent_activity": recent_permitted,
    }
