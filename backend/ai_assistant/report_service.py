"""
Structured Investigation Report & PDF Export Service for FraudRing AI.

Generates comprehensive, auditable reports separating:
1. Observed Graph & Transaction Evidence
2. ML, Deep Learning, GNN & SHAP Model Assessments
3. Investigative Risk Assessment & Recommended Next Steps
"""
import io
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from backend.services.explainability_service import explain_graph_transaction_by_id, explain_transaction_prediction
from backend.services.fraud_service import compare_transaction_models, get_ml_catalog
from backend.services.graph_fraud_service import graph_fraud_engine
from backend.services.graph_ml_service import run_graph_ml_analytics
from backend.services.neo4j_service import neo4j_service
from backend.services.transaction_data_service import get_active_transactions

# In-memory cache of generated reports for instant PDF download by report_id
_REPORT_CACHE: Dict[str, Dict[str, Any]] = {}


def generate_investigation_report(
    target_id: Optional[str] = None,
    scope: str = "full",
) -> Dict[str, Any]:
    """Compile a structured fraud investigation report backed by live data, ML, SHAP, and Neo4j/NetworkX."""
    records = get_active_transactions()
    analysis = graph_fraud_engine.analyze(records)
    graph_ml = run_graph_ml_analytics(records)
    overview = neo4j_service.get_overview()
    catalog = get_ml_catalog()

    report_id = f"RPT-{uuid.uuid4().hex[:8].upper()}"
    generated_at = datetime.now(timezone.utc).isoformat()

    # Select focus group/account/transaction
    focused_group = None
    focused_tx_exp = None
    focused_account = None

    if target_id:
        t_clean = target_id.strip()
        focused_group = next((g for g in analysis.groups if g.group_id == t_clean), None)
        if any(t.transaction_id == t_clean for t in records):
            focused_tx_exp = explain_graph_transaction_by_id(t_clean)
        elif any(n["account_id"] == t_clean for n in overview.get("nodes", [])):
            focused_account = neo4j_service.get_account_details(t_clean)
            if focused_account.get("outgoing_transactions"):
                first_tx = focused_account["outgoing_transactions"][0]["transaction_id"]
                focused_tx_exp = explain_graph_transaction_by_id(first_tx)
            elif focused_account.get("incoming_transactions"):
                first_tx = focused_account["incoming_transactions"][0]["transaction_id"]
                focused_tx_exp = explain_graph_transaction_by_id(first_tx)

    if focused_group is None and analysis.groups:
        focused_group = analysis.groups[0]
    if focused_tx_exp is None and focused_group and focused_group.transactions:
        focused_tx_exp = explain_graph_transaction_by_id(focused_group.transactions[0])

    # Run live 5-model ML comparison on anonymized fraud test vector for tabular ML benchmark verification
    fraud_sample = catalog.get("tabular_benchmark", {}).get("samples", {}).get("fraud")
    ml_comparison = compare_transaction_models(fraud_sample) if fraud_sample else None
    shap_xgb_fraud = explain_transaction_prediction(fraud_sample, "xgboost") if fraud_sample else None

    top_gnn_accounts = [a for a in graph_ml.get("accounts", []) if a.get("gnn_flagged")][:8]

    groups_summary = [
        {
            "group_id": g.group_id,
            "risk_score": g.risk_score,
            "risk_level": g.risk_level,
            "status": g.status.value,
            "accounts_count": len(g.accounts),
            "transactions_count": len(g.transactions),
            "total_volume": g.total_volume,
            "patterns": [p.title for p in g.patterns],
            "summary_narrative": g.summary_narrative,
            "suggested_steps": g.suggested_steps,
        }
        for g in analysis.groups
    ]

    executive_summary = (
        f"Analyzed {analysis.summary.total_transactions} transactions across {analysis.summary.total_accounts} entities "
        f"({overview['summary']['accounts_count']} Accounts, {overview['summary']['merchants_count']} Merchants). "
        f"Identified {analysis.summary.suspicious_groups_count} potentially coordinated groups "
        f"({analysis.summary.high_or_critical_groups_count} High/Critical) involving "
        f"${analysis.summary.total_suspicious_volume:,.2f} total transfer volume. "
        f"GraphSAGE GNN flagged {graph_ml['gnn']['flagged_accounts_count']} high-risk accounts, while DBSCAN "
        f"isolated {graph_ml['dbscan']['noise_outliers_count']} density outliers across {graph_ml['dbscan']['clusters_found']} clusters. "
        f"Notice: All findings indicate elevated investigative risk, not proven financial crime."
    )

    report = {
        "report_id": report_id,
        "generated_at": generated_at,
        "scope": scope,
        "target_id": target_id or (focused_group.group_id if focused_group else "FULL_NETWORK"),
        "disclaimer": (
            "Distinction Notice: Transaction records & graph topology reflect observed dataset facts; "
            "ML probabilities, SHAP attributions, GNN risk scores, and AI recommendations are probabilistic decision-support assessments."
        ),
        "investigation_summary": executive_summary,
        "network_metrics": analysis.summary.model_dump(),
        "neo4j_schema_counts": overview["summary"],
        "focused_group": focused_group.model_dump() if focused_group else None,
        "focused_account": focused_account,
        "all_suspicious_groups": groups_summary,
        "ml_model_benchmark": {
            name: info["metrics"]
            for name, info in catalog.get("tabular_benchmark", {}).get("models", {}).items()
        },
        "ml_live_comparison_sample": ml_comparison,
        "shap_transaction_explanation": focused_tx_exp,
        "shap_tabular_reference": shap_xgb_fraud,
        "top_gnn_accounts": top_gnn_accounts,
        "clustering_summary": {
            "kmeans_k": graph_ml["kmeans"]["optimal_k"],
            "kmeans_silhouette": graph_ml["kmeans"]["silhouette_score"],
            "dbscan_clusters": graph_ml["dbscan"]["clusters_found"],
            "dbscan_outliers": graph_ml["dbscan"]["noise_outliers_count"],
        },
        "recommended_next_steps": focused_group.suggested_steps if focused_group else [
            "1. Review highest-risk flagged groups and verify counterparty KYC.",
            "2. Place temporary hold on rapidly dispersing intermediary accounts.",
            "3. File Suspicious Activity Report (SAR) if commercial rationale is absent.",
        ],
    }

    _REPORT_CACHE[report_id] = report
    return report


def get_cached_report(report_id: str) -> Optional[Dict[str, Any]]:
    return _REPORT_CACHE.get(report_id)


def render_report_pdf_bytes(report: Dict[str, Any]) -> bytes:
    """Render a clean multi-section investigation report PDF using ReportLab."""
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=letter,
        leftMargin=42,
        rightMargin=42,
        topMargin=42,
        bottomMargin=42,
    )
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "ReportTitle",
        parent=styles["Heading1"],
        fontSize=18,
        textColor=colors.HexColor("#0f172a"),
        spaceAfter=6,
    )
    h2_style = ParagraphStyle(
        "SectionH2",
        parent=styles["Heading2"],
        fontSize=12.5,
        textColor=colors.HexColor("#0369a1"),
        spaceBefore=12,
        spaceAfter=6,
    )
    body_style = ParagraphStyle(
        "Body",
        parent=styles["Normal"],
        fontSize=9.5,
        leading=13.5,
        textColor=colors.HexColor("#1e293b"),
    )
    note_style = ParagraphStyle(
        "Note",
        parent=styles["Normal"],
        fontSize=8.5,
        leading=11.5,
        textColor=colors.HexColor("#475569"),
    )

    story = []
    story.append(Paragraph("FraudRing AI - Formal Fraud Investigation Report", title_style))
    story.append(
        Paragraph(
            f"<b>Report ID:</b> {report['report_id']} &nbsp;|&nbsp; "
            f"<b>Target:</b> {report['target_id']} &nbsp;|&nbsp; "
            f"<b>Generated:</b> {report['generated_at'][:19]}Z",
            note_style,
        )
    )
    story.append(Spacer(1, 8))
    story.append(Paragraph(f"<i>{report['disclaimer']}</i>", note_style))
    story.append(Spacer(1, 10))

    # 1. Executive Summary
    story.append(Paragraph("1. Investigation Summary", h2_style))
    story.append(Paragraph(report["investigation_summary"], body_style))

    # 2. Network & Neo4j Statistics Table
    story.append(Paragraph("2. Observed Graph & Neo4j Entity Telemetry", h2_style))
    nm = report["network_metrics"]
    ns = report["neo4j_schema_counts"]
    stats_data = [
        ["Metric", "Observed Value", "Metric", "Observed Value"],
        ["Transactions Analyzed", str(nm["total_transactions"]), "Account Nodes", str(ns["accounts_count"])],
        ["Merchant Nodes", str(ns["merchants_count"]), "Suspicious Groups", str(nm["suspicious_groups_count"])],
        ["Flagged Transactions", str(nm["suspicious_transactions_count"]), "Volume at Risk", f"${nm['total_suspicious_volume']:,.2f}"],
        ["K-Means Segments", str(report["clustering_summary"]["kmeans_k"]), "DBSCAN Outliers", str(report["clustering_summary"]["dbscan_outliers"])],
    ]
    tbl = Table(stats_data, colWidths=[130, 120, 130, 120])
    tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0f172a")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#f8fafc")),
                ("PADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    story.append(tbl)

    # 3. Suspicious Groups Discovered
    story.append(Paragraph("3. Coordinated Fraud Rings & Heuristic Risk Assessment", h2_style))
    grp_rows = [["Group ID", "Risk Score", "Status", "Accounts", "Volume", "Patterns"]]
    for g in report.get("all_suspicious_groups", [])[:8]:
        grp_rows.append(
            [
                g["group_id"],
                f"{g['risk_score']} ({g['risk_level']})",
                g["status"],
                str(g["accounts_count"]),
                f"${g['total_volume']:,.0f}",
                ", ".join(g["patterns"][:2]),
            ]
        )
    gtbl = Table(grp_rows, colWidths=[78, 86, 75, 50, 68, 143])
    gtbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0369a1")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 7.8),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                ("PADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    story.append(gtbl)

    # 4. SHAP Explanation
    shap_exp = report.get("shap_transaction_explanation")
    if shap_exp:
        story.append(Paragraph("4. SHAP Explainable AI Attribution", h2_style))
        story.append(Paragraph(shap_exp.get("explanation_summary", ""), body_style))
        story.append(Spacer(1, 4))
        pos = shap_exp.get("top_positive_drivers", [])[:4]
        if pos:
            pos_str = ", ".join(f"{d['feature']}={d['value']} ({d['shap_value']:+.4f})" for d in pos)
            story.append(Paragraph(f"<b>Top Risk-Increasing Drivers:</b> {pos_str}", note_style))

    # 5. PyG GNN High-Risk Accounts
    gnn_accs = report.get("top_gnn_accounts", [])
    if gnn_accs:
        story.append(Paragraph("5. Top Accounts Flagged by PyTorch Geometric GNN", h2_style))
        acc_rows = [["Account ID", "GNN Fraud Prob", "In / Out Deg", "Passthrough Ratio", "PageRank"]]
        for a in gnn_accs[:6]:
            acc_rows.append(
                [
                    a["account_id"],
                    f"{a.get('gnn_fraud_percent', 0)}%",
                    f"{a['in_degree']} / {a['out_degree']}",
                    str(a["passthrough_ratio"]),
                    str(a["pagerank"]),
                ]
            )
        atbl = Table(acc_rows, colWidths=[140, 90, 80, 100, 90])
        atbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTSIZE", (0, 0), (-1, -1), 8),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                    ("PADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        story.append(atbl)

    # 6. Recommended Next Investigative Steps
    story.append(Paragraph("6. Recommended Next Investigative Steps", h2_style))
    for step in report.get("recommended_next_steps", []):
        story.append(Paragraph(f"&bull; {step}", body_style))

    doc.build(story)
    return buffer.getvalue()
