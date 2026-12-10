"""
Configurable LLM Provider Abstraction for FraudRing AI Investigation Assistant.

Supports switching between:
- Google Gemini (`LLM_PROVIDER=gemini`, requires `GEMINI_API_KEY`)
- OpenAI GPT (`LLM_PROVIDER=openai`, requires `OPENAI_API_KEY`)
- Grounded Local Tool-Orchestrator (`LLM_PROVIDER=local` or automatic fallback when no external key is set)

All providers enforce read-only tool calling and grounded response synthesis.
"""
import json
import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from dotenv import load_dotenv

from backend.ai_assistant.prompt_templates import (
    SYSTEM_PROMPT,
    format_grounded_context_block,
    sanitize_untrusted_text,
)
from backend.ai_assistant.tool_registry import TOOL_DEFINITIONS, execute_tool

PROJECT_ROOT = Path(__file__).resolve().parents[2]
load_dotenv(PROJECT_ROOT / ".env")


class BaseLLMProvider:
    provider_name: str = "base"
    model_name: str = "base"

    def generate_with_tools(
        self,
        user_query: str,
        history: List[Dict[str, str]],
        rag_docs: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        raise NotImplementedError


def _select_tools_for_query(query: str) -> List[Tuple[str, Dict[str, Any]]]:
    """Deterministic NLP intent + entity router selecting the relevant read-only tools."""
    q = query.lower()
    planned: List[Tuple[str, Dict[str, Any]]] = []

    # Extract transaction or account or group IDs from query
    tx_match = re.search(r"\b(TX_[A-Z0-9_]+|TXN[-_][A-Z0-9_]+)\b", query, flags=re.IGNORECASE)
    acc_match = re.search(r"\b(ACC_[A-Z0-9_]+|A\d{2,5})\b", query, flags=re.IGNORECASE)
    grp_match = re.search(r"\b(GRP_[A-Z0-9_]+)\b", query, flags=re.IGNORECASE)

    # 1. Explicit Report request
    if any(k in q for k in ("report", "pdf", "dossier", "sar", "summary report")):
        target = None
        scope = "full"
        if grp_match:
            target, scope = grp_match.group(1).upper(), "group"
        elif acc_match:
            target, scope = acc_match.group(1).upper(), "account"
        elif tx_match:
            target, scope = tx_match.group(1).upper(), "transaction"
        planned.append(("generate_investigation_report", {"target_id": target, "scope": scope}))
        return planned

    # 2. Specific Transaction ID inquiry or SHAP explanation
    if tx_match:
        tid = tx_match.group(1).upper()
        planned.append(("get_transaction_details", {"transaction_id": tid}))
        if any(k in q for k in ("shap", "why", "explain", "flag", "feature", "contribut", "reason")):
            model_choice = "random_forest" if "random forest" in q else ("logistic_regression" if "logistic" in q else "xgboost")
            planned.append(("explain_transaction_with_shap", {"transaction_id": tid, "model_name": model_choice}))
        else:
            planned.append(("predict_transaction_fraud", {"transaction_id": tid}))

    # 3. Account inquiry
    if acc_match:
        aid = acc_match.group(1).upper()
        planned.append(("get_account_risk", {"account_id": aid}))
        planned.append(("find_connected_accounts", {"account_id": aid}))

    # 4. ML Comparison / Random Forest vs XGBoost / Model performance
    if any(k in q for k in ("compare", "random forest", "xgboost", "logistic regression", "isolation forest", "autoencoder", "ml ", "model performance")):
        planned.append(("compare_ml_models", {"sample_preset": "legitimate" if "legitimate" in q else "fraud"}))
        if any(k in q for k in ("shap", "feature", "explain", "reduce", "contribut")):
            if "random forest" in q:
                planned.append(("explain_transaction_with_shap", {"model_name": "random_forest", "sample_preset": "fraud"}))
            if "xgboost" in q or "random forest" not in q:
                planned.append(("explain_transaction_with_shap", {"model_name": "xgboost", "sample_preset": "fraud"}))

    # 5. General SHAP question without explicit TX ID
    elif any(k in q for k in ("shap", "feature import", "waterfall", "reduced the fraud", "contributed most")):
        model_choice = "random_forest" if "random forest" in q else ("logistic_regression" if "logistic" in q else "xgboost")
        planned.append(("explain_transaction_with_shap", {"model_name": model_choice, "sample_preset": "fraud"}))

    # 6. Highest-risk transactions inquiry
    if any(k in q for k in ("highest-risk transaction", "highest risk transaction", "suspicious transaction", "top transaction")):
        planned.append(("find_connected_accounts", {}))
        planned.append(("compare_ml_models", {"sample_preset": "fraud"}))

    # 7. Fraud ring / connections / Neo4j / intermediary / cluster inquiry
    if any(k in q for k in ("fraud ring", "ring", "circular", "smurf", "cluster", "dbscan", "intermediary", "connected", "neo4j", "path", "highest risk", "highest-risk", "gnn", "graphsage")):
        planned.append(("discover_fraud_rings", {}))
        planned.append(("get_graph_statistics", {}))
        if not acc_match and "connect" in q:
            planned.append(("find_connected_accounts", {}))

    # Deduplicate while preserving order; fallback to graph stats + discover rings
    seen = set()
    unique_planned = []
    for name, args in planned:
        sig = (name, json.dumps(args, sort_keys=True))
        if sig not in seen:
            seen.add(sig)
            unique_planned.append((name, args))

    if not unique_planned:
        unique_planned = [
            ("get_graph_statistics", {}),
            ("discover_fraud_rings", {}),
        ]
    return unique_planned


class LocalGroundedProvider(BaseLLMProvider):
    """
    Zero-API-key grounded investigative engine.
    Selects and invokes actual backend ML, SHAP, Neo4j/NetworkX, and Report tools,
    then formats retrieved facts and assessments without fabricating outputs.
    """

    provider_name = "local_grounded"
    model_name = "FraudRing Tool-Orchestrator v1"

    def generate_with_tools(
        self,
        user_query: str,
        history: List[Dict[str, str]],
        rag_docs: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        planned = _select_tools_for_query(user_query)
        tool_traces = []
        raw_results: Dict[str, Any] = {}

        for tool_name, args in planned:
            res = execute_tool(tool_name, args)
            tool_traces.append({"tool": tool_name, "args": args, "result": res})
            raw_results[tool_name] = res

        sections: List[str] = []

        # Report generation output
        if "generate_investigation_report" in raw_results:
            rpt = raw_results["generate_investigation_report"]
            nm = rpt["network_metrics"]
            sections.append(f"### 📋 Formal Investigation Report `{rpt['report_id']}` Generated")
            sections.append(f"**Observed Network Evidence:** {rpt['investigation_summary']}")
            sections.append(
                f"- **Transactions Analyzed:** `{nm['total_transactions']}` | **Flagged Transactions:** `{nm['suspicious_transactions_count']}`\n"
                f"- **Coordinated Groups:** `{nm['suspicious_groups_count']}` (`{nm['high_or_critical_groups_count']}` High/Critical)\n"
                f"- **Volume at Risk:** `${nm['total_suspicious_volume']:,.2f}`\n"
                f"- **Clustering:** K-Means `k={rpt['clustering_summary']['kmeans_k']}` | DBSCAN `{rpt['clustering_summary']['dbscan_outliers']}` outliers"
            )
            if rpt.get("shap_transaction_explanation"):
                se = rpt["shap_transaction_explanation"]
                sections.append(f"**Model & SHAP Assessment:** {se['explanation_summary']}")
            steps = "\n".join(f"- {s}" for s in rpt.get("recommended_next_steps", []))
            sections.append(f"**Recommended Next Investigation Steps:**\n{steps}")
            sections.append(f"*Downloadable PDF ready via Report ID `{rpt['report_id']}`.*")

        # Transaction lookup output
        if "get_transaction_details" in raw_results:
            td = raw_results["get_transaction_details"]
            if not td.get("found", True):
                samples = ", ".join(f"`{x}`" for x in td.get("available_flagged_transactions", []))
                sections.append(
                    f"### 🔎 Transaction Lookup Notice\n"
                    f"{td['message']}\n\n"
                    f"**Actual Flagged Transactions Available in Active Dataset:** {samples}"
                )
            else:
                tx = td["transaction"]
                status_str = "**FLAGGED IN NETWORK ANALYSIS**" if td["is_flagged"] else "Not flagged in graph rings"
                grp_str = ", ".join(f"`{g['group_id']}` ({g['risk_score']}/100 {g['risk_level']})" for g in td["involved_groups"]) or "None"
                sections.append(
                    f"### 💳 Transaction Evidence: `{tx['transaction_id']}`\n"
                    f"- **Route:** `{tx['sender_id']}` → `{tx['receiver_id']}`\n"
                    f"- **Amount:** `${tx['amount']:,.2f}` | **Timestamp:** `{tx['timestamp']}`\n"
                    f"- **Graph Status:** {status_str} | **Associated Rings:** {grp_str}"
                )

        # SHAP explanation output
        if "explain_transaction_with_shap" in raw_results:
            sh = raw_results["explain_transaction_with_shap"]
            if sh.get("found", True) and "explanation_summary" in sh:
                pos_lines = "\n".join(
                    f"  - `{d['feature']}` = `{d['value']}` → **`{d['shap_value']:+.4f}`** (pushes risk UP)"
                    for d in sh.get("top_positive_drivers", [])[:4]
                ) or "  - None"
                neg_lines = "\n".join(
                    f"  - `{d['feature']}` = `{d['value']}` → **`{d['shap_value']:+.4f}`** (reduces risk)"
                    for d in sh.get("top_negative_drivers", [])[:4]
                ) or "  - None"
                sections.append(
                    f"### ✨ SHAP Explanation ({sh['model_name']} — {sh['explainer_type']})\n"
                    f"- **Prediction:** `{sh['prediction']}` | **Fraud Risk Score:** `{sh['risk_score']}/100` | **Confidence:** `{sh['model_confidence_percent']}%`\n"
                    f"- **Model Assessment:** {sh['explanation_summary']}\n"
                    f"- **Top Features Increasing Fraud Probability:**\n{pos_lines}\n"
                    f"- **Top Features Reducing Fraud Probability:**\n{neg_lines}"
                )

        # Model Comparison output
        if "compare_ml_models" in raw_results:
            cmp = raw_results["compare_ml_models"]
            rows_md = [
                "| Model | Paradigm | PR-AUC | ROC-AUC | F1 |",
                "| :--- | :--- | :---: | :---: | :---: |",
            ]
            for m in cmp["models"].values():
                met = m["metrics"]
                rows_md.append(f"| {m['name']} | {m['category']} | {met['pr_auc']} | {met['roc_auc']} | {met['f1']} |")
            sections.append(
                f"### 🤖 Trained ML & Deep Learning Comparison (`{cmp['benchmark_dataset']}`, {cmp['test_rows']:,} test rows)\n"
                + "\n".join(rows_md)
            )
            if cmp.get("live_comparison"):
                lc = cmp["live_comparison"]
                votes = " | ".join(
                    f"**{r['model_type']}**: `{r['prediction']}` ({r['fraud_probability_percent']}%)"
                    for r in lc["results"]
                )
                sections.append(
                    f"- **Live Inference on `{cmp['live_sample_preset']}` benchmark sample:** {votes}\n"
                    f"- **Consensus:** `{lc['consensus']}` ({lc['flagged_votes']}/{lc['models_evaluated']} flagged)"
                )

        # Account Risk output
        if "get_account_risk" in raw_results:
            ar = raw_results["get_account_risk"]
            if ar.get("found") is False:
                top_acc = ", ".join(f"`{a['account_id']}` ({a['risk_score']} pts)" for a in ar.get("highest_risk_accounts", []))
                sections.append(
                    f"### ⚠️ Account Lookup Notice\n{ar['message']}\n\n**Highest-Risk Accounts in Active Network:** {top_acc}"
                )
            else:
                acc = ar["account"]
                cps = ", ".join(f"`{c['account_id']}` ({'/'.join(c['relationships'])})" for c in ar["counterparties"][:6])
                db_str = "Outlier (-1)" if acc["dbscan_outlier"] else f"Cluster {acc['dbscan_cluster']}"
                sections.append(
                    f"### 🏦 Account Intelligence: `{acc['account_id']}` ({acc['entity_type']})\n"
                    f"- **Combined Risk Score:** `{acc['risk_score']}/100` (`{acc['risk_level']}`)\n"
                    f"- **PyTorch Geometric GNN Risk:** `{acc.get('gnn_fraud_percent', 'N/A')}%` | **PageRank:** `{acc['pagerank']}`\n"
                    f"- **Clustering:** K-Means Segment `#{acc['kmeans_segment']}` (`{acc['kmeans_label']}`) | DBSCAN: `{db_str}`\n"
                    f"- **Cash Flow:** Inflow `${acc['total_inflow']:,.2f}` (`{acc['in_degree']}` in) / Outflow `${acc['total_outflow']:,.2f}` (`{acc['out_degree']}` out)\n"
                    f"- **Connected Counterparties ({len(ar['counterparties'])}):** {cps}"
                )

        # Connected Accounts / Top Suspicious Paths
        if "find_connected_accounts" in raw_results and "get_account_risk" not in raw_results:
            fc = raw_results["find_connected_accounts"]
            if fc.get("scope") == "full_network_connections":
                top_paths = "\n".join(
                    f"  - `{t['transaction_id']}`: `{t['sender_id']}` → `{t['receiver_id']}` (**${t['amount']:,.2f}**) | `{', '.join(t['patterns'])}`"
                    for t in fc.get("top_suspicious_paths", [])[:5]
                )
                sections.append(f"### 🕸️ Top Suspicious Transaction Paths & Connections\n{top_paths}")

        # Graph Statistics & Fraud Rings
        if "discover_fraud_rings" in raw_results:
            fr = raw_results["discover_fraud_rings"]
            rings_md = "\n".join(
                f"  - **`{g['group_id']}`** (`{g['risk_level']}` — `{g['risk_score']}/100`): `{len(g['accounts'])}` accounts, `${g['total_volume']:,.2f}` | Patterns: {', '.join(p['title'] for p in g['patterns'])}"
                for g in fr.get("coordinated_fraud_rings", [])
            )
            sections.append(
                f"### 🚨 Discovered Coordinated Fraud Rings ({len(fr.get('coordinated_fraud_rings', []))})\n{rings_md}"
            )

        if "get_graph_statistics" in raw_results:
            gs = raw_results["get_graph_statistics"]
            sm = gs["summary"]
            top_hi = ", ".join(
                f"`{a['account_id']}` (`{a['risk_score']}` pts, GNN `{a['gnn_fraud_percent']}%`)"
                for a in gs["highest_risk_accounts"][:4]
            )
            sections.append(
                f"### 📊 Network & Graph Telemetry (`{gs['backend_mode']}`)\n"
                f"- **Entities:** `{sm['accounts_count']}` Accounts, `{sm['merchants_count']}` Merchants, `{sm['transactions_count']}` Transactions\n"
                f"- **Highest-Risk Accounts:** {top_hi}\n"
                f"- **PyG GraphSAGE GNN Flagged:** `{gs['gnn_flagged_accounts_count']}` accounts | **DBSCAN Outliers:** `{gs['dbscan_summary']['noise_outliers_count']}`"
            )

        # Retrieved RAG Knowledge Citation
        if rag_docs:
            src_list = ", ".join(f"`{d['source']}`" for d in rag_docs)
            sections.append(
                f"---\n**📚 Retrieved Knowledge Context (RAG / ChromaDB):** {src_list}\n"
                f"> *Risk Assessment Disclaimer: Automated ML scores, GNN probabilities, and graph heuristics highlight investigative risk indicators only—not confirmed proof of fraud.*"
            )

        return {
            "provider": self.provider_name,
            "model": self.model_name,
            "answer": "\n\n".join(sections),
            "tool_traces": tool_traces,
        }


class GeminiProvider(BaseLLMProvider):
    """Google Gemini LLM provider with live tool calling via `google-genai`."""

    provider_name = "gemini"

    def __init__(self, api_key: str, model_name: Optional[str] = None):
        from google import genai

        self.client = genai.Client(api_key=api_key)
        self.model_name = model_name or os.getenv("LLM_MODEL", "gemini-2.5-flash")

    def generate_with_tools(
        self,
        user_query: str,
        history: List[Dict[str, str]],
        rag_docs: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        from google.genai import types

        declarations = [
            types.FunctionDeclaration(
                name=t["name"],
                description=t["description"],
                parameters_json_schema=t["parameters"],
            )
            for t in TOOL_DEFINITIONS
        ]
        tool_config = types.GenerateContentConfig(
            system_instruction=SYSTEM_PROMPT,
            tools=[types.Tool(function_declarations=declarations)],
            temperature=0.2,
        )

        rag_summary = "\n".join(
            f"- [{d['source']}] {sanitize_untrusted_text(d['content'], 400)}" for d in rag_docs
        )
        prompt_text = (
            f"<retrieved_documentation>\n{rag_summary}\n</retrieved_documentation>\n\n"
            f"Investigator Question: {sanitize_untrusted_text(user_query, 1500)}"
        )

        contents = [types.Content(role="user", parts=[types.Part.from_text(text=prompt_text)])]
        tool_traces = []

        for _ in range(4):
            response = self.client.models.generate_content(
                model=self.model_name,
                contents=contents,
                config=tool_config,
            )
            fn_calls = response.function_calls
            if not fn_calls:
                return {
                    "provider": self.provider_name,
                    "model": self.model_name,
                    "answer": response.text or "No response generated.",
                    "tool_traces": tool_traces,
                }

            contents.append(response.candidates[0].content)
            fn_response_parts = []
            for call in fn_calls:
                args = dict(call.args or {})
                result = execute_tool(call.name, args)
                tool_traces.append({"tool": call.name, "args": args, "result": result})
                fn_response_parts.append(
                    types.Part.from_function_response(name=call.name, response={"result": result})
                )
            contents.append(types.Content(role="user", parts=fn_response_parts))

        return {
            "provider": self.provider_name,
            "model": self.model_name,
            "answer": "Tool loop limit reached before final synthesis.",
            "tool_traces": tool_traces,
        }


class OpenAIProvider(BaseLLMProvider):
    """OpenAI GPT LLM provider with live function tool calling."""

    provider_name = "openai"

    def __init__(self, api_key: str, model_name: Optional[str] = None):
        from openai import OpenAI

        self.client = OpenAI(api_key=api_key)
        self.model_name = model_name or os.getenv("LLM_MODEL", "gpt-4o-mini")

    def generate_with_tools(
        self,
        user_query: str,
        history: List[Dict[str, str]],
        rag_docs: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        tools = [
            {
                "type": "function",
                "function": {
                    "name": t["name"],
                    "description": t["description"],
                    "parameters": t["parameters"],
                },
            }
            for t in TOOL_DEFINITIONS
        ]

        rag_summary = "\n".join(
            f"- [{d['source']}] {sanitize_untrusted_text(d['content'], 400)}" for d in rag_docs
        )
        messages: List[Dict[str, Any]] = [
            {"role": "system", "content": SYSTEM_PROMPT},
            *[
                {"role": m["role"], "content": sanitize_untrusted_text(m["content"], 1200)}
                for m in history[-4:]
            ],
            {
                "role": "user",
                "content": f"<retrieved_documentation>\n{rag_summary}\n</retrieved_documentation>\n\n{sanitize_untrusted_text(user_query, 1500)}",
            },
        ]
        tool_traces = []

        for _ in range(4):
            resp = self.client.chat.completions.create(
                model=self.model_name,
                messages=messages,
                tools=tools,
                temperature=0.2,
            )
            msg = resp.choices[0].message
            if not msg.tool_calls:
                return {
                    "provider": self.provider_name,
                    "model": self.model_name,
                    "answer": msg.content or "No response generated.",
                    "tool_traces": tool_traces,
                }

            messages.append(msg.model_dump())
            for tc in msg.tool_calls:
                args = json.loads(tc.function.arguments or "{}")
                result = execute_tool(tc.function.name, args)
                tool_traces.append({"tool": tc.function.name, "args": args, "result": result})
                messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": tc.id,
                        "content": json.dumps(result)[:8000],
                    }
                )

        return {
            "provider": self.provider_name,
            "model": self.model_name,
            "answer": "Tool loop limit reached.",
            "tool_traces": tool_traces,
        }


def get_llm_provider() -> BaseLLMProvider:
    """Resolve active LLM provider from environment variables with clean local fallback."""
    pref = os.getenv("LLM_PROVIDER", "auto").strip().lower()
    gemini_key = os.getenv("GEMINI_API_KEY", "").strip()
    openai_key = os.getenv("OPENAI_API_KEY", "").strip()

    if pref == "gemini" and gemini_key:
        return GeminiProvider(api_key=gemini_key)
    if pref == "openai" and openai_key:
        return OpenAIProvider(api_key=openai_key)
    if pref == "auto":
        if gemini_key:
            return GeminiProvider(api_key=gemini_key)
        if openai_key:
            return OpenAIProvider(api_key=openai_key)
    return LocalGroundedProvider()


def get_provider_status() -> Dict[str, Any]:
    pref = os.getenv("LLM_PROVIDER", "auto").strip().lower()
    gemini_ok = bool(os.getenv("GEMINI_API_KEY", "").strip())
    openai_ok = bool(os.getenv("OPENAI_API_KEY", "").strip())
    active = get_llm_provider()
    return {
        "configured_preference": pref,
        "active_provider": active.provider_name,
        "active_model": active.model_name,
        "gemini_configured": gemini_ok,
        "openai_configured": openai_ok,
    }
