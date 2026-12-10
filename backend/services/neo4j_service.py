"""
Neo4j Graph Database & NetworkX Integration Service for FraudRing AI.

Models financial fraud networks as labeled property graphs:
- Entities: Account, Merchant, Transaction
- Relationships: SENT_TO, RECEIVED_FROM, INITIATED, PAID_TO

Connects smoothly via official Neo4j Bolt driver when configured (`NEO4J_URI`,
`NEO4J_USER`, `NEO4J_PASSWORD`), and maintains full parity through a synchronized
NetworkX projection when a live Neo4j daemon is offline.
"""
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from dotenv import load_dotenv
from neo4j import GraphDatabase

from backend.schemas.transaction import TransactionRecord
from backend.services.graph_fraud_service import graph_fraud_engine
from backend.services.graph_ml_service import run_graph_ml_analytics
from backend.services.transaction_data_service import get_active_transactions

PROJECT_ROOT = Path(__file__).resolve().parents[2]
load_dotenv(PROJECT_ROOT / ".env")

SAMPLE_CYPHER_QUERIES: List[Dict[str, str]] = [
    {
        "title": "1. Circular Laundering Cycles (3 to 5 Hops)",
        "cypher": (
            "MATCH path = (a:Account)-[:SENT_TO*3..5]->(a)\n"
            "WHERE a.is_suspicious = true\n"
            "RETURN path, a.account_id AS origin_account, a.risk_score AS risk_score\n"
            "LIMIT 25;"
        ),
    },
    {
        "title": "2. Intermediary Mule Funnel (Multiple Senders -> Collector -> Cashout)",
        "cypher": (
            "MATCH (s:Account)-[r1:SENT_TO]->(hub:Account)-[r2:SENT_TO]->(dest)\n"
            "WITH hub, count(DISTINCT s) AS sender_count, collect(DISTINCT r1.transaction_id) AS tx_ids\n"
            "WHERE sender_count >= 3\n"
            "RETURN hub.account_id AS intermediary, sender_count, tx_ids;"
        ),
    },
    {
        "title": "3. Full Entity Lineage (Account -[:INITIATED]-> Transaction -[:PAID_TO]-> Target)",
        "cypher": (
            "MATCH (sender:Account)-[:INITIATED]->(tx:Transaction)-[:PAID_TO]->(receiver)\n"
            "WHERE tx.is_suspicious = true\n"
            "RETURN sender.account_id, tx.transaction_id, tx.amount, labels(receiver) AS target_type, receiver.account_id\n"
            "ORDER BY tx.amount DESC;"
        ),
    },
    {
        "title": "4. Legitimate High-Volume Merchants vs. Flagged Accounts",
        "cypher": (
            "MATCH (sender:Account)-[:SENT_TO]->(m:Merchant)\n"
            "RETURN m.account_id AS merchant, count(sender) AS total_customers, sum(m.total_inflow) AS revenue\n"
            "ORDER BY total_customers DESC;"
        ),
    },
]


class Neo4jFraudGraphService:
    """Manages Neo4j connectivity, schema constraints, CRUD sync, and fraud ring discovery."""

    def __init__(self, driver: Optional[Any] = None):
        self.uri = os.getenv("NEO4J_URI", "").strip()
        self.user = os.getenv("NEO4J_USER", "").strip()
        self.password = os.getenv("NEO4J_PASSWORD", "").strip()
        self.database = os.getenv("NEO4J_DATABASE", "neo4j").strip() or "neo4j"
        self._driver = driver
        self._last_error: Optional[str] = None
        self._synced_state: Optional[Dict[str, Any]] = None
        self._last_sync_at: Optional[str] = None

    def _get_driver(self) -> Optional[Any]:
        if self._driver is not None:
            return self._driver
        if not (self.uri and self.user and self.password):
            return None
        try:
            drv = GraphDatabase.driver(self.uri, auth=(self.user, self.password))
            drv.verify_connectivity()
            self._driver = drv
            self._last_error = None
            return self._driver
        except Exception as exc:
            self._last_error = str(exc)
            return None

    def get_connection_status(self) -> Dict[str, Any]:
        drv = self._get_driver()
        connected = False
        if drv is not None:
            try:
                drv.verify_connectivity()
                connected = True
                self._last_error = None
            except Exception as exc:
                connected = False
                self._last_error = str(exc)
        return {
            "neo4j_configured": bool(self.uri and self.user and self.password),
            "neo4j_connected": connected,
            "neo4j_uri": self.uri if self.uri else None,
            "database": self.database,
            "backend_mode": "neo4j_bolt" if connected else "networkx_projection",
            "connection_error": self._last_error,
            "last_synced_at": self._last_sync_at,
        }

    def _is_merchant_account(self, account_id: str, node_info: Any) -> bool:
        upper = account_id.upper()
        if "MERCH" in upper or "SHOP" in upper or "STORE" in upper:
            return True
        if node_info.in_degree >= 5 and node_info.out_degree == 0 and node_info.risk_level == "LOW":
            return True
        return False

    def _build_enriched_graph_payload(self, transactions: List[TransactionRecord]) -> Dict[str, Any]:
        analysis = graph_fraud_engine.analyze(transactions)
        graph_ml = run_graph_ml_analytics(transactions)
        ml_by_acc = {a["account_id"]: a for a in graph_ml.get("accounts", [])}

        # Map each transaction to its suspicious groups and pattern types
        tx_groups_map: Dict[str, List[str]] = {}
        tx_patterns_map: Dict[str, List[str]] = {}
        tx_risk_map: Dict[str, str] = {}
        rank_order = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}

        for grp in analysis.groups:
            pat_names = [p.pattern_type for p in grp.patterns]
            for tid in grp.transactions:
                tx_groups_map.setdefault(tid, []).append(grp.group_id)
                tx_patterns_map.setdefault(tid, []).extend(pat_names)
                cur = tx_risk_map.get(tid, "LOW")
                if rank_order.get(grp.risk_level, 0) > rank_order.get(cur, 0):
                    tx_risk_map[tid] = grp.risk_level

        # Compute account risk score combining NetworkX group risk & PyG GNN score
        acc_max_group_risk: Dict[str, float] = {}
        for grp in analysis.groups:
            for acc in grp.accounts:
                acc_max_group_risk[acc] = max(acc_max_group_risk.get(acc, 0.0), float(grp.risk_score))

        accounts_entities: List[Dict[str, Any]] = []
        merchants_entities: List[Dict[str, Any]] = []
        entity_lookup: Dict[str, Dict[str, Any]] = {}

        for node in analysis.nodes:
            ml_info = ml_by_acc.get(node.id, {})
            gnn_pct = float(ml_info.get("gnn_fraud_percent") or 0.0)
            grp_score = acc_max_group_risk.get(node.id, 0.0)
            combined_score = round(max(grp_score, gnn_pct), 1)
            is_merchant = self._is_merchant_account(node.id, node)
            entity_type = "Merchant" if is_merchant else "Account"

            record = {
                "account_id": node.id,
                "entity_type": entity_type,
                "risk_score": combined_score,
                "risk_level": node.risk_level,
                "is_suspicious": len(node.group_ids) > 0 or bool(ml_info.get("gnn_flagged", False)),
                "group_ids": node.group_ids,
                "in_degree": node.in_degree,
                "out_degree": node.out_degree,
                "total_inflow": node.total_inflow,
                "total_outflow": node.total_outflow,
                "gnn_fraud_probability": ml_info.get("gnn_fraud_probability"),
                "gnn_fraud_percent": ml_info.get("gnn_fraud_percent"),
                "kmeans_segment": ml_info.get("kmeans_segment"),
                "kmeans_label": ml_info.get("kmeans_label"),
                "dbscan_cluster": ml_info.get("dbscan_cluster"),
                "dbscan_outlier": ml_info.get("dbscan_outlier", False),
                "pagerank": ml_info.get("pagerank", 0.0),
            }
            entity_lookup[node.id] = record
            if is_merchant:
                merchants_entities.append(record)
            else:
                accounts_entities.append(record)

        tx_entities: List[Dict[str, Any]] = []
        sent_to_rels: List[Dict[str, Any]] = []
        received_from_rels: List[Dict[str, Any]] = []
        initiated_rels: List[Dict[str, Any]] = []
        paid_to_rels: List[Dict[str, Any]] = []

        for tx in transactions:
            g_ids = sorted(list(set(tx_groups_map.get(tx.transaction_id, []))))
            p_types = sorted(list(set(tx_patterns_map.get(tx.transaction_id, []))))
            is_susp = len(g_ids) > 0
            r_lvl = tx_risk_map.get(tx.transaction_id, "LOW")

            tx_entities.append(
                {
                    "transaction_id": tx.transaction_id,
                    "sender_id": tx.sender_id,
                    "receiver_id": tx.receiver_id,
                    "sender_type": entity_lookup[tx.sender_id]["entity_type"],
                    "receiver_type": entity_lookup[tx.receiver_id]["entity_type"],
                    "amount": tx.amount,
                    "timestamp": tx.timestamp,
                    "is_suspicious": is_susp,
                    "fraud_label": "SUSPICIOUS" if is_susp else "LEGITIMATE",
                    "risk_level": r_lvl,
                    "group_ids": g_ids,
                    "patterns": p_types,
                }
            )

            sent_to_rels.append(
                {
                    "type": "SENT_TO",
                    "from_id": tx.sender_id,
                    "to_id": tx.receiver_id,
                    "transaction_id": tx.transaction_id,
                    "amount": tx.amount,
                    "timestamp": tx.timestamp,
                    "is_suspicious": is_susp,
                    "group_ids": g_ids,
                }
            )
            received_from_rels.append(
                {
                    "type": "RECEIVED_FROM",
                    "from_id": tx.receiver_id,
                    "to_id": tx.sender_id,
                    "transaction_id": tx.transaction_id,
                    "amount": tx.amount,
                    "timestamp": tx.timestamp,
                }
            )
            initiated_rels.append(
                {
                    "type": "INITIATED",
                    "from_id": tx.sender_id,
                    "to_id": tx.transaction_id,
                    "amount": tx.amount,
                    "timestamp": tx.timestamp,
                }
            )
            paid_to_rels.append(
                {
                    "type": "PAID_TO",
                    "from_id": tx.transaction_id,
                    "to_id": tx.receiver_id,
                    "amount": tx.amount,
                    "timestamp": tx.timestamp,
                }
            )

        return {
            "accounts": accounts_entities,
            "merchants": merchants_entities,
            "transactions": tx_entities,
            "relationships": {
                "SENT_TO": sent_to_rels,
                "RECEIVED_FROM": received_from_rels,
                "INITIATED": initiated_rels,
                "PAID_TO": paid_to_rels,
            },
            "analysis": analysis,
            "graph_ml": graph_ml,
        }

    def _write_to_neo4j(self, driver: Any, payload: Dict[str, Any]) -> Dict[str, int]:
        """Persist Account, Merchant, Transaction nodes & all 4 relationship types in Neo4j."""
        all_entities = payload["accounts"] + payload["merchants"]
        accounts_only = payload["accounts"]
        merchants_only = payload["merchants"]
        txs = payload["transactions"]

        with driver.session(database=self.database) as session:
            # Create schema constraints
            session.run("CREATE CONSTRAINT account_id_unique IF NOT EXISTS FOR (a:Account) REQUIRE a.account_id IS UNIQUE")
            session.run("CREATE CONSTRAINT merchant_id_unique IF NOT EXISTS FOR (m:Merchant) REQUIRE m.account_id IS UNIQUE")
            session.run("CREATE CONSTRAINT tx_id_unique IF NOT EXISTS FOR (t:Transaction) REQUIRE t.transaction_id IS UNIQUE")

            # Merge Account nodes
            session.run(
                """
                UNWIND $rows AS row
                MERGE (a:Account {account_id: row.account_id})
                SET a.risk_score = row.risk_score,
                    a.risk_level = row.risk_level,
                    a.is_suspicious = row.is_suspicious,
                    a.in_degree = row.in_degree,
                    a.out_degree = row.out_degree,
                    a.total_inflow = row.total_inflow,
                    a.total_outflow = row.total_outflow,
                    a.gnn_fraud_probability = row.gnn_fraud_probability
                """,
                rows=accounts_only,
            )

            # Merge Merchant nodes (also labeled Entity/Account compatible for SENT_TO matching)
            session.run(
                """
                UNWIND $rows AS row
                MERGE (m:Merchant {account_id: row.account_id})
                SET m.risk_score = row.risk_score,
                    m.risk_level = row.risk_level,
                    m.is_suspicious = row.is_suspicious,
                    m.in_degree = row.in_degree,
                    m.total_inflow = row.total_inflow
                """,
                rows=merchants_only,
            )

            # Merge Transaction nodes
            session.run(
                """
                UNWIND $rows AS row
                MERGE (t:Transaction {transaction_id: row.transaction_id})
                SET t.amount = row.amount,
                    t.timestamp = row.timestamp,
                    t.is_suspicious = row.is_suspicious,
                    t.fraud_label = row.fraud_label,
                    t.risk_level = row.risk_level
                """,
                rows=txs,
            )

            # Merge SENT_TO, RECEIVED_FROM, INITIATED, PAID_TO relationships
            session.run(
                """
                UNWIND $rows AS row
                MATCH (s {account_id: row.sender_id}), (r {account_id: row.receiver_id}), (t:Transaction {transaction_id: row.transaction_id})
                WHERE (s:Account OR s:Merchant) AND (r:Account OR r:Merchant)
                MERGE (s)-[st:SENT_TO {transaction_id: row.transaction_id}]->(r)
                SET st.amount = row.amount, st.timestamp = row.timestamp, st.is_suspicious = row.is_suspicious
                MERGE (r)-[rf:RECEIVED_FROM {transaction_id: row.transaction_id}]->(s)
                SET rf.amount = row.amount, rf.timestamp = row.timestamp
                MERGE (s)-[ini:INITIATED {transaction_id: row.transaction_id}]->(t)
                SET ini.amount = row.amount, ini.timestamp = row.timestamp
                MERGE (t)-[pt:PAID_TO {transaction_id: row.transaction_id}]->(r)
                SET pt.amount = row.amount, pt.timestamp = row.timestamp
                """,
                rows=txs,
            )

        return {
            "accounts_merged": len(accounts_only),
            "merchants_merged": len(merchants_only),
            "transactions_merged": len(txs),
            "relationships_merged": len(txs) * 4,
            "total_entities": len(all_entities) + len(txs),
        }

    def sync_transactions(self, transactions: Optional[List[TransactionRecord]] = None) -> Dict[str, Any]:
        """Synchronize active transactions + ML/GNN scores into Neo4j and synced graph store."""
        tx_list = transactions if transactions is not None else get_active_transactions()
        payload = self._build_enriched_graph_payload(tx_list)
        self._synced_state = payload
        self._last_sync_at = datetime.now(timezone.utc).isoformat()

        driver = self._get_driver()
        neo4j_write_stats = None
        if driver is not None:
            try:
                neo4j_write_stats = self._write_to_neo4j(driver, payload)
            except Exception as exc:
                self._last_error = str(exc)

        conn_status = self.get_connection_status()
        rels = payload["relationships"]
        return {
            "status": "synced",
            **conn_status,
            "entities": {
                "Account": len(payload["accounts"]),
                "Merchant": len(payload["merchants"]),
                "Transaction": len(payload["transactions"]),
            },
            "relationships": {
                "SENT_TO": len(rels["SENT_TO"]),
                "RECEIVED_FROM": len(rels["RECEIVED_FROM"]),
                "INITIATED": len(rels["INITIATED"]),
                "PAID_TO": len(rels["PAID_TO"]),
            },
            "neo4j_write_stats": neo4j_write_stats,
        }

    def _ensure_synced_state(self) -> Dict[str, Any]:
        txs = get_active_transactions()
        active_ids = [t.transaction_id for t in txs]
        synced_ids = (
            [t["transaction_id"] for t in self._synced_state["transactions"]]
            if self._synced_state is not None
            else None
        )
        if self._synced_state is None or synced_ids != active_ids:
            self.sync_transactions(txs)
        return self._synced_state  # type: ignore[return-value]

    def get_overview(self) -> Dict[str, Any]:
        """Return full graph overview: entity/relationship counts, Cytoscape nodes/edges, and Cypher templates."""
        state = self._ensure_synced_state()
        conn = self.get_connection_status()
        rels = state["relationships"]
        all_nodes = state["accounts"] + state["merchants"]
        suspicious_tx_count = sum(1 for t in state["transactions"] if t["is_suspicious"])

        return {
            **conn,
            "summary": {
                "accounts_count": len(state["accounts"]),
                "merchants_count": len(state["merchants"]),
                "transactions_count": len(state["transactions"]),
                "suspicious_accounts_count": sum(1 for a in all_nodes if a["is_suspicious"]),
                "suspicious_transactions_count": suspicious_tx_count,
                "fraud_rings_count": len(state["analysis"].groups),
                "relationships_count": {
                    "SENT_TO": len(rels["SENT_TO"]),
                    "RECEIVED_FROM": len(rels["RECEIVED_FROM"]),
                    "INITIATED": len(rels["INITIATED"]),
                    "PAID_TO": len(rels["PAID_TO"]),
                },
            },
            "nodes": all_nodes,
            "transaction_nodes": state["transactions"],
            "edges": rels["SENT_TO"],
            "entity_edges": {
                "INITIATED": rels["INITIATED"],
                "PAID_TO": rels["PAID_TO"],
                "RECEIVED_FROM": rels["RECEIVED_FROM"],
            },
            "sample_cypher_queries": SAMPLE_CYPHER_QUERIES,
        }

    def get_account_details(self, account_id: str) -> Dict[str, Any]:
        """Retrieve complete Neo4j / graph profile and neighborhood transactions for an account."""
        state = self._ensure_synced_state()
        all_entities = {n["account_id"]: n for n in (state["accounts"] + state["merchants"])}
        if account_id not in all_entities:
            raise KeyError(f"Account '{account_id}' not found in graph.")

        entity = all_entities[account_id]
        incoming = [t for t in state["transactions"] if t["receiver_id"] == account_id]
        outgoing = [t for t in state["transactions"] if t["sender_id"] == account_id]

        # Connected counterparties with relationship roles
        counterparties = {}
        for t in outgoing:
            cid = t["receiver_id"]
            counterparties[cid] = counterparties.get(cid, set()) | {"SENT_TO"}
        for t in incoming:
            cid = t["sender_id"]
            counterparties[cid] = counterparties.get(cid, set()) | {"RECEIVED_FROM"}

        connected_groups = [
            {
                "group_id": g.group_id,
                "risk_score": g.risk_score,
                "risk_level": g.risk_level,
                "patterns": [p.title for p in g.patterns],
            }
            for g in state["analysis"].groups
            if account_id in g.accounts
        ]

        return {
            **self.get_connection_status(),
            "account": entity,
            "connected_groups": connected_groups,
            "counterparties": [
                {
                    "account_id": cid,
                    "entity_type": all_entities.get(cid, {}).get("entity_type", "Account"),
                    "risk_score": all_entities.get(cid, {}).get("risk_score", 0.0),
                    "relationships": sorted(list(rel_types)),
                }
                for cid, rel_types in counterparties.items()
            ],
            "incoming_transactions": incoming,
            "outgoing_transactions": outgoing,
            "cypher_query": (
                f"MATCH (a {{account_id: '{account_id}'}})-[r]-(neighbor)\n"
                f"RETURN a, type(r) AS rel_type, r, neighbor;"
            ),
        }

    def get_fraud_rings(self) -> Dict[str, Any]:
        """Discover circular loops, high-frequency bursts, intermediary chains, clusters, and rings."""
        state = self._ensure_synced_state()
        analysis = state["analysis"]
        graph_ml = state["graph_ml"]

        circular_patterns = []
        high_frequency_patterns = []
        intermediary_patterns = []

        for g in analysis.groups:
            for p in g.patterns:
                item = {
                    "group_id": g.group_id,
                    "risk_score": g.risk_score,
                    "risk_level": g.risk_level,
                    "pattern_type": p.pattern_type,
                    "title": p.title,
                    "description": p.description,
                    "accounts_involved": p.accounts_involved,
                    "transactions_involved": p.transactions_involved,
                    "evidence_details": p.evidence_details,
                }
                if p.pattern_type == "CIRCULAR_FLOW":
                    circular_patterns.append(item)
                elif p.pattern_type in ("REPEATED_INTERACTIONS", "VELOCITY_ANOMALY"):
                    high_frequency_patterns.append(item)
                elif p.pattern_type in ("COMMON_RECIPIENT_CONCENTRATION", "RAPID_CONNECTED_TRANSFER", "MULTI_HOP_CHAIN"):
                    intermediary_patterns.append(item)

        dbscan_suspicious = [
            c for c in graph_ml.get("dbscan", {}).get("clusters", []) if c.get("is_suspicious")
        ]

        return {
            **self.get_connection_status(),
            "circular_patterns": circular_patterns,
            "high_frequency_patterns": high_frequency_patterns,
            "intermediary_funnel_and_layering": intermediary_patterns,
            "suspicious_dbscan_clusters": dbscan_suspicious,
            "coordinated_fraud_rings": [g.model_dump() for g in analysis.groups],
            "sample_cypher_queries": SAMPLE_CYPHER_QUERIES,
        }

    def get_suspicious_transactions(self) -> Dict[str, Any]:
        """List all flagged Transaction entities with pattern context and account links."""
        state = self._ensure_synced_state()
        flagged = [t for t in state["transactions"] if t["is_suspicious"]]
        flagged.sort(key=lambda t: t["amount"], reverse=True)
        return {
            **self.get_connection_status(),
            "total_suspicious": len(flagged),
            "transactions": flagged,
        }


# Global singleton instance
neo4j_service = Neo4jFraudGraphService()
