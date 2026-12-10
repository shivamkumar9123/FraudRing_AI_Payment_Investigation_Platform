"""
RAG (Retrieval-Augmented Generation) Knowledge Base Service using ChromaDB.

Ingests FraudRing AI documentation, AML fraud typologies, transaction monitoring
SOPs, ML/DL model benchmarks, SHAP explainability guides, and Neo4j Cypher references.
"""
import json
from pathlib import Path
from typing import Any, Dict, List

import chromadb
from chromadb.api.types import Documents, EmbeddingFunction, Embeddings
import numpy as np
from sklearn.decomposition import TruncatedSVD
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.preprocessing import normalize

PROJECT_ROOT = Path(__file__).resolve().parents[2]
README_PATH = PROJECT_ROOT / "README.md"
BENCHMARK_PATH = PROJECT_ROOT / "models" / "creditcard_benchmark.json"


class LocalSemanticEmbeddingFunction(EmbeddingFunction):
    """
    Deterministic dense LSA (TF-IDF + TruncatedSVD) embedding function for ChromaDB.
    Runs completely locally with zero external model downloads or API latency.
    """

    def __init__(self, corpus_texts: List[str], n_components: int = 64):
        self.vectorizer = TfidfVectorizer(
            stop_words="english",
            ngram_range=(1, 2),
            max_features=2000,
        )
        tfidf = self.vectorizer.fit_transform(corpus_texts)
        max_comp = max(2, min(n_components, tfidf.shape[0] - 1, tfidf.shape[1] - 1))
        self.svd = TruncatedSVD(n_components=max_comp, random_state=42)
        self.svd.fit(tfidf)

    def __call__(self, input: Documents) -> Embeddings:  # noqa: A002
        tfidf = self.vectorizer.transform(list(input))
        reduced = self.svd.transform(tfidf)
        normed = normalize(reduced, norm="l2")
        return normed.astype(np.float32).tolist()


def chunk_text(text: str, chunk_size: int = 550, overlap: int = 80) -> List[str]:
    """Split text cleanly into overlapping semantic chunks."""
    words = text.split()
    if not words:
        return []
    chunks = []
    step = max(1, chunk_size // 5 - overlap // 5)
    approx_words = max(25, chunk_size // 5)
    for start in range(0, len(words), max(15, approx_words - 12)):
        segment = " ".join(words[start : start + approx_words]).strip()
        if segment:
            chunks.append(segment)
        if start + approx_words >= len(words):
            break
    return chunks


def _build_knowledge_documents() -> List[Dict[str, str]]:
    """Compile domain knowledge documents + live project documentation."""
    benchmark_note = ""
    if BENCHMARK_PATH.exists():
        try:
            with open(BENCHMARK_PATH, "r", encoding="utf-8") as f:
                bm = json.load(f)
            models_summary = ", ".join(
                f"{v['name']} (PR-AUC={v['metrics']['pr_auc']}, ROC-AUC={v['metrics']['roc_auc']})"
                for v in bm.get("models", {}).values()
            )
            benchmark_note = f"Evaluated on {bm.get('test_rows', 56962)} creditcard.csv test rows: {models_summary}."
        except Exception:
            benchmark_note = ""

    docs = [
        {
            "source": "AML Typologies & Fraud Ring Patterns",
            "category": "fraud_concepts",
            "text": (
                "Financial fraud rings operate across connected accounts rather than isolated payments. "
                "Circular Money Movement (Cycles): Funds loop across 3 to 5 accounts and return to the originator "
                "(e.g., A -> B -> C -> A) to launder money or fabricate volume. "
                "Common-Recipient Concentration (Smurfing): Multiple mule accounts funnel structured amounts into one "
                "centralized collector within a short time window (typically under 60 minutes), often followed by an "
                "offshore consolidation transfer. "
                "Multi-Hop Layering Chains: Sequential rapid transfers across 3+ intermediary hops (<= 2 hours) to obscure origin. "
                "Rapid Connected Passthrough: Mule accounts receive and forward funds within 15 minutes without holding balances. "
                "Repeated Ping-Pong Interactions: High-frequency back-and-forth transfers between two accounts to probe limits."
            ),
        },
        {
            "source": "Transaction Monitoring & Investigation SOP",
            "category": "investigation_sop",
            "text": (
                "Standard Operating Procedure for FraudRing Investigators: "
                "1. Never treat an ML prediction or graph heuristic alert as confirmed criminal guilt; treat it as a prioritized risk signal requiring factual corroboration. "
                "2. Check workflow status transitions (NEW -> UNDER_REVIEW -> ESCALATED -> RESOLVED) persisted in SQLite. "
                "3. Differentiate legitimate high-volume e-commerce merchants (many senders spread evenly over hours with zero rapid outflow) from smurfing funnels. "
                "4. For high-risk clusters: freeze outbound disbursements on collector hubs pending KYC, inspect shared device fingerprints/IPs, verify authorization with originating senders, and prepare a Suspicious Activity Report (SAR) if no lawful commercial rationale is provided."
            ),
        },
        {
            "source": "ML & Deep Learning Architecture Guide",
            "category": "ml_models",
            "text": (
                "FraudRing AI combines six classical ML algorithms and two PyTorch deep learning models. "
                "Supervised tabular models trained on creditcard.csv: Logistic Regression (balanced linear baseline), "
                "Random Forest (100-tree ensemble classifier), and XGBoost (gradient boosted classifier with scale_pos_weight). "
                "Unsupervised anomaly models: Isolation Forest (isolates rare transaction vectors without labels) and "
                "PyTorch Deep Autoencoder (symmetric 30-to-6-to-30 bottleneck network trained exclusively on legitimate transactions, flagging high MSE reconstruction errors). "
                f"{benchmark_note}"
            ),
        },
        {
            "source": "Graph Analytics & PyTorch Geometric GNN Guide",
            "category": "graph_analytics",
            "text": (
                "Graph Analytics in FraudRing AI combines NetworkX, PyTorch Geometric (FraudRingGNN GraphSAGE), K-Means, and DBSCAN. "
                "Every account has 11 engineered NetworkX behavioral and topological features: in_degree, out_degree, total_tx_count, "
                "log_inflow, log_outflow, net_flow_ratio, passthrough_ratio, unique_counterparties, avg_amount_log, rapid_activity_score, and pagerank. "
                "FraudRingGNN uses 2 GraphSAGE (SAGEConv) message-passing layers to score account-level coordinated fraud probabilities from multi-hop neighborhoods. "
                "K-Means segments customers using silhouette-optimal clustering in PCA space, while DBSCAN discovers dense suspicious behavioral clusters and density outliers (label -1)."
            ),
        },
        {
            "source": "SHAP Explainable AI Reference",
            "category": "shap_explainability",
            "text": (
                "SHAP (SHapley Additive exPlanations) decomposes every individual prediction into exact additive feature contributions: "
                "f(x) = E[f(x)] + sum(shap_value_i). "
                "TreeExplainer provides exact fast Shapley values for Random Forest and XGBoost; LinearExplainer computes exact linear attributions for Logistic Regression and structural NetworkX surrogates. "
                "Positive SHAP values push the fraud probability higher; negative SHAP values offset and reduce fraud risk. "
                "Investigators can inspect global feature importance bar charts, beeswarm summary plots, and per-transaction waterfall decompositions."
            ),
        },
        {
            "source": "Neo4j Graph Schema & Cypher Intelligence",
            "category": "neo4j_guide",
            "text": (
                "FraudRing AI models financial transfers in Neo4j using three core node labels: Account, Merchant, and Transaction. "
                "Four directed relationships link entities: (Account)-[:SENT_TO]->(Account|Merchant), (Account|Merchant)-[:RECEIVED_FROM]->(Account), "
                "(Account)-[:INITIATED]->(Transaction), and (Transaction)-[:PAID_TO]->(Account|Merchant). "
                "Read-only Cypher queries detect variable-length cycles (:SENT_TO*3..5), high fan-in mule hubs (count(DISTINCT s) >= 3), "
                "and high-risk transaction paths while preserving legitimate merchants."
            ),
        },
    ]

    if README_PATH.exists():
        try:
            readme_text = README_PATH.read_text(encoding="utf-8")
            docs.append(
                {
                    "source": "FraudRing AI README Documentation",
                    "category": "project_docs",
                    "text": readme_text[:6000],
                }
            )
        except Exception:
            pass

    return docs


class FraudKnowledgeRAG:
    """ChromaDB-powered semantic search and context retrieval service."""

    def __init__(self):
        self._client = chromadb.Client()
        self._collection_name = "fraudring_knowledge_base"
        self._embed_fn: LocalSemanticEmbeddingFunction | None = None
        self._collection = None
        self._chunk_count = 0
        self.ingest_documents()

    def ingest_documents(self) -> int:
        raw_docs = _build_knowledge_documents()
        chunk_texts: List[str] = []
        metadatas: List[Dict[str, str]] = []
        ids: List[str] = []

        idx = 0
        for doc in raw_docs:
            for chunk in chunk_text(doc["text"], chunk_size=500, overlap=80):
                chunk_texts.append(chunk)
                metadatas.append({"source": doc["source"], "category": doc["category"]})
                ids.append(f"doc_chunk_{idx}")
                idx += 1

        self._embed_fn = LocalSemanticEmbeddingFunction(chunk_texts)
        try:
            self._client.delete_collection(name=self._collection_name)
        except Exception:
            pass

        self._collection = self._client.create_collection(
            name=self._collection_name,
            embedding_function=self._embed_fn,
            metadata={"hnsw:space": "cosine"},
        )
        self._collection.add(
            documents=chunk_texts,
            metadatas=metadatas,
            ids=ids,
        )
        self._chunk_count = len(chunk_texts)
        return self._chunk_count

    def search(self, query: str, top_k: int = 3) -> List[Dict[str, Any]]:
        if not self._collection or self._chunk_count == 0:
            self.ingest_documents()

        k = min(top_k, self._chunk_count)
        res = self._collection.query(
            query_texts=[query],
            n_results=k,
            include=["documents", "metadatas", "distances"],
        )

        docs = res.get("documents", [[]])[0]
        metas = res.get("metadatas", [[]])[0]
        dists = res.get("distances", [[]])[0]

        results = []
        for text, meta, dist in zip(docs, metas, dists):
            similarity = max(0.0, round(1.0 - float(dist), 4))
            results.append(
                {
                    "source": meta.get("source", "FraudRing Docs"),
                    "category": meta.get("category", "general"),
                    "score": similarity,
                    "content": text,
                }
            )
        return results

    def stats(self) -> Dict[str, Any]:
        return {
            "vector_db": "ChromaDB",
            "collection": self._collection_name,
            "indexed_chunks": self._chunk_count,
        }


rag_service = FraudKnowledgeRAG()
