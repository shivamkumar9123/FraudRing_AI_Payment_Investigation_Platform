import React, { useEffect, useMemo, useRef, useState } from "react";
import cytoscape from "cytoscape";
import {
  AlertTriangle,
  CheckCircle2,
  Database,
  Filter,
  GitMerge,
  Maximize2,
  Network,
  RefreshCw,
  Search,
  ShieldAlert,
  Store,
  Terminal,
  ZoomIn,
  ZoomOut,
} from "lucide-react";
import {
  getGraphAccountDetails,
  getGraphFraudRings,
  getGraphOverview,
  getGraphSuspiciousTransactions,
  syncGraphToNeo4j,
} from "../services/api";

const RISK_NODE_COLORS = {
  CRITICAL: "#dc2626",
  HIGH: "#ea580c",
  MEDIUM: "#d97706",
  LOW: "#0284c7",
};

export default function FraudNetworkPanel({ activeDatasetTick }) {
  const cyContainerRef = useRef(null);
  const cyInstanceRef = useRef(null);

  const [overview, setOverview] = useState(null);
  const [ringsData, setRingsData] = useState(null);
  const [suspTxs, setSuspTxs] = useState(null);
  const [loading, setLoading] = useState(true);
  const [syncing, setSyncing] = useState(false);
  const [errorMsg, setErrorMsg] = useState("");
  const [syncMessage, setSyncMessage] = useState("");

  // Interactive Canvas Controls
  const [schemaMode, setSchemaMode] = useState("direct"); // "direct" (SENT_TO) | "full_entities" (INITIATED + PAID_TO)
  const [layoutName, setLayoutName] = useState("cose");
  const [riskFilter, setRiskFilter] = useState("ALL"); // "ALL" | "SUSPICIOUS" | "CRITICAL_HIGH"
  const [selectedRingId, setSelectedRingId] = useState("ALL");
  const [searchQuery, setSearchQuery] = useState("");

  // Selected Node Drawer
  const [selectedEntity, setSelectedEntity] = useState(null);
  const [loadingEntity, setLoadingEntity] = useState(false);
  const [activeSubTab, setActiveSubTab] = useState("rings"); // "rings" | "transactions" | "cypher"

  const loadAllGraphData = async () => {
    try {
      setLoading(true);
      setErrorMsg("");
      const [ov, fr, stx] = await Promise.all([
        getGraphOverview(),
        getGraphFraudRings(),
        getGraphSuspiciousTransactions(),
      ]);
      setOverview(ov);
      setRingsData(fr);
      setSuspTxs(stx);
    } catch (err) {
      setErrorMsg(err.message);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadAllGraphData();
  }, [activeDatasetTick]);

  const handleSyncToNeo4j = async () => {
    try {
      setSyncing(true);
      setErrorMsg("");
      const res = await syncGraphToNeo4j();
      setSyncMessage(
        `Synced ${res.entities.Account} Accounts, ${res.entities.Merchant} Merchants, ${res.entities.Transaction} Transactions (${res.backend_mode})`
      );
      setTimeout(() => setSyncMessage(""), 5000);
      await loadAllGraphData();
    } catch (err) {
      setErrorMsg(err.message);
    } finally {
      setSyncing(false);
    }
  };

  const handleSelectAccountNode = async (nodeId) => {
    try {
      setLoadingEntity(true);
      const details = await getGraphAccountDetails(nodeId);
      setSelectedEntity({ type: "ACCOUNT", data: details });
    } catch (err) {
      setErrorMsg(err.message);
    } finally {
      setLoadingEntity(false);
    }
  };

  // Filtered Cytoscape Elements
  const cyElements = useMemo(() => {
    if (!overview) return [];
    let nodes = [...(overview.nodes || [])];
    let directEdges = [...(overview.edges || [])];

    // Ring filter
    let activeRingAccounts = null;
    let activeRingTxs = null;
    if (selectedRingId !== "ALL" && ringsData?.coordinated_fraud_rings) {
      const grp = ringsData.coordinated_fraud_rings.find((g) => g.group_id === selectedRingId);
      if (grp) {
        activeRingAccounts = new Set(grp.accounts);
        activeRingTxs = new Set(grp.transactions);
      }
    }

    if (activeRingAccounts) {
      nodes = nodes.filter((n) => activeRingAccounts.has(n.account_id));
      directEdges = directEdges.filter((e) => activeRingTxs.has(e.transaction_id));
    }

    if (riskFilter === "SUSPICIOUS") {
      nodes = nodes.filter((n) => n.is_suspicious);
      const ids = new Set(nodes.map((n) => n.account_id));
      directEdges = directEdges.filter((e) => ids.has(e.from_id) && ids.has(e.to_id));
    } else if (riskFilter === "CRITICAL_HIGH") {
      nodes = nodes.filter((n) => n.risk_level === "CRITICAL" || n.risk_level === "HIGH");
      const ids = new Set(nodes.map((n) => n.account_id));
      directEdges = directEdges.filter((e) => ids.has(e.from_id) && ids.has(e.to_id));
    }

    const elements = [];
    const nodeIdsSet = new Set(nodes.map((n) => n.account_id));

    nodes.forEach((n) => {
      const isMerch = n.entity_type === "Merchant";
      elements.push({
        data: {
          id: n.account_id,
          label: `${n.account_id}\n(${Math.round(n.risk_score)} pts)`,
          entity_type: n.entity_type,
          risk_score: n.risk_score,
          risk_level: n.risk_level,
          is_suspicious: n.is_suspicious,
          bg_color: isMerch ? "#10b981" : RISK_NODE_COLORS[n.risk_level] || "#0284c7",
          shape: isMerch ? "diamond" : "ellipse",
          size: isMerch ? 36 : Math.min(48, 26 + n.risk_score * 0.22),
        },
      });
    });

    if (schemaMode === "direct") {
      directEdges.forEach((e) => {
        if (!nodeIdsSet.has(e.from_id) || !nodeIdsSet.has(e.to_id)) return;
        elements.push({
          data: {
            id: `st_${e.transaction_id}`,
            source: e.from_id,
            target: e.to_id,
            label: `SENT_TO $${e.amount}`,
            is_suspicious: e.is_suspicious,
            edge_color: e.is_suspicious ? "#ef4444" : "#475569",
          },
        });
      });
    } else {
      // Full Neo4j 3-entity schema: Account -[:INITIATED]-> Transaction -[:PAID_TO]-> Account|Merchant
      const visibleTxIds = new Set(directEdges.map((e) => e.transaction_id));
      const txNodes = (overview.transaction_nodes || []).filter((t) => visibleTxIds.has(t.transaction_id));

      txNodes.forEach((tx) => {
        if (!nodeIdsSet.has(tx.sender_id) || !nodeIdsSet.has(tx.receiver_id)) return;
        elements.push({
          data: {
            id: tx.transaction_id,
            label: `${tx.transaction_id}\n$${tx.amount}`,
            entity_type: "Transaction",
            is_suspicious: tx.is_suspicious,
            risk_level: tx.risk_level,
            bg_color: tx.is_suspicious ? "#f43f5e" : "#64748b",
            shape: "round-rectangle",
            size: 24,
            txRaw: tx,
          },
        });
        elements.push({
          data: {
            id: `ini_${tx.transaction_id}`,
            source: tx.sender_id,
            target: tx.transaction_id,
            label: "INITIATED",
            edge_color: tx.is_suspicious ? "#f97316" : "#475569",
          },
        });
        elements.push({
          data: {
            id: `paid_${tx.transaction_id}`,
            source: tx.transaction_id,
            target: tx.receiver_id,
            label: "PAID_TO",
            edge_color: tx.is_suspicious ? "#ef4444" : "#475569",
          },
        });
      });
    }

    return elements;
  }, [overview, ringsData, schemaMode, riskFilter, selectedRingId]);

  useEffect(() => {
    if (!cyContainerRef.current || !overview) return;

    const cy = cytoscape({
      container: cyContainerRef.current,
      elements: cyElements,
      style: [
        {
          selector: "node",
          style: {
            label: "data(label)",
            "background-color": "data(bg_color)",
            shape: "data(shape)",
            width: "data(size)",
            height: "data(size)",
            color: "#f8fafc",
            "font-size": "9px",
            "text-wrap": "wrap",
            "text-valign": "bottom",
            "text-margin-y": "4px",
            "border-width": 2,
            "border-color": "#0f172a",
          },
        },
        {
          selector: "node:selected",
          style: {
            "border-width": 4,
            "border-color": "#38bdf8",
          },
        },
        {
          selector: "edge",
          style: {
            width: 2,
            "line-color": "data(edge_color)",
            "target-arrow-color": "data(edge_color)",
            "target-arrow-shape": "triangle",
            "curve-style": "bezier",
            label: "data(label)",
            "font-size": "7.5px",
            color: "#94a3b8",
            "text-rotation": "autorotate",
          },
        },
      ],
      layout: {
        name: layoutName,
        animate: false,
        padding: 25,
      },
    });

    cy.on("tap", "node", (evt) => {
      const nodeData = evt.target.data();
      if (nodeData.entity_type === "Transaction" && nodeData.txRaw) {
        setSelectedEntity({ type: "TRANSACTION", data: nodeData.txRaw });
      } else {
        handleSelectAccountNode(nodeData.id);
      }
    });

    cyInstanceRef.current = cy;
    return () => cy.destroy();
  }, [cyElements, layoutName, overview]);

  const handleSearchFocus = (e) => {
    e.preventDefault();
    if (!cyInstanceRef.current || !searchQuery.trim()) return;
    const match = cyInstanceRef.current.nodes().filter((n) =>
      n.id().toLowerCase().includes(searchQuery.trim().toLowerCase())
    );
    if (match.length > 0) {
      cyInstanceRef.current.fit(match[0].closedNeighborhood(), 50);
      match[0].select();
      handleSelectAccountNode(match[0].id());
    }
  };

  return (
    <div className="neo4j-panel-container">
      {errorMsg && (
        <div className="global-error-banner">
          <AlertTriangle size={16} />
          <span>{errorMsg}</span>
          <button className="btn-secondary btn-sm" onClick={() => setErrorMsg("")}>Dismiss</button>
        </div>
      )}

      {syncMessage && (
        <div className="toast-notification">
          <CheckCircle2 size={15} /> {syncMessage}
        </div>
      )}

      {/* Neo4j Connection & Entity Telemetry Header */}
      <section className="neo4j-status-header">
        <div className="neo4j-conn-info">
          <div className="flex-align-gap">
            <Database size={20} className="text-highlight" />
            <h2>Neo4j Fraud Ring Graph Explorer (Cytoscape.js)</h2>
            <span className={`badge ${overview?.neo4j_connected ? "badge-low" : "badge-medium"}`}>
              {overview?.neo4j_connected ? "Neo4j Bolt Connected" : "NetworkX Graph Projection Mode"}
            </span>
          </div>
          <p className="text-xs text-secondary">
            {overview?.neo4j_connected
              ? `Connected to ${overview.neo4j_uri} (Database: ${overview.database})`
              : "Live Neo4j daemon not detected on Bolt; serving identical Account / Merchant / Transaction graph parity via NetworkX + GNN sync."}
          </p>
        </div>

        <button className="btn-primary btn-sm" onClick={handleSyncToNeo4j} disabled={syncing}>
          <RefreshCw size={14} className={syncing ? "spin" : ""} /> {syncing ? "Syncing..." : "Sync Graph to Neo4j"}
        </button>
      </section>

      {/* Schema Entities & Relationships Strip */}
      {overview?.summary && (
        <section className="neo4j-entities-strip">
          <div className="entity-pill-card">
            <span className="text-xs text-muted">Account Nodes</span>
            <strong>{overview.summary.accounts_count}</strong>
          </div>
          <div className="entity-pill-card">
            <span className="text-xs text-muted">Merchant Nodes</span>
            <strong className="text-success">{overview.summary.merchants_count}</strong>
          </div>
          <div className="entity-pill-card">
            <span className="text-xs text-muted">Transaction Nodes</span>
            <strong>{overview.summary.transactions_count}</strong>
          </div>
          <div className="entity-pill-card">
            <span className="text-xs text-muted">SENT_TO / RECEIVED_FROM</span>
            <strong>{overview.summary.relationships_count.SENT_TO} pairs</strong>
          </div>
          <div className="entity-pill-card">
            <span className="text-xs text-muted">INITIATED / PAID_TO</span>
            <strong>{overview.summary.relationships_count.INITIATED} pairs</strong>
          </div>
          <div className="entity-pill-card">
            <span className="text-xs text-muted">Discovered Fraud Rings</span>
            <strong className="text-critical">{overview.summary.fraud_rings_count}</strong>
          </div>
        </section>
      )}

      {/* Interactive Cytoscape Canvas + Clickable Node Details */}
      <section className="neo4j-workspace-grid">
        <div className="cytoscape-card">
          {/* Graph Toolbar */}
          <div className="cy-toolbar">
            <form onSubmit={handleSearchFocus} className="cy-search-form">
              <Search size={14} />
              <input
                type="text"
                placeholder="Search Account ID..."
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
              />
              <button type="submit" className="btn-secondary btn-sm">Find</button>
            </form>

            <div className="cy-controls-group">
              <select value={schemaMode} onChange={(e) => setSchemaMode(e.target.value)}>
                <option value="direct">Schema: Account ─[:SENT_TO]→ Target</option>
                <option value="full_entities">Schema: INITIATED → Tx → PAID_TO</option>
              </select>

              <select value={selectedRingId} onChange={(e) => setSelectedRingId(e.target.value)}>
                <option value="ALL">All Fraud Rings & Merchants</option>
                {(ringsData?.coordinated_fraud_rings || []).map((g) => (
                  <option key={g.group_id} value={g.group_id}>
                    {g.group_id} ({g.risk_level})
                  </option>
                ))}
              </select>

              <select value={riskFilter} onChange={(e) => setRiskFilter(e.target.value)}>
                <option value="ALL">Risk: All Nodes</option>
                <option value="SUSPICIOUS">Suspicious Only</option>
                <option value="CRITICAL_HIGH">Critical / High Only</option>
              </select>

              <select value={layoutName} onChange={(e) => setLayoutName(e.target.value)}>
                <option value="cose">Layout: COSE Force</option>
                <option value="circle">Layout: Circle</option>
                <option value="concentric">Layout: Concentric</option>
                <option value="breadthfirst">Layout: Hierarchy</option>
              </select>

              <button
                type="button"
                className="btn-secondary btn-sm"
                onClick={() => cyInstanceRef.current?.zoom(cyInstanceRef.current.zoom() * 1.25)}
                title="Zoom In"
              >
                <ZoomIn size={14} />
              </button>
              <button
                type="button"
                className="btn-secondary btn-sm"
                onClick={() => cyInstanceRef.current?.zoom(cyInstanceRef.current.zoom() * 0.8)}
                title="Zoom Out"
              >
                <ZoomOut size={14} />
              </button>
              <button
                type="button"
                className="btn-secondary btn-sm"
                onClick={() => cyInstanceRef.current?.fit(undefined, 25)}
                title="Fit View"
              >
                <Maximize2 size={14} />
              </button>
            </div>
          </div>

          <div className="cy-legend-row">
            <span><i className="dot" style={{ background: "#dc2626" }} /> Critical Account</span>
            <span><i className="dot" style={{ background: "#ea580c" }} /> High Risk Account</span>
            <span><i className="dot" style={{ background: "#d97706" }} /> Medium Risk</span>
            <span><i className="dot" style={{ background: "#0284c7" }} /> Normal Account</span>
            <span><i className="dot diamond" style={{ background: "#10b981" }} /> Merchant</span>
            <span><i className="dot square" style={{ background: "#f43f5e" }} /> Transaction Node</span>
          </div>

          {loading ? (
            <div className="loading-inline"><RefreshCw size={16} className="spin" /> Loading graph topology...</div>
          ) : (
            <div ref={cyContainerRef} className="cytoscape-viewport" />
          )}
        </div>

        {/* Clickable Node Inspector Drawer */}
        <aside className="neo4j-inspector-drawer">
          <h3>Entity Inspector</h3>
          {loadingEntity ? (
            <div className="loading-inline"><RefreshCw size={15} className="spin" /> Querying entity graph...</div>
          ) : !selectedEntity ? (
            <div className="empty-inspector">
              <Network size={32} className="text-muted" />
              <p className="text-sm text-secondary">
                Click any Account, Merchant, or Transaction node in the Cytoscape canvas to inspect its Neo4j relationships, risk score, and GNN embedding profile.
              </p>
            </div>
          ) : selectedEntity.type === "TRANSACTION" ? (
            <div className="inspector-body">
              <div className="flex-align-gap">
                <span className="mono font-semibold text-highlight">{selectedEntity.data.transaction_id}</span>
                <span className={`badge ${selectedEntity.data.is_suspicious ? "badge-critical" : "badge-low"}`}>
                  {selectedEntity.data.fraud_label}
                </span>
              </div>
              <div className="inspector-kv">
                <span>Amount</span><strong>${selectedEntity.data.amount.toLocaleString()}</strong>
                <span>Sender (INITIATED)</span><strong className="mono">{selectedEntity.data.sender_id}</strong>
                <span>Receiver (PAID_TO)</span><strong className="mono">{selectedEntity.data.receiver_id}</strong>
                <span>Timestamp</span><strong className="mono text-xs">{selectedEntity.data.timestamp}</strong>
                <span>Patterns</span><strong>{selectedEntity.data.patterns.join(", ") || "None"}</strong>
              </div>
            </div>
          ) : (
            <div className="inspector-body">
              <div className="flex-align-gap">
                <span className="mono font-semibold text-highlight">{selectedEntity.data.account.account_id}</span>
                <span className="pattern-pill">{selectedEntity.data.account.entity_type}</span>
                <span className={`badge badge-${selectedEntity.data.account.risk_level.toLowerCase()}`}>
                  {selectedEntity.data.account.risk_score} pts
                </span>
              </div>

              <div className="inspector-kv">
                <span>PyG GNN Fraud Risk</span>
                <strong>{selectedEntity.data.account.gnn_fraud_percent ?? "N/A"}%</strong>
                <span>In / Out Flow</span>
                <strong className="mono">
                  ${selectedEntity.data.account.total_inflow.toLocaleString()} / $
                  {selectedEntity.data.account.total_outflow.toLocaleString()}
                </strong>
                <span>K-Means Segment</span>
                <strong>{selectedEntity.data.account.kmeans_label}</strong>
                <span>DBSCAN Cluster</span>
                <strong>
                  {selectedEntity.data.account.dbscan_outlier
                    ? "Noise Outlier (-1)"
                    : `Cluster #${selectedEntity.data.account.dbscan_cluster}`}
                </strong>
                <span>Connected Rings</span>
                <strong>
                  {selectedEntity.data.connected_groups.map((g) => g.group_id).join(", ") || "None"}
                </strong>
              </div>

              <div className="inspector-sublist">
                <strong className="text-xs text-muted uppercase">
                  Counterparties ({selectedEntity.data.counterparties.length})
                </strong>
                {selectedEntity.data.counterparties.map((cp) => (
                  <div
                    key={cp.account_id}
                    className="cp-row"
                    onClick={() => handleSelectAccountNode(cp.account_id)}
                  >
                    <span className="mono text-xs">{cp.account_id}</span>
                    <span className="text-xs text-secondary">{cp.relationships.join(", ")}</span>
                  </div>
                ))}
              </div>

              <div className="cypher-mini-box">
                <span className="text-xs text-muted">Cypher Query:</span>
                <pre className="mono">{selectedEntity.data.cypher_query}</pre>
              </div>
            </div>
          )}
        </aside>
      </section>

      {/* Discovery & Cypher Query Console */}
      <section className="ml-section-card">
        <div className="visualizer-toggle-header">
          <div className="segmented-switch">
            <button
              className={`switch-tab ${activeSubTab === "rings" ? "active" : ""}`}
              onClick={() => setActiveSubTab("rings")}
            >
              <GitMerge size={14} /> Suspicious Network Discovery
            </button>
            <button
              className={`switch-tab ${activeSubTab === "transactions" ? "active" : ""}`}
              onClick={() => setActiveSubTab("transactions")}
            >
              <ShieldAlert size={14} /> Suspicious Transaction Nodes ({suspTxs?.total_suspicious || 0})
            </button>
            <button
              className={`switch-tab ${activeSubTab === "cypher" ? "active" : ""}`}
              onClick={() => setActiveSubTab("cypher")}
            >
              <Terminal size={14} /> Sample Neo4j Cypher Queries
            </button>
          </div>
        </div>

        {activeSubTab === "rings" && ringsData && (
          <div className="discovery-grid">
            <div className="discovery-card">
              <h4>Circular Cycles ({ringsData.circular_patterns.length})</h4>
              {ringsData.circular_patterns.map((p, i) => (
                <div key={i} className="disc-item">
                  <strong className="mono">{p.group_id}</strong> — {p.description}
                </div>
              ))}
            </div>
            <div className="discovery-card">
              <h4>Intermediary Funnel & Layering ({ringsData.intermediary_funnel_and_layering.length})</h4>
              {ringsData.intermediary_funnel_and_layering.map((p, i) => (
                <div key={i} className="disc-item">
                  <strong className="mono">{p.group_id}</strong> — {p.description}
                </div>
              ))}
            </div>
            <div className="discovery-card">
              <h4>High-Frequency & DBSCAN Clusters ({ringsData.high_frequency_patterns.length + ringsData.suspicious_dbscan_clusters.length})</h4>
              {ringsData.high_frequency_patterns.map((p, i) => (
                <div key={i} className="disc-item">
                  <strong className="mono">{p.group_id}</strong> — {p.description}
                </div>
              ))}
              {ringsData.suspicious_dbscan_clusters.map((c, i) => (
                <div key={`db_${i}`} className="disc-item">
                  <strong>{c.cluster_name}</strong> ({c.account_count} accounts):{" "}
                  <span className="mono text-xs">{c.accounts.slice(0, 4).join(", ")}</span>
                </div>
              ))}
            </div>
          </div>
        )}

        {activeSubTab === "transactions" && suspTxs && (
          <div className="table-responsive">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Transaction ID</th>
                  <th>Sender</th>
                  <th>Receiver</th>
                  <th>Amount</th>
                  <th>Risk</th>
                  <th>Patterns</th>
                </tr>
              </thead>
              <tbody>
                {suspTxs.transactions.map((t) => (
                  <tr key={t.transaction_id}>
                    <td className="mono font-semibold">{t.transaction_id}</td>
                    <td className="mono">{t.sender_id}</td>
                    <td className="mono">{t.receiver_id}</td>
                    <td className="mono text-highlight">${t.amount.toLocaleString()}</td>
                    <td><span className={`badge badge-${t.risk_level.toLowerCase()}`}>{t.risk_level}</span></td>
                    <td className="text-xs">{t.patterns.join(", ")}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {activeSubTab === "cypher" && overview && (
          <div className="cypher-examples-grid">
            {overview.sample_cypher_queries.map((q, idx) => (
              <div key={idx} className="cypher-example-card">
                <strong>{q.title}</strong>
                <pre className="mono">{q.cypher}</pre>
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
