import React, { useEffect, useMemo, useState } from "react";
import {
  Activity,
  AlertTriangle,
  Brain,
  CheckCircle2,
  Cpu,
  GitBranch,
  Layers,
  Play,
  RefreshCw,
  Sliders,
  Sparkles,
} from "lucide-react";
import {
  compareTransactionModels,
  getMLCatalog,
  runGraphMLAnalytics,
} from "../services/api";

const SEGMENT_COLORS = ["#38bdf8", "#f97316", "#a855f7", "#10b981", "#eab308", "#ec4899"];

export default function MLLabPanel({ activeDatasetTick }) {
  const [catalog, setCatalog] = useState(null);
  const [graphML, setGraphML] = useState(null);
  const [loadingCatalog, setLoadingCatalog] = useState(true);
  const [loadingGraphML, setLoadingGraphML] = useState(true);
  const [errorMsg, setErrorMsg] = useState("");

  // Live 5-Model Transaction Inference State
  const [txInput, setTxInput] = useState(null);
  const [sampleType, setSampleType] = useState("fraud");
  const [comparisonResult, setComparisonResult] = useState(null);
  const [runningCompare, setRunningCompare] = useState(false);

  // Interactive Clustering Hyperparameters
  const [kMode, setKMode] = useState("auto"); // "auto" or "2".."6"
  const [dbEps, setDbEps] = useState(1.6);
  const [dbMinSamples, setDbMinSamples] = useState(3);
  const [scatterColorMode, setScatterColorMode] = useState("gnn"); // "gnn", "kmeans", "dbscan"
  const [hoveredAcc, setHoveredAcc] = useState(null);

  const loadCatalogAndInitialCompare = async () => {
    try {
      setLoadingCatalog(true);
      const cat = await getMLCatalog();
      setCatalog(cat);
      setLoadingCatalog(false);

      const samples = cat?.tabular_benchmark?.samples;
      if (samples?.fraud) {
        setTxInput(samples.fraud);
        setSampleType("fraud");
        setRunningCompare(true);
        try {
          const comp = await compareTransactionModels(samples.fraud);
          setComparisonResult(comp);
        } finally {
          setRunningCompare(false);
        }
      }
    } catch (err) {
      setErrorMsg(err.message);
      setLoadingCatalog(false);
    }
  };

  const executeGraphML = async (overrideParams = null) => {
    try {
      setLoadingGraphML(true);
      const payload = overrideParams || {
        k_clusters: kMode === "auto" ? null : Number(kMode),
        dbscan_eps: Number(dbEps),
        dbscan_min_samples: Number(dbMinSamples),
      };
      const res = await runGraphMLAnalytics(payload);
      setGraphML(res);
    } catch (err) {
      setErrorMsg(err.message);
    } finally {
      setLoadingGraphML(false);
    }
  };

  useEffect(() => {
    loadCatalogAndInitialCompare();
  }, []);

  useEffect(() => {
    executeGraphML();
  }, [activeDatasetTick]);

  const handleLoadSample = async (kind) => {
    const sample = catalog?.tabular_benchmark?.samples?.[kind];
    if (!sample) return;
    setTxInput({ ...sample });
    setSampleType(kind);
    setRunningCompare(true);
    try {
      const comp = await compareTransactionModels(sample);
      setComparisonResult(comp);
    } catch (err) {
      setErrorMsg(err.message);
    } finally {
      setRunningCompare(false);
    }
  };

  const handleRunCustomCompare = async () => {
    if (!txInput) return;
    setRunningCompare(true);
    try {
      const comp = await compareTransactionModels(txInput);
      setComparisonResult(comp);
    } catch (err) {
      setErrorMsg(err.message);
    } finally {
      setRunningCompare(false);
    }
  };

  const tabularModels = useMemo(() => {
    const modelsObj = catalog?.tabular_benchmark?.models || {};
    return Object.entries(modelsObj).map(([id, info]) => ({ id, ...info }));
  }, [catalog]);

  const gnnMeta = catalog?.graph_neural_network;

  // Compute SVG scatter plot scaling for 2D PCA coordinates
  const scatterBounds = useMemo(() => {
    const pts = graphML?.accounts || [];
    if (pts.length === 0) return { minX: -2, maxX: 2, minY: -2, maxY: 2 };
    let minX = Infinity, maxX = -Infinity, minY = Infinity, maxY = -Infinity;
    pts.forEach((p) => {
      if (p.pca_x < minX) minX = p.pca_x;
      if (p.pca_x > maxX) maxX = p.pca_x;
      if (p.pca_y < minY) minY = p.pca_y;
      if (p.pca_y > maxY) maxY = p.pca_y;
    });
    const padX = Math.max(0.4, (maxX - minX) * 0.15);
    const padY = Math.max(0.4, (maxY - minY) * 0.15);
    return { minX: minX - padX, maxX: maxX + padX, minY: minY - padY, maxY: maxY + padY };
  }, [graphML]);

  const getPointColor = (acc) => {
    if (scatterColorMode === "gnn") {
      if (acc.gnn_flagged) return "#ef4444";
      if ((acc.gnn_fraud_probability || 0) >= 0.25) return "#f97316";
      return "#38bdf8";
    }
    if (scatterColorMode === "kmeans") {
      return SEGMENT_COLORS[acc.kmeans_segment % SEGMENT_COLORS.length];
    }
    if (acc.dbscan_outlier) return "#ef4444";
    return SEGMENT_COLORS[(acc.dbscan_cluster + 1) % SEGMENT_COLORS.length];
  };

  return (
    <div className="ml-lab-container">
      {errorMsg && (
        <div className="global-error-banner">
          <AlertTriangle size={16} />
          <span>{errorMsg}</span>
          <button className="btn-secondary btn-sm" onClick={() => setErrorMsg("")}>Dismiss</button>
        </div>
      )}

      {/* Top Architecture Summary Strip */}
      <section className="ml-pillars-grid">
        <div className="ml-pillar-card">
          <div className="pillar-header">
            <Brain size={18} className="text-highlight" />
            <h3>Supervised & Unsupervised ML</h3>
          </div>
          <p className="text-sm text-secondary">
            Logistic Regression (baseline), Random Forest, XGBoost, and Isolation Forest trained on{" "}
            <strong>{catalog?.tabular_benchmark?.total_rows?.toLocaleString() || "284,807"}</strong>{" "}
            credit card transactions (strict 80/20 stratified split).
          </p>
        </div>

        <div className="ml-pillar-card">
          <div className="pillar-header">
            <Cpu size={18} className="text-warning" />
            <h3>PyTorch Deep Learning</h3>
          </div>
          <p className="text-sm text-secondary">
            <strong>Deep Autoencoder</strong> (bottleneck MSE anomaly detection trained strictly on normal traffic) &{" "}
            <strong>PyTorch Geometric GraphSAGE GNN</strong> for multi-hop account risk propagation.
          </p>
        </div>

        <div className="ml-pillar-card">
          <div className="pillar-header">
            <GitBranch size={18} className="text-success" />
            <h3>Graph Analytics & Clustering</h3>
          </div>
          <p className="text-sm text-secondary">
            NetworkX topology engineering (PageRank, passthrough, velocity) paired with{" "}
            <strong>K-Means</strong> segmentation & <strong>DBSCAN</strong> density group discovery.
          </p>
        </div>
      </section>

      {/* SECTION 1: Model Performance Comparison Matrix */}
      <section className="ml-section-card">
        <div className="ml-section-header">
          <div>
            <h2>1. Trained Model Performance Benchmark (Held-Out Test Evaluation)</h2>
            <p className="text-sm text-secondary">
              Evaluated on {catalog?.tabular_benchmark?.test_rows?.toLocaleString() || "56,962"} unseen credit card test rows
              ({catalog?.tabular_benchmark?.test_fraud_count || 98} actual frauds) and{" "}
              {gnnMeta?.metrics?.test_graphs || 30} unseen synthetic network graphs.
            </p>
          </div>
        </div>

        {loadingCatalog ? (
          <div className="loading-inline"><RefreshCw size={16} className="spin" /> Loading model benchmarks...</div>
        ) : (
          <div className="table-responsive">
            <table className="data-table">
              <thead>
                <tr>
                  <th>Model</th>
                  <th>Family / Paradigm</th>
                  <th>PR-AUC</th>
                  <th>ROC-AUC</th>
                  <th>Precision</th>
                  <th>Recall</th>
                  <th>F1 Score</th>
                  <th>Confusion Matrix (TP / FP / FN)</th>
                  <th>Train Time</th>
                </tr>
              </thead>
              <tbody>
                {tabularModels.map((m) => {
                  const met = m.metrics || {};
                  const cm = met.confusion_matrix || {};
                  return (
                    <tr key={m.id}>
                      <td className="font-semibold text-primary">{m.name}</td>
                      <td><span className="pattern-pill">{m.category}</span></td>
                      <td className="mono font-semibold text-highlight">{(met.pr_auc * 100).toFixed(2)}%</td>
                      <td className="mono">{(met.roc_auc * 100).toFixed(2)}%</td>
                      <td className="mono">{(met.precision * 100).toFixed(1)}%</td>
                      <td className="mono">{(met.recall * 100).toFixed(1)}%</td>
                      <td className="mono font-semibold">{(met.f1 * 100).toFixed(1)}%</td>
                      <td className="mono text-sm">
                        <span className="text-success">TP:{cm.tp}</span> /{" "}
                        <span className="text-warning">FP:{cm.fp}</span> /{" "}
                        <span className="text-critical">FN:{cm.fn}</span>
                      </td>
                      <td className="mono text-sm">{met.training_time_sec}s</td>
                    </tr>
                  );
                })}
                {gnnMeta?.available && (
                  <tr className="row-gnn-highlight">
                    <td className="font-semibold text-primary">{gnnMeta.name}</td>
                    <td><span className="badge badge-low">PyTorch Geometric GNN</span></td>
                    <td className="mono font-semibold text-highlight">{(gnnMeta.metrics.pr_auc * 100).toFixed(2)}%</td>
                    <td className="mono">{(gnnMeta.metrics.roc_auc * 100).toFixed(2)}%</td>
                    <td className="mono">{(gnnMeta.metrics.precision * 100).toFixed(1)}%</td>
                    <td className="mono">{(gnnMeta.metrics.recall * 100).toFixed(1)}%</td>
                    <td className="mono font-semibold">{(gnnMeta.metrics.f1 * 100).toFixed(1)}%</td>
                    <td className="mono text-sm">
                      Synthetic Corpus ({gnnMeta.metrics.test_nodes} test nodes)
                    </td>
                    <td className="mono text-sm">{gnnMeta.metrics.training_time_sec}s</td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* SECTION 2: Live 5-Model Inference Playground */}
      <section className="ml-section-card">
        <div className="ml-section-header">
          <div>
            <h2>2. Live 5-Model Transaction Inference Comparator</h2>
            <p className="text-sm text-secondary">
              Test a real anonymized PCA vector across Logistic Regression, Random Forest, XGBoost, Isolation Forest, and PyTorch Deep Autoencoder simultaneously.
            </p>
          </div>
          <div className="ml-btn-group">
            <button
              className={`btn-sm ${sampleType === "legitimate" ? "btn-primary" : "btn-secondary"}`}
              onClick={() => handleLoadSample("legitimate")}
              disabled={runningCompare}
            >
              Load Legitimate Test Row
            </button>
            <button
              className={`btn-sm ${sampleType === "fraud" ? "btn-primary" : "btn-secondary"}`}
              onClick={() => handleLoadSample("fraud")}
              disabled={runningCompare}
            >
              Load Fraud Test Row
            </button>
            <button
              className="btn-primary btn-sm"
              onClick={handleRunCustomCompare}
              disabled={runningCompare || !txInput}
            >
              <Play size={13} /> {runningCompare ? "Running..." : "Run All 5 Models"}
            </button>
          </div>
        </div>

        {txInput && (
          <div className="tx-tweaker-strip">
            {["Amount", "V14", "V17", "V12", "V10", "V4"].map((feat) => (
              <div key={feat} className="tweaker-field">
                <label className="mono">{feat}</label>
                <input
                  type="number"
                  step="0.1"
                  value={txInput[feat] ?? 0}
                  onChange={(e) =>
                    setTxInput((prev) => ({ ...prev, [feat]: Number(e.target.value) }))
                  }
                />
              </div>
            ))}
          </div>
        )}

        {comparisonResult && (
          <div className="comparison-results-area">
            <div className="consensus-banner">
              <span>
                Multi-Model Consensus:{" "}
                <strong className={comparisonResult.flagged_votes >= 3 ? "text-critical" : "text-success"}>
                  {comparisonResult.consensus}
                </strong>
              </span>
              <span className="mono text-sm">
                {comparisonResult.flagged_votes} / {comparisonResult.models_evaluated} models flagged transaction
              </span>
            </div>

            <div className="model-votes-grid">
              {comparisonResult.results.map((r) => (
                <div
                  key={r.model_id}
                  className={`model-vote-card ${r.flagged ? "vote-flagged" : "vote-clean"}`}
                >
                  <div className="vote-card-top">
                    <strong>{r.model_type}</strong>
                    <span className={`badge ${r.flagged ? "badge-critical" : "badge-low"}`}>
                      {r.prediction}
                    </span>
                  </div>
                  <div className="vote-score-row">
                    <span className="vote-pct">{r.fraud_probability_percent}%</span>
                    <span className="mono text-xs text-muted">{r.latency_ms} ms</span>
                  </div>
                  <div className="bar-track">
                    <div
                      className={`bar-fill ${r.flagged ? "fill-critical" : "fill-low"}`}
                      style={{ width: `${Math.min(100, Math.max(3, r.fraud_probability_percent))}%` }}
                    />
                  </div>
                  {r.reconstruction_mse !== undefined && (
                    <span className="mono text-xs text-secondary">
                      Recon MSE: {r.reconstruction_mse} (thresh {r.threshold})
                    </span>
                  )}
                  {r.anomaly_score !== undefined && (
                    <span className="mono text-xs text-secondary">
                      IF Anomaly Score: {r.anomaly_score}
                    </span>
                  )}
                </div>
              ))}
            </div>
          </div>
        )}
      </section>

      {/* SECTION 3: Graph Analytics — NetworkX + PyTorch Geometric GNN + K-Means + DBSCAN */}
      <section className="ml-section-card">
        <div className="ml-section-header">
          <div>
            <h2>3. Active Network Clustering (K-Means & DBSCAN) + PyTorch Geometric GNN</h2>
            <p className="text-sm text-secondary">
              Applies NetworkX behavioral feature engineering, unsupervised segmentation, density-based outlier discovery, and GraphSAGE inference to the currently loaded transaction dataset.
            </p>
          </div>
          <button
            className="btn-primary btn-sm"
            onClick={() => executeGraphML()}
            disabled={loadingGraphML}
          >
            <RefreshCw size={13} className={loadingGraphML ? "spin" : ""} /> Re-run Graph ML
          </button>
        </div>

        {/* Clustering Hyperparameter Controls */}
        <div className="clustering-controls-bar">
          <div className="ctrl-item">
            <label><Sliders size={13} /> K-Means Segments (k):</label>
            <select value={kMode} onChange={(e) => setKMode(e.target.value)}>
              <option value="auto">Auto (Max Silhouette)</option>
              <option value="2">k = 2</option>
              <option value="3">k = 3</option>
              <option value="4">k = 4</option>
              <option value="5">k = 5</option>
            </select>
          </div>

          <div className="ctrl-item">
            <label>DBSCAN eps ({dbEps}):</label>
            <input
              type="range"
              min="0.6"
              max="3.5"
              step="0.2"
              value={dbEps}
              onChange={(e) => setDbEps(Number(e.target.value))}
            />
          </div>

          <div className="ctrl-item">
            <label>DBSCAN min_samples ({dbMinSamples}):</label>
            <input
              type="range"
              min="2"
              max="6"
              step="1"
              value={dbMinSamples}
              onChange={(e) => setDbMinSamples(Number(e.target.value))}
            />
          </div>

          <div className="ctrl-item">
            <label>2D PCA Scatter Color:</label>
            <select value={scatterColorMode} onChange={(e) => setScatterColorMode(e.target.value)}>
              <option value="gnn">PyG GNN Risk</option>
              <option value="kmeans">K-Means Segments</option>
              <option value="dbscan">DBSCAN Clusters / Outliers</option>
            </select>
          </div>
        </div>

        {graphML && (
          <div className="graph-ml-grid">
            {/* Left: 2D PCA Interactive Scatter Plot */}
            <div className="pca-scatter-panel">
              <div className="panel-subhead">
                <strong>2D PCA Account Embedding Space</strong>
                <span className="mono text-xs text-muted">
                  Var explained: {(graphML.pca_variance_explained[0] * 100).toFixed(1)}% /{" "}
                  {(graphML.pca_variance_explained[1] * 100).toFixed(1)}%
                </span>
              </div>
              <svg viewBox="0 0 460 280" className="pca-svg">
                <line x1="30" y1="250" x2="440" y2="250" stroke="#334155" strokeWidth="1" />
                <line x1="30" y1="20" x2="30" y2="250" stroke="#334155" strokeWidth="1" />
                {graphML.accounts.map((acc) => {
                  const nx =
                    35 +
                    ((acc.pca_x - scatterBounds.minX) /
                      Math.max(scatterBounds.maxX - scatterBounds.minX, 1e-6)) *
                      395;
                  const ny =
                    245 -
                    ((acc.pca_y - scatterBounds.minY) /
                      Math.max(scatterBounds.maxY - scatterBounds.minY, 1e-6)) *
                      215;
                  const fill = getPointColor(acc);
                  const isHovered = hoveredAcc?.account_id === acc.account_id;
                  return (
                    <circle
                      key={acc.account_id}
                      cx={nx}
                      cy={ny}
                      r={isHovered ? 8 : acc.gnn_flagged ? 6 : 4.5}
                      fill={fill}
                      fillOpacity={0.88}
                      stroke={isHovered ? "#ffffff" : "#0f172a"}
                      strokeWidth={isHovered ? 2 : 1}
                      style={{ cursor: "pointer" }}
                      onMouseEnter={() => setHoveredAcc(acc)}
                    />
                  );
                })}
              </svg>

              {hoveredAcc ? (
                <div className="hovered-acc-bar">
                  <strong className="mono text-highlight">{hoveredAcc.account_id}</strong>
                  <span>GNN Risk: <strong>{hoveredAcc.gnn_fraud_percent ?? "N/A"}%</strong></span>
                  <span>K-Means: <strong>#{hoveredAcc.kmeans_segment}</strong></span>
                  <span>DBSCAN: <strong>{hoveredAcc.dbscan_outlier ? "Outlier (-1)" : `Cluster ${hoveredAcc.dbscan_cluster}`}</strong></span>
                  <span>PageRank: <strong className="mono">{hoveredAcc.pagerank}</strong></span>
                </div>
              ) : (
                <div className="hovered-acc-bar text-muted text-xs">
                  Hover over any node to inspect its K-Means segment, DBSCAN cluster, and PyG GNN score.
                </div>
              )}
            </div>

            {/* Right: K-Means & DBSCAN Discoveries */}
            <div className="clustering-summaries">
              <div className="sub-summary-card">
                <div className="panel-subhead">
                  <strong>K-Means Customer Segmentation (k={graphML.kmeans.optimal_k})</strong>
                  {graphML.kmeans.silhouette_score !== null && (
                    <span className="version-pill">Silhouette: {graphML.kmeans.silhouette_score}</span>
                  )}
                </div>
                <div className="segments-list">
                  {graphML.kmeans.segments.map((seg) => (
                    <div key={seg.segment_id} className="segment-row">
                      <span
                        className="seg-color-dot"
                        style={{ backgroundColor: SEGMENT_COLORS[seg.segment_id % SEGMENT_COLORS.length] }}
                      />
                      <div className="seg-info">
                        <strong>{seg.label}</strong>
                        <span className="text-xs text-secondary">
                          {seg.account_count} accounts • Avg In: {seg.avg_in_degree} • Avg Out: {seg.avg_out_degree} • Rapid: {seg.avg_rapid_score}
                        </span>
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              <div className="sub-summary-card">
                <div className="panel-subhead">
                  <strong>DBSCAN Suspicious Group Discovery</strong>
                  <span className="version-pill">
                    {graphML.dbscan.clusters_found} Clusters • {graphML.dbscan.noise_outliers_count} Outliers
                  </span>
                </div>
                <div className="segments-list">
                  {graphML.dbscan.clusters.map((cl) => (
                    <div key={cl.cluster_id} className="segment-row">
                      <span className={`badge ${cl.is_suspicious ? "badge-high" : "badge-low"}`}>
                        {cl.is_outlier_group ? "OUTLIER" : `GRP #${cl.cluster_id}`}
                      </span>
                      <div className="seg-info">
                        <strong>{cl.cluster_name} ({cl.account_count} accts)</strong>
                        <span className="text-xs text-secondary mono">
                          {cl.accounts.slice(0, 4).join(", ")}
                          {cl.accounts.length > 4 ? ` +${cl.accounts.length - 4} more` : ""}
                        </span>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </div>
        )}

        {/* PyTorch Geometric GNN Account Risk Table */}
        {graphML && graphML.accounts.length > 0 && (
          <div className="gnn-table-wrapper">
            <div className="panel-subhead" style={{ marginTop: "1rem", marginBottom: "0.5rem" }}>
              <strong>PyTorch Geometric GNN (GraphSAGE) & Account Anomaly Ranking (Top 15 Accounts)</strong>
              <span className="text-xs text-muted">
                Flagged by GNN: {graphML.gnn.flagged_accounts_count} / {graphML.accounts_count} accounts
              </span>
            </div>
            <div className="table-responsive">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Account ID</th>
                    <th>PyG GNN Risk</th>
                    <th>GNN Status</th>
                    <th>K-Means Segment</th>
                    <th>DBSCAN</th>
                    <th>Isolation Forest</th>
                    <th>In / Out Deg</th>
                    <th>Passthrough</th>
                    <th>PageRank</th>
                  </tr>
                </thead>
                <tbody>
                  {graphML.accounts.slice(0, 15).map((acc) => (
                    <tr key={acc.account_id} className={acc.gnn_flagged ? "row-flagged" : ""}>
                      <td className="mono font-semibold">{acc.account_id}</td>
                      <td className="mono font-semibold text-highlight">
                        {acc.gnn_fraud_percent !== null ? `${acc.gnn_fraud_percent}%` : "N/A"}
                      </td>
                      <td>
                        <span className={`badge ${acc.gnn_flagged ? "badge-critical" : "badge-low"}`}>
                          {acc.gnn_flagged ? "HIGH RISK" : "NORMAL"}
                        </span>
                      </td>
                      <td className="text-xs">{acc.kmeans_label}</td>
                      <td className="mono text-xs">
                        {acc.dbscan_outlier ? (
                          <span className="text-critical">Outlier (-1)</span>
                        ) : (
                          `Cluster ${acc.dbscan_cluster}`
                        )}
                      </td>
                      <td className="mono text-xs">
                        {acc.isolation_flagged ? (
                          <span className="text-warning">Anomaly ({acc.isolation_anomaly_score})</span>
                        ) : (
                          `Normal (${acc.isolation_anomaly_score})`
                        )}
                      </td>
                      <td className="mono text-xs">{acc.in_degree} / {acc.out_degree}</td>
                      <td className="mono text-xs">{acc.passthrough_ratio}</td>
                      <td className="mono text-xs">{acc.pagerank}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </section>
    </div>
  );
}
