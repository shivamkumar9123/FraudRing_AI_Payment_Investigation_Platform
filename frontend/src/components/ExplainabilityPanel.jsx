import React, { useEffect, useMemo, useState } from "react";
import {
  AlertTriangle,
  ArrowDownRight,
  ArrowUpRight,
  BarChart3,
  CheckCircle2,
  Cpu,
  Play,
  RefreshCw,
  ShieldAlert,
  Sparkles,
} from "lucide-react";
import {
  explainPredictTransaction,
  explainTransactionById,
  getExplainabilitySummary,
  getMLCatalog,
} from "../services/api";

const MODEL_OPTIONS = [
  { id: "xgboost", label: "XGBoost (TreeExplainer)" },
  { id: "random_forest", label: "Random Forest (TreeExplainer)" },
  { id: "logistic_regression", label: "Logistic Regression (LinearExplainer)" },
];

export default function ExplainabilityPanel({ transactions = [] }) {
  const [selectedModel, setSelectedModel] = useState("xgboost");
  const [summary, setSummary] = useState(null);
  const [loadingSummary, setLoadingSummary] = useState(true);

  const [samples, setSamples] = useState(null);
  const [txInput, setTxInput] = useState(null);
  const [samplePreset, setSamplePreset] = useState("fraud");

  const [explainScope, setExplainScope] = useState("tabular"); // "tabular" | "graph_id"
  const [selectedTxId, setSelectedTxId] = useState("");
  const [localExp, setLocalExp] = useState(null);
  const [loadingLocal, setLoadingLocal] = useState(false);
  const [errorMsg, setErrorMsg] = useState("");

  useEffect(() => {
    if (transactions.length > 0 && !selectedTxId) {
      setSelectedTxId(transactions[0].transaction_id);
    }
  }, [transactions, selectedTxId]);

  const loadSummary = async (modelId) => {
    try {
      setLoadingSummary(true);
      setErrorMsg("");
      const data = await getExplainabilitySummary(modelId);
      setSummary(data);
    } catch (err) {
      setErrorMsg(err.message);
    } finally {
      setLoadingSummary(false);
    }
  };

  useEffect(() => {
    loadSummary(selectedModel);
  }, [selectedModel]);

  useEffect(() => {
    const initSamples = async () => {
      try {
        const cat = await getMLCatalog();
        const s = cat?.tabular_benchmark?.samples;
        if (s) {
          setSamples(s);
          if (s.fraud) {
            setTxInput({ ...s.fraud });
            const exp = await explainPredictTransaction("xgboost", s.fraud);
            setLocalExp(exp);
          }
        }
      } catch (err) {
        setErrorMsg(err.message);
      }
    };
    initSamples();
  }, []);

  const handleRunTabularExplain = async (modelOverride = selectedModel, txOverride = txInput) => {
    if (!txOverride) return;
    try {
      setLoadingLocal(true);
      setErrorMsg("");
      setExplainScope("tabular");
      const res = await explainPredictTransaction(modelOverride, txOverride);
      setLocalExp(res);
    } catch (err) {
      setErrorMsg(err.message);
    } finally {
      setLoadingLocal(false);
    }
  };

  const handleRunGraphTxExplain = async (txId = selectedTxId) => {
    if (!txId) return;
    try {
      setLoadingLocal(true);
      setErrorMsg("");
      setExplainScope("graph_id");
      const res = await explainTransactionById(txId, selectedModel);
      setLocalExp(res);
    } catch (err) {
      setErrorMsg(err.message);
    } finally {
      setLoadingLocal(false);
    }
  };

  const handleModelChange = async (newModel) => {
    setSelectedModel(newModel);
    if (explainScope === "tabular" && txInput) {
      await handleRunTabularExplain(newModel, txInput);
    }
  };

  const handleSelectPreset = async (presetKey) => {
    if (!samples?.[presetKey]) return;
    const chosen = { ...samples[presetKey] };
    setSamplePreset(presetKey);
    setTxInput(chosen);
    await handleRunTabularExplain(selectedModel, chosen);
  };

  // Normalization for Global Feature Importance Bar Chart
  const maxGlobalImp = useMemo(() => {
    const list = summary?.top_features || [];
    return Math.max(...list.map((f) => f.mean_abs_shap), 1e-6);
  }, [summary]);

  // Beeswarm bounds
  const beeswarmRange = useMemo(() => {
    const rows = summary?.beeswarm_summary || [];
    let minV = -0.1;
    let maxV = 0.1;
    rows.forEach((r) => {
      r.points.forEach((p) => {
        if (p.shap_value < minV) minV = p.shap_value;
        if (p.shap_value > maxV) maxV = p.shap_value;
      });
    });
    const absMax = Math.max(Math.abs(minV), Math.abs(maxV), 0.1);
    return { min: -absMax * 1.1, max: absMax * 1.1 };
  }, [summary]);

  // Waterfall coordinate scale
  const waterfallScale = useMemo(() => {
    const steps = localExp?.waterfall || [];
    if (steps.length === 0) return { min: -1, max: 1 };
    let minV = localExp.base_value;
    let maxV = localExp.base_value;
    steps.forEach((s) => {
      minV = Math.min(minV, s.cumulative_start, s.cumulative_end);
      maxV = Math.max(maxV, s.cumulative_start, s.cumulative_end);
    });
    const span = Math.max(maxV - minV, 1e-4);
    return { min: minV - span * 0.12, max: maxV + span * 0.12 };
  }, [localExp]);

  const toX = (val, range, left = 135, width = 320) => {
    return left + ((val - range.min) / Math.max(range.max - range.min, 1e-6)) * width;
  };

  const getHeatColor = (normVal) => {
    // Interpolate blue (#38bdf8) -> purple (#a855f7) -> red (#ef4444)
    if (normVal < 0.5) {
      return normVal < 0.25 ? "#38bdf8" : "#818cf8";
    }
    return normVal < 0.75 ? "#f97316" : "#ef4444";
  };

  return (
    <div className="xai-lab-container">
      {errorMsg && (
        <div className="global-error-banner">
          <AlertTriangle size={16} />
          <span>{errorMsg}</span>
          <button className="btn-secondary btn-sm" onClick={() => setErrorMsg("")}>Dismiss</button>
        </div>
      )}

      {/* Top Controls Bar */}
      <section className="xai-header-bar">
        <div>
          <div className="flex-align-gap">
            <Sparkles size={20} className="text-highlight" />
            <h2>SHAP Explainable AI (XAI) Diagnostic Lab</h2>
          </div>
          <p className="text-sm text-secondary">
            Global feature attributions (TreeExplainer / LinearExplainer) and individual transaction waterfall decomposition.
          </p>
        </div>

        <div className="xai-model-selector">
          <label className="text-sm text-muted">Active SHAP Model:</label>
          <select value={selectedModel} onChange={(e) => handleModelChange(e.target.value)}>
            {MODEL_OPTIONS.map((opt) => (
              <option key={opt.id} value={opt.id}>{opt.label}</option>
            ))}
          </select>
        </div>
      </section>

      {/* GLOBAL EXPLAINABILITY: Importance Bar Chart + Beeswarm Summary Plot */}
      <section className="xai-global-grid">
        {/* Global Bar Chart */}
        <div className="ml-section-card">
          <div className="panel-subhead">
            <strong>Global Feature Importance (Mean |SHAP Value|)</strong>
            <span className="version-pill">{summary?.explainer_type || "SHAP"}</span>
          </div>
          {loadingSummary ? (
            <div className="loading-inline"><RefreshCw size={15} className="spin" /> Computing global SHAP importance...</div>
          ) : (
            <svg viewBox="0 0 470 300" className="xai-svg">
              {(summary?.top_features || []).slice(0, 10).map((item, idx) => {
                const y = 18 + idx * 27;
                const barW = Math.max(4, (item.mean_abs_shap / maxGlobalImp) * 280);
                const isPos = item.mean_signed_shap >= 0;
                return (
                  <g key={item.feature}>
                    <text x="10" y={y + 13} fill="#cbd5e1" fontSize="11" fontFamily="monospace">
                      {item.feature}
                    </text>
                    <rect
                      x="75"
                      y={y + 2}
                      width={barW}
                      height="15"
                      rx="3"
                      fill={isPos ? "#38bdf8" : "#f97316"}
                      fillOpacity="0.88"
                    />
                    <text x={82 + barW} y={y + 13} fill="#94a3b8" fontSize="10" fontFamily="monospace">
                      {item.mean_abs_shap.toFixed(4)}
                    </text>
                  </g>
                );
              })}
            </svg>
          )}
        </div>

        {/* Global SHAP Beeswarm / Summary Dot Plot */}
        <div className="ml-section-card">
          <div className="panel-subhead">
            <strong>SHAP Summary Plot (Feature Value vs. Fraud Impact)</strong>
            <span className="text-xs text-muted">Blue = Low Value • Red = High Value</span>
          </div>
          {loadingSummary ? (
            <div className="loading-inline"><RefreshCw size={15} className="spin" /> Generating beeswarm summary...</div>
          ) : (
            <svg viewBox="0 0 480 300" className="xai-svg">
              {/* Zero Impact Vertical Axis */}
              {(() => {
                const zeroX = toX(0, beeswarmRange, 78, 370);
                return (
                  <line
                    x1={zeroX}
                    y1="10"
                    x2={zeroX}
                    y2="282"
                    stroke="#64748b"
                    strokeDasharray="3 3"
                    strokeWidth="1"
                  />
                );
              })()}
              {(summary?.beeswarm_summary || []).slice(0, 10).map((row, rIdx) => {
                const cyBase = 24 + rIdx * 26;
                return (
                  <g key={row.feature}>
                    <text x="8" y={cyBase + 4} fill="#cbd5e1" fontSize="10.5" fontFamily="monospace">
                      {row.feature}
                    </text>
                    {row.points.map((pt, pIdx) => {
                      const cx = toX(pt.shap_value, beeswarmRange, 78, 370);
                      const jitter = ((pIdx % 7) - 3) * 1.4;
                      return (
                        <circle
                          key={pIdx}
                          cx={cx}
                          cy={cyBase + jitter}
                          r="2.8"
                          fill={getHeatColor(pt.normalized_value)}
                          fillOpacity="0.78"
                        >
                          <title>{`${row.feature}=${pt.feature_value} | SHAP=${pt.shap_value}`}</title>
                        </circle>
                      );
                    })}
                  </g>
                );
              })}
              <text x="230" y="295" fill="#64748b" fontSize="10" textAnchor="middle">
                ← Reduces Fraud Risk (SHAP &lt; 0) | Increases Fraud Risk (SHAP &gt; 0) →
              </text>
            </svg>
          )}
        </div>
      </section>

      {/* LOCAL TRANSACTION EXPLAINER */}
      <section className="ml-section-card">
        <div className="ml-section-header">
          <div>
            <h2>Individual Transaction SHAP Explanation & Waterfall</h2>
            <p className="text-sm text-secondary">
              Inspect exact feature contributions driving a transaction&apos;s fraud classification and risk probability.
            </p>
          </div>
        </div>

        {/* Mode Switcher: Credit Card Model Payload vs Active Graph Transaction ID */}
        <div className="xai-input-controls">
          <div className="xai-control-block">
            <span className="text-xs text-muted uppercase">A. Credit Card Model Payload ({selectedModel}):</span>
            <div className="ml-btn-group">
              <button
                className={`btn-sm ${explainScope === "tabular" && samplePreset === "fraud" ? "btn-primary" : "btn-secondary"}`}
                onClick={() => handleSelectPreset("fraud")}
                disabled={loadingLocal}
              >
                Explain Fraud Sample
              </button>
              <button
                className={`btn-sm ${explainScope === "tabular" && samplePreset === "legitimate" ? "btn-primary" : "btn-secondary"}`}
                onClick={() => handleSelectPreset("legitimate")}
                disabled={loadingLocal}
              >
                Explain Legitimate Sample
              </button>
              <button
                className="btn-primary btn-sm"
                onClick={() => handleRunTabularExplain()}
                disabled={loadingLocal || !txInput}
              >
                <Play size={13} /> Explain Edited Values
              </button>
            </div>
          </div>

          {transactions.length > 0 && (
            <div className="xai-control-block">
              <span className="text-xs text-muted uppercase">B. Active Network Transaction ID:</span>
              <div className="ml-btn-group">
                <select
                  value={selectedTxId}
                  onChange={(e) => setSelectedTxId(e.target.value)}
                  className="xai-tx-select"
                >
                  {transactions.map((t) => (
                    <option key={t.transaction_id} value={t.transaction_id}>
                      {t.transaction_id} ({t.sender_id} → {t.receiver_id}, ${t.amount})
                    </option>
                  ))}
                </select>
                <button
                  className={`btn-sm ${explainScope === "graph_id" ? "btn-primary" : "btn-secondary"}`}
                  onClick={() => handleRunGraphTxExplain(selectedTxId)}
                  disabled={loadingLocal}
                >
                  Explain Tx ID
                </button>
              </div>
            </div>
          )}
        </div>

        {explainScope === "tabular" && txInput && (
          <div className="tx-tweaker-strip">
            {["Amount", "V14", "V17", "V12", "V10", "V4"].map((feat) => (
              <div key={feat} className="tweaker-field">
                <label className="mono">{feat}</label>
                <input
                  type="number"
                  step="0.2"
                  value={txInput[feat] ?? 0}
                  onChange={(e) =>
                    setTxInput((prev) => ({ ...prev, [feat]: Number(e.target.value) }))
                  }
                />
              </div>
            ))}
          </div>
        )}

        {loadingLocal ? (
          <div className="loading-inline"><RefreshCw size={16} className="spin" /> Calculating SHAP attributions...</div>
        ) : localExp && (
          <div className="xai-explanation-body">
            {/* Decision Banner */}
            <div className={`xai-verdict-banner ${localExp.prediction === "FRAUD" ? "verdict-fraud" : "verdict-legit"}`}>
              <div className="verdict-main">
                <div className="flex-align-gap">
                  <span className={`badge ${localExp.prediction === "FRAUD" ? "badge-critical" : "badge-low"}`}>
                    {localExp.prediction}
                  </span>
                  <strong>{localExp.model_name}</strong>
                  <span className="mono text-xs text-muted">({localExp.explainer_type})</span>
                </div>
                <p className="verdict-narrative">{localExp.explanation_summary}</p>
              </div>
              <div className="verdict-kpis">
                <div className="vkpi">
                  <span>Fraud Risk Score</span>
                  <strong className={localExp.risk_score >= 50 ? "text-critical" : "text-success"}>
                    {localExp.risk_score} / 100
                  </strong>
                </div>
                <div className="vkpi">
                  <span>Fraud Prob</span>
                  <strong>{localExp.fraud_probability_percent}%</strong>
                </div>
                <div className="vkpi">
                  <span>Model Confidence</span>
                  <strong>{localExp.model_confidence_percent}%</strong>
                </div>
              </div>
            </div>

            {/* SHAP Waterfall Chart + Positive/Negative Impact Breakdown */}
            <div className="xai-waterfall-grid">
              <div className="waterfall-card">
                <div className="panel-subhead">
                  <strong>SHAP Waterfall Plot (Base → Final Prediction)</strong>
                  <span className="mono text-xs text-muted">
                    E[f(x)] = {localExp.base_value} → f(x) = {localExp.model_output_value}
                  </span>
                </div>
                <svg viewBox="0 0 500 320" className="xai-svg">
                  {/* Base Vertical Reference Line */}
                  {(() => {
                    const baseX = toX(localExp.base_value, waterfallScale, 145, 315);
                    return (
                      <line
                        x1={baseX}
                        y1="10"
                        x2={baseX}
                        y2="295"
                        stroke="#475569"
                        strokeDasharray="3 3"
                        strokeWidth="1"
                      />
                    );
                  })()}
                  {(localExp.waterfall || []).map((step, idx) => {
                    const y = 16 + idx * 25;
                    const xStart = toX(step.cumulative_start, waterfallScale, 145, 315);
                    const xEnd = toX(step.cumulative_end, waterfallScale, 145, 315);
                    const rectX = Math.min(xStart, xEnd);
                    const rectW = Math.max(3, Math.abs(xEnd - xStart));
                    return (
                      <g key={idx}>
                        <text x="8" y={y + 13} fill="#cbd5e1" fontSize="10" fontFamily="monospace">
                          {step.label.slice(0, 20)}
                        </text>
                        <rect
                          x={rectX}
                          y={y + 3}
                          width={rectW}
                          height="15"
                          rx="2"
                          fill={step.is_positive ? "#ef4444" : "#38bdf8"}
                          fillOpacity="0.9"
                        />
                        <text
                          x={Math.max(xStart, xEnd) + 5}
                          y={y + 13}
                          fill={step.is_positive ? "#fca5a5" : "#7dd3fc"}
                          fontSize="9.5"
                          fontFamily="monospace"
                        >
                          {step.contribution >= 0 ? `+${step.contribution.toFixed(3)}` : step.contribution.toFixed(3)}
                        </text>
                      </g>
                    );
                  })}
                </svg>
              </div>

              {/* Positive vs Negative Impact Cards */}
              <div className="xai-drivers-column">
                <div className="driver-card driver-positive">
                  <div className="panel-subhead">
                    <span className="flex-align-gap text-critical">
                      <ArrowUpRight size={16} /> <strong>Top Features Increasing Fraud Risk</strong>
                    </span>
                  </div>
                  {localExp.top_positive_drivers.length === 0 ? (
                    <p className="text-xs text-muted">No positive fraud risk drivers detected.</p>
                  ) : (
                    localExp.top_positive_drivers.map((d) => (
                      <div key={d.feature} className="driver-row">
                        <span className="mono">{d.feature} = {d.value}</span>
                        <span className="mono text-critical font-semibold">+{d.shap_value.toFixed(4)}</span>
                      </div>
                    ))
                  )}
                </div>

                <div className="driver-card driver-negative">
                  <div className="panel-subhead">
                    <span className="flex-align-gap text-highlight">
                      <ArrowDownRight size={16} /> <strong>Top Features Reducing Fraud Probability</strong>
                    </span>
                  </div>
                  {localExp.top_negative_drivers.length === 0 ? (
                    <p className="text-xs text-muted">No negative offsetting drivers detected.</p>
                  ) : (
                    localExp.top_negative_drivers.map((d) => (
                      <div key={d.feature} className="driver-row">
                        <span className="mono">{d.feature} = {d.value}</span>
                        <span className="mono text-highlight font-semibold">{d.shap_value.toFixed(4)}</span>
                      </div>
                    ))
                  )}
                </div>
              </div>
            </div>
          </div>
        )}
      </section>
    </div>
  );
}
