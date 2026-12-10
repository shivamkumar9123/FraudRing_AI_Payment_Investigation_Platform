const API_BASE = import.meta.env.VITE_API_BASE_URL || "";

export async function checkHealth() {
  const res = await fetch(`${API_BASE}/health`);
  if (!res.ok) throw new Error("Health check failed");
  return res.json();
}

export async function loadSampleData() {
  const res = await fetch(`${API_BASE}/graph/load-sample`, { method: "POST" });
  if (!res.ok) throw new Error("Failed to load sample dataset");
  return res.json();
}

export async function runAnalysis() {
  const res = await fetch(`${API_BASE}/graph/analyze`, { method: "POST" });
  if (!res.ok) throw new Error("Failed to run graph analysis");
  return res.json();
}

export async function getDashboardSummary() {
  const res = await fetch(`${API_BASE}/dashboard/summary`);
  if (!res.ok) throw new Error("Failed to fetch dashboard summary");
  return res.json();
}

export async function getGroupDetails(groupId) {
  const res = await fetch(`${API_BASE}/graph/groups/${encodeURIComponent(groupId)}`);
  if (!res.ok) throw new Error(`Failed to fetch details for group ${groupId}`);
  return res.json();
}

export async function updateGroupStatus(groupId, { status, notes, assigned_to }) {
  const res = await fetch(`${API_BASE}/graph/groups/${encodeURIComponent(groupId)}/status`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ status, notes, assigned_to }),
  });
  if (!res.ok) throw new Error(`Failed to update status for group ${groupId}`);
  return res.json();
}

export async function uploadCsvFile(file) {
  const formData = new FormData();
  formData.append("file", file);
  const res = await fetch(`${API_BASE}/graph/upload-csv`, {
    method: "POST",
    body: formData,
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.detail || "CSV upload failed");
  }
  return res.json();
}

export async function getTransactionDetails(transactionId) {
  const res = await fetch(`${API_BASE}/graph/transactions/${encodeURIComponent(transactionId)}`);
  if (!res.ok) throw new Error("Failed to fetch transaction details");
  return res.json();
}

export async function getPayPalStatus() {
  const res = await fetch(`${API_BASE}/paypal/status`);
  if (!res.ok) throw new Error("Failed to fetch PayPal status");
  return res.json();
}

export async function createPayPalOrder(amount, currency = "USD") {
  const res = await fetch(`${API_BASE}/paypal/create-order`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ amount: Number(amount), currency }),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.detail || "Failed to create PayPal order");
  }
  return res.json();
}

export async function capturePayPalOrder(orderId) {
  const res = await fetch(`${API_BASE}/paypal/capture-order`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ order_id: orderId }),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.detail || "Failed to capture PayPal order");
  }
  return res.json();
}

export async function getMLCatalog() {
  const res = await fetch(`${API_BASE}/ml/catalog`);
  if (!res.ok) throw new Error("Failed to fetch ML & Deep Learning catalog");
  return res.json();
}

export async function compareTransactionModels(transactionPayload) {
  const res = await fetch(`${API_BASE}/ml/compare-transaction`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(transactionPayload),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.detail || "Model comparison failed");
  }
  return res.json();
}

export async function runGraphMLAnalytics(params = {}) {
  const res = await fetch(`${API_BASE}/ml/graph-analytics/run`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(params),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.detail || "Failed to run Graph ML analytics");
  }
  return res.json();
}

// SHAP Explainability APIs
export async function getExplainabilitySummary(modelName = "xgboost") {
  const res = await fetch(`${API_BASE}/explainability/summary/${encodeURIComponent(modelName)}`);
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.detail || "Failed to load SHAP summary");
  }
  return res.json();
}

export async function explainPredictTransaction(modelName, transaction) {
  const res = await fetch(`${API_BASE}/explainability/predict`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ model_name: modelName, transaction }),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.detail || "Failed to compute SHAP explanation");
  }
  return res.json();
}

export async function explainTransactionById(transactionId, modelName = "xgboost") {
  const res = await fetch(`${API_BASE}/explainability/transaction/${encodeURIComponent(transactionId)}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ model_name: modelName }),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.detail || "Failed to explain transaction");
  }
  return res.json();
}

// Neo4j Fraud Network APIs
export async function getGraphOverview() {
  const res = await fetch(`${API_BASE}/graph/overview`);
  if (!res.ok) throw new Error("Failed to fetch graph overview");
  return res.json();
}

export async function getGraphAccountDetails(accountId) {
  const res = await fetch(`${API_BASE}/graph/accounts/${encodeURIComponent(accountId)}`);
  if (!res.ok) throw new Error(`Failed to fetch account details for ${accountId}`);
  return res.json();
}

export async function getGraphFraudRings() {
  const res = await fetch(`${API_BASE}/graph/fraud-rings`);
  if (!res.ok) throw new Error("Failed to fetch fraud ring discoveries");
  return res.json();
}

export async function getGraphSuspiciousTransactions() {
  const res = await fetch(`${API_BASE}/graph/suspicious-transactions`);
  if (!res.ok) throw new Error("Failed to fetch suspicious transactions");
  return res.json();
}

export async function syncGraphToNeo4j() {
  const res = await fetch(`${API_BASE}/graph/sync`, { method: "POST" });
  if (!res.ok) throw new Error("Failed to sync graph");
  return res.json();
}

// AI Investigation Assistant APIs
export async function getAIHealth() {
  const res = await fetch(`${API_BASE}/ai/health`);
  if (!res.ok) throw new Error("Failed to fetch AI assistant status");
  return res.json();
}

export async function getAISuggestions() {
  const res = await fetch(`${API_BASE}/ai/suggestions`);
  if (!res.ok) throw new Error("Failed to fetch suggested questions");
  return res.json();
}

export async function listAIConversations() {
  const res = await fetch(`${API_BASE}/ai/conversations`);
  if (!res.ok) throw new Error("Failed to list conversations");
  return res.json();
}

export async function getAIConversation(conversationId) {
  const res = await fetch(`${API_BASE}/ai/conversations/${encodeURIComponent(conversationId)}`);
  if (!res.ok) throw new Error("Failed to load conversation");
  return res.json();
}

export async function deleteAIConversation(conversationId) {
  const res = await fetch(`${API_BASE}/ai/conversations/${encodeURIComponent(conversationId)}`, {
    method: "DELETE",
  });
  if (!res.ok) throw new Error("Failed to delete conversation");
  return res.json();
}

export async function generateInvestigationReport(targetId = null, scope = "full") {
  const res = await fetch(`${API_BASE}/ai/investigation-report`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ target_id: targetId, scope }),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.detail || "Failed to generate investigation report");
  }
  return res.json();
}

export function getInvestigationReportPdfUrl(reportId) {
  return `${API_BASE}/ai/investigation-report/${encodeURIComponent(reportId)}/pdf`;
}

export async function streamAIChat({ message, conversationId, onMeta, onToken, onDone }) {
  const res = await fetch(`${API_BASE}/ai/chat`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      message,
      conversation_id: conversationId || null,
      stream: true,
    }),
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({}));
    throw new Error(err.detail || "AI chat request failed");
  }

  const reader = res.body.getReader();
  const decoder = new TextDecoder("utf-8");
  let buffer = "";

  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });
    const lines = buffer.split("\n\n");
    buffer = lines.pop() || "";

    for (const block of lines) {
      const dataLine = block.split("\n").find((l) => l.startsWith("data: "));
      if (!dataLine) continue;
      const evt = JSON.parse(dataLine.slice(6));
      if (evt.type === "meta" && onMeta) onMeta(evt);
      else if (evt.type === "token" && onToken) onToken(evt.content);
      else if (evt.type === "done" && onDone) onDone();
    }
  }
}
