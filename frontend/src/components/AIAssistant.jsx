import React, { useEffect, useRef, useState } from "react";
import ReactMarkdown from "react-markdown";
import {
  AlertTriangle,
  Bot,
  Check,
  Copy,
  Database,
  Download,
  FileText,
  MessageSquarePlus,
  Moon,
  Send,
  Sparkles,
  Sun,
  Trash2,
  User,
  Wrench,
} from "lucide-react";
import {
  deleteAIConversation,
  generateInvestigationReport,
  getAIConversation,
  getAIHealth,
  getAISuggestions,
  getInvestigationReportPdfUrl,
  listAIConversations,
  streamAIChat,
} from "../services/api";

const DEFAULT_SUGGESTIONS = [
  "Analyze the highest-risk transactions.",
  "Explain why transaction TX_CYC_001 was flagged.",
  "Find suspicious account connections.",
  "Compare Random Forest and XGBoost.",
  "Investigate the largest suspicious fraud ring.",
  "Generate a fraud investigation report.",
];

export default function AIAssistant() {
  const [aiHealth, setAiHealth] = useState(null);
  const [suggestions, setSuggestions] = useState(DEFAULT_SUGGESTIONS);
  const [conversations, setConversations] = useState([]);
  const [activeConversationId, setActiveConversationId] = useState(null);
  const [messages, setMessages] = useState([]);

  const [inputText, setInputText] = useState("");
  const [streaming, setStreaming] = useState(false);
  const [errorMsg, setErrorMsg] = useState("");
  const [copiedIdx, setCopiedIdx] = useState(null);
  const [lightTheme, setLightTheme] = useState(false);
  const [exportingPdf, setExportingPdf] = useState(false);

  const chatEndRef = useRef(null);

  const refreshSidebar = async () => {
    try {
      const [h, s, c] = await Promise.all([
        getAIHealth(),
        getAISuggestions(),
        listAIConversations(),
      ]);
      setAiHealth(h);
      if (s?.suggestions?.length) setSuggestions(s.suggestions);
      setConversations(c?.conversations || []);
    } catch (err) {
      setErrorMsg(err.message);
    }
  };

  useEffect(() => {
    refreshSidebar();
  }, []);

  useEffect(() => {
    chatEndRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [messages, streaming]);

  const handleLoadConversation = async (cid) => {
    try {
      setErrorMsg("");
      const data = await getAIConversation(cid);
      setActiveConversationId(cid);
      setMessages(
        (data.messages || []).map((m) => ({
          role: m.role,
          content: m.content,
          tools_used: m.tools_used || [],
          rag_sources: m.rag_sources || [],
          generated_report_id: m.metadata?.generated_report_id || null,
        }))
      );
    } catch (err) {
      setErrorMsg(err.message);
    }
  };

  const handleNewConversation = () => {
    setActiveConversationId(null);
    setMessages([]);
    setErrorMsg("");
  };

  const handleDeleteConversation = async (cid, e) => {
    e.stopPropagation();
    try {
      await deleteAIConversation(cid);
      if (activeConversationId === cid) {
        handleNewConversation();
      }
      await refreshSidebar();
    } catch (err) {
      setErrorMsg(err.message);
    }
  };

  const handleSendMessage = async (textOverride = null) => {
    const query = (textOverride ?? inputText).trim();
    if (!query || streaming) return;

    setInputText("");
    setErrorMsg("");
    setStreaming(true);

    // Append user bubble + empty streaming assistant placeholder
    setMessages((prev) => [
      ...prev,
      { role: "user", content: query },
      {
        role: "assistant",
        content: "",
        tools_used: [],
        rag_sources: [],
        generated_report_id: null,
        isStreaming: true,
      },
    ]);

    let convIdUsed = activeConversationId;

    try {
      await streamAIChat({
        message: query,
        conversationId: activeConversationId,
        onMeta: (meta) => {
          convIdUsed = meta.conversation_id;
          setActiveConversationId(meta.conversation_id);
          setMessages((prev) => {
            const copy = [...prev];
            const last = copy[copy.length - 1];
            copy[copy.length - 1] = {
              ...last,
              tools_used: meta.tools_used || [],
              rag_sources: meta.rag_sources || [],
              generated_report_id: meta.generated_report_id || null,
              provider: meta.provider,
              model: meta.model,
            };
            return copy;
          });
        },
        onToken: (chunk) => {
          setMessages((prev) => {
            const copy = [...prev];
            const last = copy[copy.length - 1];
            copy[copy.length - 1] = {
              ...last,
              content: last.content + chunk,
            };
            return copy;
          });
        },
        onDone: () => {
          setMessages((prev) => {
            const copy = [...prev];
            const last = copy[copy.length - 1];
            copy[copy.length - 1] = { ...last, isStreaming: false };
            return copy;
          });
        },
      });

      if (convIdUsed) {
        const listRes = await listAIConversations();
        setConversations(listRes?.conversations || []);
      }
    } catch (err) {
      setErrorMsg(err.message);
      setMessages((prev) => prev.slice(0, -1));
    } finally {
      setStreaming(false);
    }
  };

  const handleCopy = (content, idx) => {
    navigator.clipboard.writeText(content);
    setCopiedIdx(idx);
    setTimeout(() => setCopiedIdx(null), 2000);
  };

  const handleDownloadQuickReport = async () => {
    try {
      setExportingPdf(true);
      const rpt = await generateInvestigationReport(null, "full");
      const url = getInvestigationReportPdfUrl(rpt.report_id);
      window.open(url, "_blank", "noopener,noreferrer");
    } catch (err) {
      setErrorMsg(err.message);
    } finally {
      setExportingPdf(false);
    }
  };

  return (
    <div className={`ai-assistant-shell ${lightTheme ? "ai-theme-light" : ""}`}>
      {/* Left Sidebar: History & Telemetry */}
      <aside className="ai-sidebar">
        <div className="ai-sidebar-top">
          <button className="btn-primary ai-new-chat-btn" onClick={handleNewConversation}>
            <MessageSquarePlus size={15} /> New Investigation
          </button>
          <button
            className="btn-secondary ai-report-btn"
            onClick={handleDownloadQuickReport}
            disabled={exportingPdf}
          >
            <FileText size={15} /> {exportingPdf ? "Generating..." : "Export PDF Report"}
          </button>
        </div>

        <div className="ai-history-list">
          <span className="ai-sidebar-heading">Saved Investigations</span>
          {conversations.length === 0 ? (
            <p className="text-xs text-muted">No saved threads yet. Ask a question to begin.</p>
          ) : (
            conversations.map((c) => (
              <div
                key={c.conversation_id}
                className={`ai-history-item ${activeConversationId === c.conversation_id ? "active" : ""}`}
                onClick={() => handleLoadConversation(c.conversation_id)}
              >
                <div className="ai-history-title">{c.title}</div>
                <button
                  type="button"
                  className="ai-del-btn"
                  onClick={(e) => handleDeleteConversation(c.conversation_id, e)}
                  title="Delete conversation"
                >
                  <Trash2 size={13} />
                </button>
              </div>
            ))
          )}
        </div>

        {aiHealth && (
          <div className="ai-health-box">
            <div className="health-line">
              <span>LLM Engine</span>
              <strong className="mono">{aiHealth.llm?.active_provider}</strong>
            </div>
            <div className="health-line">
              <span>RAG Store</span>
              <strong className="mono">
                {aiHealth.rag?.vector_db} ({aiHealth.rag?.indexed_chunks} chunks)
              </strong>
            </div>
            <div className="health-line">
              <span>Tools Online</span>
              <strong className="mono">{aiHealth.tools_registered} Read-Only Tools</strong>
            </div>
          </div>
        )}
      </aside>

      {/* Main Conversational Workspace */}
      <section className="ai-chat-main">
        {/* Assistant Header */}
        <div className="ai-chat-header">
          <div className="flex-align-gap">
            <Bot size={20} className="text-highlight" />
            <div>
              <h2>FraudRing AI Investigation Assistant</h2>
              <p className="text-xs text-secondary">
                Tool-augmented investigative reasoning grounded in XGBoost, Random Forest, PyTorch GNN, SHAP, Neo4j & ChromaDB RAG.
              </p>
            </div>
          </div>

          <div className="ai-header-actions">
            {messages.length > 0 && (
              <button className="btn-secondary btn-sm" onClick={handleNewConversation}>
                <Trash2 size={13} /> Clear View
              </button>
            )}
            <button
              className="btn-secondary btn-sm"
              onClick={() => setLightTheme(!lightTheme)}
              title="Toggle Dark / Light Theme"
            >
              {lightTheme ? <Moon size={14} /> : <Sun size={14} />}
              {lightTheme ? "Dark" : "Light"}
            </button>
          </div>
        </div>

        {errorMsg && (
          <div className="global-error-banner" style={{ margin: "0.75rem 1rem 0" }}>
            <AlertTriangle size={16} />
            <span>{errorMsg}</span>
            <button className="btn-secondary btn-sm" onClick={() => setErrorMsg("")}>Dismiss</button>
          </div>
        )}

        {/* Messages Feed */}
        <div className="ai-messages-scroll">
          {messages.length === 0 ? (
            <div className="ai-welcome-box">
              <Sparkles size={34} className="text-highlight" />
              <h3>How can I assist your fraud investigation today?</h3>
              <p className="text-sm text-secondary">
                I query your trained ML/DL models, compute real SHAP explanations, traverse Neo4j/NetworkX fraud rings, and generate formal PDF dossiers.
              </p>
              <div className="ai-suggestions-grid">
                {suggestions.map((q, idx) => (
                  <button
                    key={idx}
                    type="button"
                    className="ai-suggestion-chip"
                    onClick={() => handleSendMessage(q)}
                  >
                    {q}
                  </button>
                ))}
              </div>
            </div>
          ) : (
            messages.map((msg, idx) => (
              <div key={idx} className={`ai-msg-row ${msg.role === "user" ? "msg-user" : "msg-assistant"}`}>
                <div className="ai-avatar">
                  {msg.role === "user" ? <User size={16} /> : <Bot size={16} />}
                </div>
                <div className="ai-bubble">
                  {msg.role === "assistant" && (msg.tools_used?.length > 0 || msg.rag_sources?.length > 0) && (
                    <div className="ai-provenance-bar">
                      {msg.tools_used?.length > 0 && (
                        <span className="prov-pill">
                          <Wrench size={11} /> Tools: {msg.tools_used.join(", ")}
                        </span>
                      )}
                      {msg.rag_sources?.length > 0 && (
                        <span className="prov-pill">
                          <Database size={11} /> RAG: {msg.rag_sources.map((s) => s.source).join(" • ")}
                        </span>
                      )}
                    </div>
                  )}

                  {msg.role === "assistant" && msg.isStreaming && !msg.content ? (
                    <div className="typing-dots">
                      <span></span><span></span><span></span> Running tools & analyzing evidence...
                    </div>
                  ) : (
                    <div className="ai-markdown-body">
                      <ReactMarkdown>{msg.content}</ReactMarkdown>
                    </div>
                  )}

                  {msg.role === "assistant" && !msg.isStreaming && msg.content && (
                    <div className="ai-bubble-footer">
                      <button
                        type="button"
                        className="ai-copy-btn"
                        onClick={() => handleCopy(msg.content, idx)}
                      >
                        {copiedIdx === idx ? <Check size={12} /> : <Copy size={12} />}
                        {copiedIdx === idx ? "Copied" : "Copy"}
                      </button>

                      {msg.generated_report_id && (
                        <a
                          href={getInvestigationReportPdfUrl(msg.generated_report_id)}
                          target="_blank"
                          rel="noopener noreferrer"
                          className="btn-primary btn-sm"
                        >
                          <Download size={12} /> Download PDF ({msg.generated_report_id})
                        </a>
                      )}
                    </div>
                  )}
                </div>
              </div>
            ))
          )}
          <div ref={chatEndRef} />
        </div>

        {/* Input Composer */}
        <form
          className="ai-composer-form"
          onSubmit={(e) => {
            e.preventDefault();
            handleSendMessage();
          }}
        >
          <input
            type="text"
            placeholder="Ask about fraud rings, TX_CYC_001, ACC_COLLECTOR_99, SHAP attributions, or report generation..."
            value={inputText}
            onChange={(e) => setInputText(e.target.value)}
            disabled={streaming}
          />
          <button type="submit" className="btn-primary" disabled={streaming || !inputText.trim()}>
            <Send size={15} /> {streaming ? "Analyzing..." : "Investigate"}
          </button>
        </form>
      </section>
    </div>
  );
}
