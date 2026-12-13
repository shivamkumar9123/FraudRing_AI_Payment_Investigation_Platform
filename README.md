# FraudRing AI

> **Detecting the connections behind payment fraud.**

FraudRing AI is an explainable, graph-powered financial fraud investigation platform. While traditional fraud detection inspects transactions in isolation, FraudRing AI reconstructs directed transfer networks across accounts to uncover coordinated fraud rings, smurfing networks, circular money laundering, and rapid multi-hop layering paths.

---

## 1. Product Vision & Core Architecture

A payment may appear standard on its own, but becomes suspicious when mapped within a coordinated network of transfers. FraudRing AI combines transaction-level machine learning with a graph-based analysis engine to answer:

1. **Which transactions deserve investigation?**
2. **Which accounts are connected?**
3. **What suspicious patterns were detected?**
4. **What actual evidence supports the warning?**
5. **How should an investigator proceed?**

### Architecture Diagram

```
       [ Client Browser / React 19 + vis-network Dashboard ]
                                |
                   HTTP / REST (FastAPI Backend)
                                |
      +-------------------------+-------------------------+
      |                         |                         |
[ Graph Engine ]       [ ML Inference ]           [ Persistence ]
 - NetworkX MultiDiGraph - scikit-learn Logistic  - SQLite Database
 - Cycle Detection         Regression Model       - Workflow States
 - Smurfing Detector     - Anonymized CC data     - Analyst Notes
 - Multi-Hop Layering
 - Velocity Burst
      |                         |                         |
      +-------------------------+-------------------------+
                                |
          [ Bundled Sample Dataset / User CSV Upload ]
```

- **Frontend**: React 19, Vite, `vis-network` (dark theme physics-based interactive graph), Lucide React.
- **Backend**: Python 3.14, FastAPI, Pydantic, NetworkX, Pandas, NumPy, scikit-learn.
- **Persistence**: SQLite (`fraudring.db`) for investigation workflow state and audit trails.
- **Third-Party Integrations**: Optional PayPal Sandbox order creation, capture, and fraud correlation.

---

## 2. Key Features

- **Interactive Network Graph Visualizer**: Physics-driven directed graph rendering accounts as nodes, transfers as directed edges, and risk severity as color badges (Critical, High, Medium, Low). Supports search, zoom, fit, filter by risk/amount, and group focus.
- **Explainable Fraud Alert Narratives**: Generates natural-language evidence summaries directly from observed transaction paths and timestamps.
- **Deterministic Group Risk Scoring**: Transparent 0–100 heuristic scoring with rule contributions, preventing double-counting while isolating group risk from individual transaction probability.
- **Investigation Workflow**: Full analyst lifecycle tracking (`NEW` &rarr; `UNDER_REVIEW` &rarr; `ESCALATED` &rarr; `RESOLVED`) backed by SQLite persistence that survives restarts.
- **Context-Aware Merchant Handling**: Differentiates between coordinated smurfing rings and legitimate high-volume merchants with distributed transaction times and no cycling.
- **CSV Import & Strict Validation**: Validates headers, missing IDs, self-transfers, duplicate transaction IDs, negative amounts, and invalid ISO-8601 timestamps with row-level error reporting.
- **PayPal Sandbox Portal**: Live portal for creating and capturing test payment orders to evaluate transaction indicators.

---

## 3. Dataset Format

CSV files imported into FraudRing AI must include the following headers:

| Column | Type | Description | Example |
| :--- | :--- | :--- | :--- |
| `transaction_id` | String | Unique transaction identifier | `TX_CYC_001` |
| `sender_id` | String | Originating account ID | `ACC_ALPHA_1` |
| `receiver_id` | String | Destination account ID | `ACC_BRAVO_2` |
| `amount` | Float | Transfer value (strictly positive) | `4850.00` |
| `timestamp` | String | ISO 8601 formatted timestamp | `2026-11-01T10:00:00Z` |

---

## 4. Getting Started

### Prerequisites

- Python 3.10+ (tested on Python 3.14)
- Node.js 18+ and npm

### Installation

1. **Clone & enter the repository**:
   ```bash
   git clone https://github.com/shivamkumar9123/Paypal.git
   cd Paypal
   ```

2. **Set up Python Virtual Environment**:
   ```bash
   python3 -m venv venv
   source venv/bin/activate
   pip install -r requirements.txt
   ```

3. **Install Frontend Dependencies**:
   ```bash
   cd frontend
   npm install
   cd ..
   ```

4. **Environment Variables**:
   Copy `.env.example` to `.env` if using PayPal Sandbox (optional):
   ```bash
   cp .env.example .env
   ```

---

## 5. Running the Application

### 1. Start the Backend API

```bash
# From the repository root
source venv/bin/activate
uvicorn backend.main:app --host 127.0.0.1 --port 8000 --reload
```
The FastAPI documentation will be accessible at: `http://127.0.0.1:8000/docs`

### 2. Start the Frontend Dashboard

```bash
# In a separate terminal window
cd frontend
npm run dev
```
Open `http://localhost:5173` in your browser.

---

## 6. API Endpoints Reference

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/health` | API health check status |
| `GET` | `/fraud/features` | Model expected features and threshold |
| `POST` | `/fraud/predict` | Single-transaction ML classification |
| `GET` | `/graph/demo-data` | Bundled dataset metadata |
| `POST` | `/graph/load-sample` | Resets active dataset to bundled demo data |
| `POST` | `/graph/upload-csv` | Upload and validate custom CSV dataset |
| `POST` | `/graph/analyze` | Executes graph analysis and returns nodes, edges, groups |
| `GET` | `/graph/summary` | Top-level counts and statistics |
| `GET` | `/graph/groups` | Lists all detected suspicious groups |
| `GET` | `/graph/groups/{id}` | Deep evidence, timeline, and suggestions for group |
| `PATCH`| `/graph/groups/{id}/status` | Updates investigation workflow status in SQLite |
| `GET` | `/dashboard/summary` | Dashboard metrics and distributions |
| `GET` | `/paypal/status` | PayPal credentials and configuration check |
| `POST` | `/paypal/create-order`| Creates PayPal Sandbox payment order |
| `POST` | `/paypal/capture-order`| Captures approved PayPal Sandbox order |
| `GET` | `/ml/catalog` | Full ML/DL benchmark metrics & PyG GNN metadata |
| `POST` | `/ml/predict/{model_name}` | Inference with `logistic_regression`, `random_forest`, `xgboost`, `isolation_forest`, `autoencoder` |
| `POST` | `/ml/compare-transaction` | Side-by-side 5-model consensus evaluation |
| `POST` | `/ml/graph-analytics/run` | NetworkX + K-Means + DBSCAN + PyG GNN on active dataset |
| `GET` | `/explainability/summary/{model_name}` | Global SHAP feature importance & beeswarm summary (`xgboost`, `random_forest`, `logistic_regression`) |
| `POST` | `/explainability/predict` | SHAP local waterfall & feature impact explanation for transaction vector |
| `POST` | `/explainability/transaction/{tx_id}` | SHAP explanation + graph evidence for active dataset transaction ID |
| `GET` | `/graph/overview` | Neo4j/NetworkX entities (`Account`, `Merchant`, `Transaction`) & relationships |
| `GET` | `/graph/accounts/{account_id}` | Neo4j account risk profile, counterparties, and GNN/cluster telemetry |
| `GET` | `/graph/fraud-rings` | Discovered circular loops, high-frequency bursts, intermediary funnels, DBSCAN clusters |
| `GET` | `/graph/suspicious-transactions` | Flagged `Transaction` entities & triggered fraud patterns |
| `POST` | `/graph/sync` | Sync active transactions + ML/GNN risk scores into Neo4j |
| `GET` | `/ai/health` | AI Assistant LLM provider, ChromaDB RAG, and 9-tool health check |
| `GET` | `/ai/suggestions` | Starter investigative questions |
| `POST` | `/ai/chat` | Conversational fraud investigation with tool calling, RAG, & SSE streaming |
| `GET` | `/ai/conversations` | List saved SQLite investigation conversations |
| `GET` | `/ai/conversations/{id}` | Retrieve conversation thread messages |
| `DELETE` | `/ai/conversations/{id}` | Delete a stored conversation |
| `POST` | `/ai/investigation-report` | Generate structured JSON/Markdown report across ML, SHAP, and Neo4j |
| `GET` | `/ai/investigation-report/{id}/pdf` | Download formal investigation report as PDF |
| `POST` | `/api/auth/register` | Register a new unverified `USER` account (`is_verified=false`) & send SMTP verification link |
| `POST` | `/api/auth/verify-email` | Verify user email using single-use expiring token (`is_verified=true`) |
| `POST` | `/api/auth/verify-otp` | Verify pending account email using 6-digit Email OTP (5-attempt lock) |
| `GET` | `/api/auth/verify-email` | Verify user email directly via emailed link query token |
| `POST` | `/api/auth/resend-verification` | Issue fresh verification token + 6-digit OTP and resend email |
| `POST` | `/api/auth/login` | Authenticate verified user (`JWT` access + refresh cookie, or 2FA OTP challenge) |
| `POST` | `/api/auth/otp/request-login` | Send 6-digit single-use Email OTP for passwordless sign-in |
| `POST` | `/api/auth/otp/verify-login` | Verify 2FA or passwordless OTP challenge and issue JWT + refresh cookie |
| `POST` | `/api/auth/otp/toggle-2fa` | Enable or disable Two-Factor Email OTP on login |
| `POST` | `/api/auth/firebase-session` | Verify Firebase ID Token & sync user/role in Cloud Firestore |
| `POST` | `/api/auth/refresh` | Rotate HTTP-only refresh token with reuse detection |
| `POST` | `/api/auth/logout` | Blacklist access token JTI & revoke refresh cookie |
| `GET` | `/api/auth/me` | Return authenticated user profile & role |
| `GET` | `/api/user/dashboard` | Scoped personal dashboard (`USER`, `INVESTIGATOR`, `ADMIN`) |
| `GET` | `/api/investigator/overview` | Protected investigation summary (`INVESTIGATOR`, `ADMIN`) |
| `GET` | `/api/admin/users` | Admin user directory & role management (`ADMIN` only) |
| `PATCH`| `/api/admin/users/{id}/role` | Update user RBAC role (`ADMIN` only) |
| `PATCH`| `/api/admin/users/{id}/status` | Enable or suspend a user account (`ADMIN` only) |
| `DELETE`| `/api/admin/users/{id}` | Remove a user account (`ADMIN` only) |
| `GET` | `/api/admin/analytics` | System user metrics & security audit logs (`ADMIN` only) |

---

## 6.7 Authentication, RBAC & Firebase Integration

FraudRing AI supports **Role-Based Access Control (`ADMIN`, `INVESTIGATOR`, `USER`)** enforced server-side in FastAPI and guarded client-side via React Router (`/login`, `/register`, `/forgot-password`, `/dashboard`, `/investigator`, `/admin`, `/access-denied`):

- **Default Local Mode (Argon2 + JWT + SQLite):** Works immediately with zero external setup; refresh tokens rotate via HTTP-only cookies and audit logs persist in `fraudring.db`.
- **Firebase Auth + Cloud Firestore Mode (Recommended for Render):** Set `VITE_FIREBASE_API_KEY`, `VITE_FIREBASE_APP_ID`, `FIREBASE_PROJECT_ID`, and `GOOGLE_APPLICATION_CREDENTIALS` (or `FIREBASE_SERVICE_ACCOUNT_JSON`) in `.env` / Render Environment Variables to enable Email/Password, Google Sign-In, password reset emails, Custom Claims RBAC, and permanent Firestore persistence (`firestore.rules`).
- **Initial Admin Provisioning (Zero Hardcoded Passwords):** Set `ADMIN_BOOTSTRAP_EMAIL` (and optional `ADMIN_BOOTSTRAP_PASSWORD` for local auth) in environment variables, or run:
  ```bash
  python -m backend.auth.cli create-admin --email admin@example.com --name "Lead Admin"
  ```

---

## 6.6 AI Investigation Assistant Configuration

Configure optional LLM credentials in `.env`:
```env
# auto (uses Gemini if GEMINI_API_KEY set, OpenAI if OPENAI_API_KEY set, otherwise Grounded Local Tool-Orchestrator)
LLM_PROVIDER=auto
GEMINI_API_KEY=your_gemini_api_key_here
OPENAI_API_KEY=your_openai_api_key_here
LLM_MODEL=gemini-2.5-flash
```
Even without paid LLM API keys, the assistant executes all 9 read-only tools (`get_transaction_details`, `predict_transaction_fraud`, `explain_transaction_with_shap`, `compare_ml_models`, `get_account_risk`, `find_connected_accounts`, `discover_fraud_rings`, `get_graph_statistics`, `generate_investigation_report`) and ChromaDB RAG retrieval directly against your real trained models and active transaction graph.

---

## 6.5 Neo4j Setup & Sample Cypher Queries

Configure optional Neo4j credentials in `.env` (never hardcode credentials in source):
```env
NEO4J_URI=bolt://localhost:7687
NEO4J_USER=neo4j
NEO4J_PASSWORD=your_password
NEO4J_DATABASE=neo4j
```
If Neo4j is not running locally, FraudRing AI automatically runs a synchronized NetworkX projection preserving identical `Account`, `Merchant`, `Transaction`, `SENT_TO`, `RECEIVED_FROM`, `INITIATED`, and `PAID_TO` schemas.

**Sample Cypher Queries:**
```cypher
// 1. Discover Circular Laundering Rings (3 to 5 hops)
MATCH path = (a:Account)-[:SENT_TO*3..5]->(a)
WHERE a.is_suspicious = true
RETURN path, a.account_id, a.risk_score LIMIT 25;

// 2. Discover Intermediary Mule Funnels
MATCH (s:Account)-[r1:SENT_TO]->(hub:Account)-[r2:SENT_TO]->(dest)
WITH hub, count(DISTINCT s) AS sender_count, collect(DISTINCT r1.transaction_id) AS tx_ids
WHERE sender_count >= 3
RETURN hub.account_id, sender_count, tx_ids;
```

---

## 7. Automated Testing Suite

FraudRing AI includes unit, service, integration, and validation tests with 100% pass rate:

```bash
# Run all backend tests
pytest tests -v
```

### Test Coverage Summary:
- `tests/test_graph_fraud_service.py`: Circular transfer detection, smurfing, multi-hop layering, repeated interactions, legitimate merchant controls, empty graphs.
- `tests/test_risk_scoring_service.py`: 0-100 score bounds, severity categories, signal breakdowns, actionable guidance generation.
- `tests/test_csv_validation.py`: Header validation, missing values, self-transfers, negative amounts, duplicate IDs, invalid timestamps.
- `tests/test_persistence.py`: SQLite investigation status transitions and notes persistence across restarts.
- `tests/test_api_graph.py`: Complete API integration flow for graph and dashboard routes.
- `tests/test_fraud_service.py`: Logistic regression ML feature validation and predictions.
- `tests/test_auth_and_rbac.py`: Registration, duplicate/escalation protection, Argon2 + JWT lifecycle, refresh rotation, logout blacklisting, RBAC role enforcement (`ADMIN`/`INVESTIGATOR`/`USER`), rate limiting, and Firebase ID token sync.

### Frontend Production Build:
```bash
cd frontend
npm run build
```

---

## 8. Reproducible Step-by-Step Demonstration

1. **Start the Platform**: Launch FastAPI on port 8000 and Vite on port 5173.
2. **Load Sample Data**: Click **"Load Sample Data"** in the top navigation bar.
3. **Explore the Network Graph**:
   - Notice the directed red arrows showing money flow.
   - Use the **Search Account ID** input to locate `ACC_ALPHA_1`. Click **Find** to automatically focus camera on the circular ring.
   - Click on the node to open the Inspector Drawer showing inflow, outflow, and connected groups.
4. **Inspect Suspicious Groups**:
   - Switch to the **Suspicious Groups** tab.
   - Locate `GRP_RING_01` (Score: 100.0 / CRITICAL).
   - Click **Investigate**.
5. **Review Deep Investigation Evidence**:
   - Read the **Explainable Alert Narrative** describing why circular money flow was flagged.
   - Review the **Risk Score Breakdown** showing exact points for circular flow (+45) and rapid passthrough (+20).
   - Inspect the **Chronological Transfer Sequence** table.
6. **Update Investigation Status**:
   - Change the workflow dropdown from `NEW` to `UNDER_REVIEW`.
   - Enter analyst notes: *"Escalating to compliance team for immediate account hold."*
   - Click **Update Status**. The update is written to SQLite `fraudring.db`.
   - Refresh the page or restart the backend; observe that the status and notes persist.
7. **Verify Legitimate Merchant Control**:
   - Search for `ACC_MERCHANT_ECOM` in the **Transaction Explorer** tab.
   - Observe that its 12 transactions from 12 distinct buyers are classified as **LEGITIMATE** and not grouped into any fraud ring.
8. **PayPal Sandbox**:
   - Switch to the **PayPal Sandbox Portal** tab.
   - If `.env` credentials are present, enter an amount ($250.00) and click **Create Sandbox Order** to test live API communication.

---

## 9. Limitations & Ethical Considerations

- Graph detection heuristics flag structural anomalies indicating risk; they do not constitute legal proof of financial crime.
- Single-transaction ML predictions utilize the kaggle credit card dataset features (`V1`..`V28`, `Amount`); these should be trained on domain-specific features in production deployments.
- Upload file sizes are capped at 5,000 rows in this MVP to preserve responsive client-side graph rendering without WebWorker offloading.
