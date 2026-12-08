"""
NTFGH Hybrid Planning Assistant (Docs + Excel KPIs)
Local stack: Streamlit + LangChain + Ollama (qwen2.5:7b, nomic-embed-text) + Chroma.

Executive features:
  1. Executive KPI scorecards (st.metric with target or period-over-period deltas)
  2. Interactive planning filters (Department, Fiscal Year, Quarter, Routing Mode)
  3. Target variance engine (Variance + On Track / Breach, breach rows highlighted)
  4. One-click Executive Pack export (.xlsx, multi-sheet)
  5. Audit & citation drawer (file names, Page X, Excel sheet sources)
  6. Login gate: named users only; role "admin" manages sources, role "viewer" asks questions
  7. Governance audit trail: hash-chained log of sign-ins, questions, uploads, index rebuilds
     and exports, with an admin-only viewer, integrity check and export

Users: python manage_users.py add <username> --name "Full Name" --role admin|viewer

LLM: Claude (Anthropic API) when ANTHROPIC_API_KEY is set in env/Secrets, otherwise local Ollama.
Run:  streamlit run app2.py --server.address 0.0.0.0 --server.port 8501
Deps: see requirements.txt
"""

import hashlib
import hmac
import io
import json
import os
import re
import secrets
import threading
import time
from datetime import datetime

import numpy as np
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st
from langchain_community.document_loaders import PyPDFDirectoryLoader, Docx2txtLoader
from langchain_text_splitters import RecursiveCharacterTextSplitter
from langchain_chroma import Chroma
from langchain_core.prompts import ChatPromptTemplate
from langchain_core.output_parsers import StrOutputParser
from langchain_core.runnables import RunnableLambda

# =============================================================================
# 1. Configuration
# =============================================================================
# This file is a Streamlit app: "python app2.py" cannot run it (login and st.stop() do not work there).
try:
    from streamlit.runtime import exists as _streamlit_running
except ImportError:  # very old Streamlit
    _streamlit_running = lambda: True  # noqa: E731
if not _streamlit_running():
    print("\nThis is a Streamlit app. Start it with:\n\n    streamlit run app2.py\n"
          "\n(on Windows you can also use:  python -m streamlit run app2.py)\n")
    raise SystemExit(1)

st.set_page_config(page_title="NTFGH Corporate Planning AI", page_icon="🏥", layout="wide")

# Full-width keyword that works on both older and newer Streamlit releases.
_ST_VER = tuple(int(x) for x in re.findall(r"\d+", st.__version__)[:2])
WIDE = {"width": "stretch"} if _ST_VER >= (1, 50) else {"use_container_width": True}

# =============================================================================
# 1b. Access control - login gate with roles (admin / viewer)
# =============================================================================
# Accounts live in a JSON file OUTSIDE the code, with PBKDF2-SHA256 salted password hashes.
# Manage them with:  python manage_users.py add <username> --name "Full Name" --role viewer|admin
AUTH_FILE = os.environ.get("NTFGH_AUTH_FILE", "./auth/users.json")
AUDIT_LOG = os.environ.get("NTFGH_AUDIT_LOG", "./auth/audit_log.jsonl")
MAX_FAILED_LOGINS = 5
LOCKOUT_MINUTES = 15
SESSION_HOURS = 8


def _secrets_users():
    """Accounts from Streamlit secrets ([auth_users.<username>] tables). Used on Streamlit Community Cloud."""
    try:
        return {str(k).lower(): dict(v) for k, v in st.secrets.get("auth_users", {}).items()}
    except Exception:  # no secrets.toml present
        return {}


def _load_users():
    users = {}
    try:
        with open(AUTH_FILE, encoding="utf-8") as fh:
            users = json.load(fh).get("users", {})
    except FileNotFoundError:
        pass
    except Exception as e:
        st.error(f"Could not read the user file {AUTH_FILE}: {e}")
        st.stop()
    users.update(_secrets_users())  # secrets win: they survive Cloud restarts
    return users


def _verify_password(password: str, record: dict) -> bool:
    try:
        digest = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), bytes.fromhex(record["salt"]), int(record["iterations"])
        )
        return hmac.compare_digest(digest.hex(), record["hash"])
    except Exception:
        return False


# ---- Governance audit trail ------------------------------------------------------------------
# Append-only JSON Lines file. Every record carries the SHA-256 hash of the previous record
# (a hash chain), so any edit or deletion of past entries is detected by verify_audit_chain().
# Each record is also printed to the server console / Streamlit Cloud logs as a second copy.
GENESIS_HASH = "0" * 64


@st.cache_resource(show_spinner=False)
def _audit_state():
    """Shared by all sessions: a write lock and the hash of the last record."""
    last = GENESIS_HASH
    try:
        with open(AUDIT_LOG, "rb") as fh:
            lines = fh.read().splitlines()
        if lines:
            last = json.loads(lines[-1]).get("hash", GENESIS_HASH)
    except (FileNotFoundError, ValueError):
        pass
    return {"lock": threading.Lock(), "last": last}


def _record_hash(record: dict) -> str:
    body = {k: v for k, v in record.items() if k != "hash"}
    return hashlib.sha256(json.dumps(body, sort_keys=True, ensure_ascii=False, default=str).encode("utf-8")).hexdigest()


def _session_id() -> str:
    return st.session_state.setdefault("_audit_sid", secrets.token_hex(4))


def audit_event(event: str, details: dict = None, user: dict = None, username: str = None, outcome: str = "OK"):
    """Write one tamper-evident audit record. Never raises: auditing must not break the app."""
    try:
        u = user or st.session_state.get("auth_user") or {}
        state = _audit_state()
        with state["lock"]:
            record = {
                "ts": datetime.now().astimezone().isoformat(timespec="seconds"),
                "user": username or u.get("username", "-"),
                "role": u.get("role", "-"),
                "session": _session_id(),
                "event": event,
                "outcome": outcome,
                "details": details or {},
                "prev_hash": state["last"],
            }
            record["hash"] = _record_hash(record)
            os.makedirs(os.path.dirname(os.path.abspath(AUDIT_LOG)), exist_ok=True)
            line = json.dumps(record, ensure_ascii=False, default=str)
            with open(AUDIT_LOG, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")
                fh.flush()
                os.fsync(fh.fileno())
            state["last"] = record["hash"]
        print(f"AUDIT {line}", flush=True)
    except Exception as e:  # pragma: no cover
        print(f"AUDIT-WRITE-FAILED {event}: {e}", flush=True)


def read_audit_log() -> pd.DataFrame:
    try:
        with open(AUDIT_LOG, encoding="utf-8") as fh:
            rows = [json.loads(l) for l in fh if l.strip()]
    except FileNotFoundError:
        rows = []
    return pd.DataFrame(rows)


def verify_audit_chain():
    """Return (ok, records_checked, message)."""
    prev, n = GENESIS_HASH, 0
    try:
        with open(AUDIT_LOG, encoding="utf-8") as fh:
            for n, line in enumerate((l for l in fh if l.strip()), start=1):
                rec = json.loads(line)
                if rec.get("prev_hash") != prev:
                    return False, n, f"Record {n} does not link to the record before it (deleted or reordered entries)."
                if _record_hash(rec) != rec.get("hash"):
                    return False, n, f"Record {n} was modified after it was written."
                prev = rec["hash"]
    except FileNotFoundError:
        return True, 0, "No audit records yet."
    except ValueError:
        return False, n + 1, f"Record {n + 1} is not valid JSON (file was edited)."
    return True, n, f"All {n} records intact."


def _log_access(event: str, username: str, outcome: str = "OK"):
    audit_event(event, username=username, outcome=outcome)


@st.cache_resource(show_spinner=False)
def _failed_logins():
    """Shared across all browser sessions: username -> list of failure timestamps."""
    return {}


def _locked_out(username: str) -> bool:
    cutoff = time.time() - LOCKOUT_MINUTES * 60
    recent = [t for t in _failed_logins().get(username, []) if t > cutoff]
    _failed_logins()[username] = recent
    return len(recent) >= MAX_FAILED_LOGINS


@st.cache_resource(show_spinner=False)
def _setup_code():
    """One-time code printed only in the server console, so only whoever runs the app can claim admin."""
    code = secrets.token_hex(3).upper()
    print(f"\n*** NTFGH Planning Assistant first-run setup code: {code} ***\n", flush=True)
    return code


def _save_first_admin(username, name, password):
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 600_000)
    data = {"users": {username: {"name": name or username.title(), "role": "admin", "active": True,
                                 "salt": salt.hex(), "hash": digest.hex(), "iterations": 600_000}}}
    os.makedirs(os.path.dirname(os.path.abspath(AUTH_FILE)), exist_ok=True)
    with open(AUTH_FILE, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)
    try:
        os.chmod(AUTH_FILE, 0o600)
    except OSError:
        pass


def _first_run_setup():
    code = _setup_code()
    _, mid, _ = st.columns([1, 1.2, 1])
    with mid:
        st.subheader("First-run setup")
        st.info("No accounts exist yet. Create the administrator account. The setup code is shown in the "
                "terminal / command window where you started the app.")
        with st.form("first_admin"):
            entered = st.text_input("Setup code").strip().upper()
            username = st.text_input("Admin username").strip().lower()
            name = st.text_input("Display name")
            pw1 = st.text_input("Password (12+ characters)", type="password")
            pw2 = st.text_input("Repeat password", type="password")
            ok = st.form_submit_button("Create administrator", type="primary", **WIDE)
        if ok:
            if not hmac.compare_digest(entered, code):
                st.error("Wrong setup code. Check the terminal window running the app.")
            elif not re.fullmatch(r"[a-z0-9._-]{2,32}", username or ""):
                st.error("Username: 2-32 characters, letters, digits, dot, dash or underscore.")
            elif len(pw1) < 12 or pw1 != pw2:
                st.error("Passwords must match and be at least 12 characters.")
            else:
                _save_first_admin(username, name, pw1)
                _log_access("SETUP_ADMIN", username)
                st.success("Administrator created. Please sign in.")
                time.sleep(1)
                st.rerun()


def require_login() -> dict:
    """Show the login form until a configured user signs in; returns that user's record."""
    user = st.session_state.get("auth_user")
    users = _load_users()
    if user:
        current = users.get(user["username"])
        expired = time.time() - user["login_at"] > SESSION_HOURS * 3600
        if current and current.get("active", True) and not expired:
            user["role"] = current.get("role", "viewer")  # role changes apply immediately
            return user
        audit_event("SESSION_END", {"reason": "expired" if expired else "account removed or disabled"}, user=user)
        st.session_state.pop("auth_user", None)
        st.session_state.pop("messages", None)

    st.title("🏥 NTFGH Hybrid Planning Assistant")
    if not users:
        _first_run_setup()
        st.stop()
    _, mid, _ = st.columns([1, 1.2, 1])
    with mid, st.form("login", clear_on_submit=False):
        st.subheader("Sign in")
        st.caption("Restricted pilot. Access is limited to named management users. "
                   "All activity is recorded in an audit trail.")
        username = st.text_input("Username").strip().lower()
        password = st.text_input("Password", type="password")
        submitted = st.form_submit_button("Sign in", type="primary", **WIDE)
    if submitted:
        record = users.get(username)
        if _locked_out(username):
            st.error(f"Too many failed attempts. Try again in {LOCKOUT_MINUTES} minutes.")
            _log_access("LOGIN_LOCKED", username, outcome="DENIED")
        elif record and record.get("active", True) and _verify_password(password, record):
            _failed_logins().pop(username, None)
            st.session_state["auth_user"] = {
                "username": username, "name": record.get("name", username),
                "role": record.get("role", "viewer"), "login_at": time.time(),
            }
            audit_event("LOGIN", {"display_name": record.get("name", username)}, user=st.session_state["auth_user"])
            st.rerun()
        else:
            _failed_logins().setdefault(username, []).append(time.time())
            _log_access("LOGIN_FAILED", username, outcome="DENIED")
            st.error("Incorrect username or password.")
    st.stop()


CURRENT_USER = require_login()
if not CURRENT_USER:  # belt and braces: never continue without a signed-in user
    st.stop()
    raise SystemExit
IS_ADMIN = CURRENT_USER["role"] == "admin"


DOCS_DIR = "./docs"
os.makedirs(DOCS_DIR, exist_ok=True)


def _setting(name, default=None):
    """Read a setting from environment variables first, then Streamlit secrets."""
    if os.environ.get(name):
        return os.environ[name]
    try:
        return st.secrets.get(name, default)
    except Exception:  # no secrets.toml present
        return default


# ---- LLM provider -------------------------------------------------------------------------
# "claude": Anthropic API (used on Streamlit Community Cloud; key in Secrets as ANTHROPIC_API_KEY)
# "ollama": local Ollama server (qb10 / laptop, fully offline)
# Default: Claude when an API key is configured, otherwise Ollama.
ANTHROPIC_API_KEY = _setting("ANTHROPIC_API_KEY")
LLM_PROVIDER = str(_setting("LLM_PROVIDER", "claude" if ANTHROPIC_API_KEY else "ollama")).lower()

if LLM_PROVIDER == "claude":
    import anthropic
    from langchain_community.embeddings import FastEmbedEmbeddings

    CLAUDE_MODEL = _setting("CLAUDE_MODEL", "claude-opus-5-5")            # analysis code + executive summaries
    CLAUDE_ROUTER_MODEL = _setting("CLAUDE_ROUTER_MODEL", "claude-haiku-5-5")  # one-word query routing
    CLAUDE_EFFORT = _setting("CLAUDE_EFFORT", "medium")
    EMBED_MODEL = _setting("EMBED_MODEL", "sentence-transformers/all-MiniLM-L6-v2")
    MODEL_NAME = CLAUDE_MODEL
    DB_DIR = "./chroma_db_claude"  # embeddings differ from Ollama's, so keep a separate index

    @st.cache_resource(show_spinner=False)
    def _anthropic_client():
        return anthropic.Anthropic(api_key=ANTHROPIC_API_KEY) if ANTHROPIC_API_KEY else anthropic.Anthropic()

    @st.cache_resource(show_spinner="Loading embedding model...")
    def _embeddings():
        return FastEmbedEmbeddings(model_name=EMBED_MODEL)

    _ROLE = {"system": "system", "human": "user", "ai": "assistant"}

    def _claude_runnable(model, effort, max_tokens=16000):
        """A LangChain step that sends the formatted prompt to Claude and returns the reply text."""
        def call(prompt_value):
            system_parts, messages = [], []
            for m in prompt_value.to_messages():
                role = _ROLE.get(m.type, "user")
                if role == "system":
                    system_parts.append(m.content)
                else:
                    messages.append({"role": role, "content": m.content})
            if not messages:
                messages = [{"role": "user", "content": "Proceed."}]
            kwargs = dict(
                model=model, max_tokens=max_tokens, messages=messages,
                system="\n\n".join(system_parts) or anthropic.NOT_GIVEN,
                output_config={"effort": effort},
            )
            try:
                if model.startswith(("claude-opus-5", "claude-sonnet-5-5", "claude-fable")):
                    # Server-side refusal fallback (routes a declined request to a fallback model).
                    response = _anthropic_client().beta.messages.create(
                        betas=["server-side-fallback-2026-07-01"], fallbacks="default", **kwargs)
                else:
                    response = _anthropic_client().messages.create(**kwargs)
            except anthropic.AuthenticationError:
                raise RuntimeError("Claude API key is missing or invalid. Check ANTHROPIC_API_KEY in Secrets.")
            except anthropic.RateLimitError:
                raise RuntimeError("Claude API rate limit reached. Please wait a moment and try again.")
            except anthropic.APIConnectionError:
                raise RuntimeError("Could not reach the Claude API. Check the network connection.")
            if response.stop_reason == "refusal":
                return "The model declined to answer this request. Please rephrase the question."
            return "".join(b.text for b in response.content if b.type == "text")
        return RunnableLambda(call)

    embeddings = _embeddings()
    llm = _claude_runnable(CLAUDE_MODEL, CLAUDE_EFFORT)
    router_llm = _claude_runnable(CLAUDE_ROUTER_MODEL, "low", max_tokens=1024)
else:
    from langchain_ollama import ChatOllama, OllamaEmbeddings

    MODEL_NAME = _setting("OLLAMA_MODEL", "qwen2.5:7b")
    EMBED_MODEL = _setting("EMBED_MODEL", "nomic-embed-text")
    OLLAMA_BASE_URL = _setting("OLLAMA_BASE_URL", "http://localhost:11434")
    DB_DIR = "./chroma_db"
    embeddings = OllamaEmbeddings(model=EMBED_MODEL, base_url=OLLAMA_BASE_URL)
    llm = ChatOllama(model=MODEL_NAME, temperature=0, base_url=OLLAMA_BASE_URL)
    router_llm = llm

# Singapore public healthcare fiscal year runs 1 April - 31 March.
# FY2025 = Apr 2025 - Mar 2026; Q1 = Apr-Jun.
FY_START_MONTH = 4
MAX_SCORECARDS = 6
RETRIEVAL_K = 4

# Metrics where a HIGHER value is WORSE (above target = Breach). Edit to suit local definitions.
# Bed occupancy is included because exceeding the occupancy ceiling (e.g. 85-90%) is the usual concern.
LOWER_IS_BETTER = (
    "alos", "los", "length of stay", "wait", "waiting", "turnaround", "tat", "delay", "lead time",
    "readmission", "readmissions", "mortality", "infection", "fall", "falls", "incident", "incidents",
    "complaint", "complaints", "cancellation", "cancellations", "cost", "costs", "expenditure",
    "overtime", "occupancy", "no show", "dna", "boarding", "backlog", "vacancy", "attrition",
)
# Volume-type metrics are summed per period; everything else is averaged.
VOLUME_WORDS = (
    "admission", "admissions", "attendance", "attendances", "visits", "volume", "count", "cases",
    "discharges", "patients", "procedures", "surgeries", "operations", "revenue", "expenditure",
    "cost", "costs", "headcount", "referrals", "episodes",
)
PERCENT_WORDS = ("%", "percent", "pct", "rate", "occupancy", "utilisation", "utilization",
                 "compliance", "ratio", "share", "proportion")
KPI_HINTS = (
    "occupancy", "alos", "length of stay", "wait", "waiting", "time", "rate", "%", "percent",
    "admission", "attendance", "readmission", "mortality", "discharge", "utilisation",
    "utilization", "throughput", "cost", "revenue", "satisfaction", "compliance", "bed", "ed", "sla",
)

TARGET_RE = re.compile(r"\b(target|targets|budget|budgeted|plan|planned|goal|threshold|benchmark|kpi target)\b")
NON_KPI_RE = re.compile(
    r"\b(id|code|year|fy|fiscal|quarter|qtr|q|month|date|period|index|row|serial|postal|"
    r"variance|status|diff|difference|gap)\b"
)
DEPT_RE = re.compile(r"\b(department|dept|specialty|speciality|division|service|unit|ward|cluster)\b")
FY_RE = re.compile(r"\b(fy|fiscal year|financial year|fiscal|year)\b")
QTR_RE = re.compile(r"\b(quarter|qtr|q|fiscal quarter|fy quarter)\b")
DATE_RE = re.compile(r"\b(date|month|period|week|reporting month)\b")
METRIC_NAME_RE = re.compile(r"^(kpi|kpi name|metric|metric name|indicator|indicator name|measure)$")
VALUE_NAME_RE = re.compile(r"^(value|actual|actuals|result|score|achieved|performance)$")

INTERNAL_COLS = ("Source_File", "Source_Sheet")
ROUTING_OPTIONS = {
    "Auto": None,
    "Excel KPIs Only": "STRUCTURED",
    "Planning Docs Only": "UNSTRUCTURED",
    "Hybrid": "BOTH",
}

# Chart styling (validated categorical order; red reserved for Breach status).
SERIES_COLORS = ["#257de0", "#f47230", "#00b894", "#f2a600", "#ee7fac", "#008a17", "#6a4ce2"]
STATUS_COLORS = {"On Track": "#0aac23", "Breach": "#dc3c3d"}
INK, INK_2, GRID, AXIS = "#191919", "#666666", "#e7e7e7", "#c2c2c2"


# =============================================================================
# 2. Small helpers
# =============================================================================
def clean(name) -> str:
    """Normalise a column / KPI name for keyword matching."""
    return re.sub(r"\s+", " ", re.sub(r"[_\-/]+", " ", str(name))).strip().lower()


def has_word(name, words) -> bool:
    text = clean(name)
    for w in words:
        if w == "%":
            if "%" in text:
                return True
        elif re.search(rf"\b{re.escape(w)}\b", text):
            return True
    return False


def is_lower_better(name) -> bool:
    return has_word(name, LOWER_IS_BETTER)


def is_percent_kpi(name) -> bool:
    return has_word(name, PERCENT_WORDS)


def is_numeric(series: pd.Series) -> bool:
    return pd.api.types.is_numeric_dtype(series) and not pd.api.types.is_bool_dtype(series)


def is_target_col(name) -> bool:
    return bool(TARGET_RE.search(clean(name)))


def label_of(value):
    """Turn 2024.0 into '2024', strip strings, keep None for blanks."""
    if value is None or (isinstance(value, float) and np.isnan(value)) or pd.isna(value):
        return None
    if isinstance(value, (float, np.floating)) and float(value).is_integer():
        return str(int(value))
    return str(value).strip()


def norm_fy(value):
    s = label_of(value)
    if s is None:
        return None
    m = re.search(r"(19|20)\d{2}", s)
    if m:
        return f"FY{m.group(0)}"
    m = re.search(r"fy\s*'?(\d{2})\b", s, re.I)
    if m:
        return f"FY20{m.group(1)}"
    return s


def norm_quarter(value):
    s = label_of(value)
    if s is None:
        return None
    m = re.search(r"([1-4])", s)
    return f"Q{m.group(1)}" if m else s


def fmt_value(v, pct=False) -> str:
    if v is None or pd.isna(v):
        return "–"
    if pct:
        return f"{v:.1f}%"
    if abs(v) >= 100:
        return f"{v:,.0f}"
    if abs(v) >= 1:
        return f"{v:,.1f}"
    return f"{v:.2f}"


def strip_markdown(text: str) -> str:
    return re.sub(r"[*_`#>]+", "", text or "").strip()


def parse_query_target(query: str):
    """Pick up a target stated in the question, e.g. 'against a target of 85%'."""
    m = re.search(
        r"target\s*(?:of|is|at|=|:)?\s*(?:<=|>=|≤|≥|<|>)?\s*(\d+(?:\.\d+)?)\s*(%?)", query or "", re.I
    )
    if not m:
        return None, False
    return float(m.group(1)), bool(m.group(2))


# =============================================================================
# 3. Data loading & dimension detection
# =============================================================================
@st.cache_data(show_spinner=False)
def load_excel_kpis(docs_dir, signature=None):
    excel_frames = []
    for fname in sorted(os.listdir(docs_dir)):
        if fname.lower().endswith((".xlsx", ".xls")) and not fname.startswith("~$"):
            fpath = os.path.join(docs_dir, fname)
            try:
                xl = pd.ExcelFile(fpath)
            except Exception as e:  # corrupt / locked workbook should not break the app
                st.sidebar.warning(f"Could not read {fname}: {e}")
                continue
            for sheet in xl.sheet_names:
                df_temp = xl.parse(sheet)
                if df_temp.dropna(how="all").empty:
                    continue
                df_temp.columns = [str(c).strip() for c in df_temp.columns]
                df_temp["Source_File"] = fname
                df_temp["Source_Sheet"] = sheet
                excel_frames.append(df_temp)
    return pd.concat(excel_frames, ignore_index=True) if excel_frames else pd.DataFrame()


def docs_signature(docs_dir):
    """Changes whenever an Excel file is added/edited, so the cache refreshes."""
    return tuple(
        (f, os.path.getmtime(os.path.join(docs_dir, f)))
        for f in sorted(os.listdir(docs_dir))
        if f.lower().endswith((".xlsx", ".xls"))
    )


def first_matching(df, pattern, want_numeric=None, max_unique=None, exclude=()):
    for c in df.columns:
        if c in INTERNAL_COLS or c in exclude or not pattern.search(clean(c)):
            continue
        if want_numeric is True and not is_numeric(df[c]):
            continue
        if max_unique is not None and df[c].nunique(dropna=True) > max_unique:
            continue
        return c
    return None


def detect_date_col(df):
    for c in df.columns:
        if c in INTERNAL_COLS:
            continue
        if pd.api.types.is_datetime64_any_dtype(df[c]):
            return c
    for c in df.columns:
        if c in INTERNAL_COLS or not DATE_RE.search(clean(c)) or is_numeric(df[c]):
            continue
        parsed = pd.to_datetime(df[c], errors="coerce")
        if df[c].notna().sum() and parsed.notna().sum() / df[c].notna().sum() >= 0.8:
            return c
    return None


def prepare_kpi_frame(df: pd.DataFrame):
    """Detect planning dimensions and add Fiscal_Year / Fiscal_Quarter when derivable."""
    meta = {"dept": None, "fy": None, "qtr": None, "date": None}
    if df.empty:
        return df, meta
    df = df.copy()
    meta["date"] = detect_date_col(df)
    if meta["date"] and not pd.api.types.is_datetime64_any_dtype(df[meta["date"]]):
        df[meta["date"]] = pd.to_datetime(df[meta["date"]], errors="coerce")

    meta["dept"] = first_matching(
        df[[c for c in df.columns if not is_numeric(df[c])]], DEPT_RE, max_unique=300
    )
    qtr_col = first_matching(df, QTR_RE, max_unique=12, exclude=(meta["date"],))
    fy_col = first_matching(df, FY_RE, max_unique=50, exclude=(meta["date"], qtr_col))

    if meta["date"]:
        d = df[meta["date"]]
        fy_year = np.where(d.dt.month >= FY_START_MONTH, d.dt.year, d.dt.year - 1)
        derived_fy = pd.Series(fy_year, index=df.index).map(lambda y: f"FY{int(y)}" if pd.notna(y) else None)
        derived_q = (((d.dt.month - FY_START_MONTH) % 12) // 3 + 1).map(
            lambda q: f"Q{int(q)}" if pd.notna(q) else None
        )
        if fy_col is None:
            df["Fiscal_Year"] = derived_fy
            fy_col = "Fiscal_Year"
        if qtr_col is None:
            df["Fiscal_Quarter"] = derived_q
            qtr_col = "Fiscal_Quarter"
    meta["fy"], meta["qtr"] = fy_col, qtr_col
    return df, meta


def apply_filters(df, meta, depts, fys, qtrs):
    if df.empty:
        return df
    mask = pd.Series(True, index=df.index)
    if depts and meta["dept"]:
        mask &= df[meta["dept"]].map(label_of).isin(depts)
    if fys and meta["fy"]:
        mask &= df[meta["fy"]].map(norm_fy).isin(fys)
    if qtrs and meta["qtr"]:
        mask &= df[meta["qtr"]].map(norm_quarter).isin(qtrs)
    return df[mask]


def period_series(df, meta):
    """Sortable period label per row, used for period-over-period deltas."""
    if meta["date"] and meta["date"] in df and df[meta["date"]].notna().any():
        return df[meta["date"]].dt.to_period("M").astype(str).where(df[meta["date"]].notna())
    if meta["fy"] and meta["qtr"]:
        fy = df[meta["fy"]].map(norm_fy)
        q = df[meta["qtr"]].map(norm_quarter)
        return (fy + " " + q).where(fy.notna() & q.notna())
    if meta["fy"]:
        return df[meta["fy"]].map(norm_fy)
    return pd.Series(None, index=df.index, dtype=object)


# =============================================================================
# 4. Feature 1 - Executive KPI scorecards
# =============================================================================
def kpi_candidate_cols(df):
    return [
        c for c in df.columns
        if c not in INTERNAL_COLS and is_numeric(df[c]) and df[c].notna().any()
        and not is_target_col(c) and not NON_KPI_RE.search(clean(c))
    ]


def match_target(kpi_col, target_cols):
    """Find the target column that belongs to a KPI column, by shared words."""
    kpi_tokens = set(clean(kpi_col).replace("%", " ").split())
    best, best_score = None, 0
    for t in target_cols:
        t_tokens = set(TARGET_RE.sub(" ", clean(t)).replace("%", " ").split())
        score = len(kpi_tokens & t_tokens)
        if score > best_score:
            best, best_score = t, score
    return best


def kpi_long_table(df, meta):
    """Normalise wide or long KPI sheets into rows of KPI / Period / Actual / Target."""
    if df.empty:
        return pd.DataFrame(columns=["KPI", "Period", "Actual", "Target"])
    period = period_series(df, meta)

    # Long format: a 'KPI' / 'Metric' name column plus a 'Value' / 'Actual' column.
    metric_col = next((c for c in df.columns if METRIC_NAME_RE.match(clean(c))), None)
    value_col = next((c for c in df.columns if VALUE_NAME_RE.match(clean(c)) and is_numeric(df[c])), None)
    frames = []
    if metric_col and value_col:
        tcol = next((c for c in df.columns if is_target_col(c) and is_numeric(df[c])), None)
        frames.append(pd.DataFrame({
            "KPI": df[metric_col].map(label_of), "Period": period, "Actual": df[value_col],
            "Target": df[tcol] if tcol else np.nan,
        }))

    # Wide format: one column per KPI, optional '<KPI> Target' columns.
    target_cols = [c for c in df.columns if is_target_col(c) and is_numeric(df[c])]
    kpis = [c for c in kpi_candidate_cols(df) if c != value_col]
    for k in kpis:
        t = match_target(k, target_cols)
        if t is None and len(target_cols) == 1 and len(kpis) == 1:
            t = target_cols[0]
        frames.append(pd.DataFrame({
            "KPI": k, "Period": period, "Actual": df[k], "Target": df[t] if t else np.nan,
        }))
    if not frames:
        return pd.DataFrame(columns=["KPI", "Period", "Actual", "Target"])
    out = pd.concat(frames, ignore_index=True)
    return out.dropna(subset=["KPI", "Actual"])


def compute_scorecards(df, meta, max_cards=MAX_SCORECARDS):
    long = kpi_long_table(df, meta)
    if long.empty:
        return []
    cards = []
    for kpi, g in long.groupby("KPI", sort=False):
        name = str(kpi)
        pct = is_percent_kpi(name)
        scale = 100.0 if pct and g["Actual"].abs().max() <= 1.5 else 1.0
        agg = "sum" if has_word(name, VOLUME_WORDS) and not pct else "mean"
        lower = is_lower_better(name)

        dated = g.dropna(subset=["Period"])
        prev_actual, prev_label = None, None
        if not dated.empty:
            by = dated.groupby("Period").agg(Actual=("Actual", agg), Target=("Target", "mean")).sort_index()
            period_label = str(by.index[-1])
            actual, target = by["Actual"].iloc[-1], by["Target"].iloc[-1]
            if len(by) > 1:
                prev_actual, prev_label = by["Actual"].iloc[-2] * scale, str(by.index[-2])
        else:
            period_label = "All selected periods"
            actual, target = g["Actual"].agg(agg), g["Target"].mean()
        actual = actual * scale
        target = target * scale if pd.notna(target) else None

        delta, status, delta_basis = None, None, None
        if target is not None:
            diff = actual - target
            if pct:
                delta = f"{diff:+.1f} pts vs Target"
            elif target != 0:
                delta = f"{diff / abs(target) * 100:+.1f}% vs Target"
            breach = diff > 0 if lower else diff < 0
            status = "Breach" if breach else "On Track"
            delta_basis = "target"
        elif prev_actual is not None and prev_actual != 0:
            delta = f"{(actual - prev_actual) / abs(prev_actual) * 100:+.1f}% vs {prev_label}"
            delta_basis = "prior period"

        cards.append({
            "KPI": name, "Period": period_label, "Aggregation": agg,
            "Actual": round(float(actual), 2),
            "Target": round(float(target), 2) if target is not None else None,
            "Delta": delta, "Delta Basis": delta_basis, "Status": status,
            "Direction": "Lower is better" if lower else "Higher is better",
            "Display": fmt_value(actual, pct), "Target Display": fmt_value(target, pct),
            "_inverse": lower, "_hint": has_word(name, KPI_HINTS), "_n": len(g),
        })
    cards.sort(key=lambda c: (c["Target"] is not None, c["_hint"], c["_n"]), reverse=True)
    return cards[:max_cards]


def render_scorecards(cards):
    if not cards:
        return
    cols = st.columns(len(cards))
    for col, c in zip(cols, cards):
        badge = {"Breach": "🔴 ", "On Track": "🟢 "}.get(c["Status"], "")
        help_text = (
            f"{c['Aggregation'].title()} for {c['Period']}. {c['Direction']}."
            + (f" Target: {c['Target Display']}. Status: {c['Status']}." if c["Target"] is not None else "")
        )
        kwargs = dict(
            label=f"{badge}{c['KPI']}",
            value=c["Display"],
            delta=c["Delta"],
            delta_color="inverse" if c["_inverse"] else "normal",
            help=help_text,
        )
        try:
            col.metric(**kwargs, border=True)
        except TypeError:  # Streamlit < 1.37 has no border option
            col.metric(**kwargs)


def scorecards_frame(cards):
    return pd.DataFrame([{k: v for k, v in c.items() if not k.startswith("_") and k != "Display"
                          and k != "Target Display"} for c in cards])


# =============================================================================
# 5. Feature 3 - Target variance engine (deterministic check on the LLM's table)
# =============================================================================
def _match_actual(target_col, candidates, used):
    base = set(TARGET_RE.sub(" ", clean(target_col)).replace("%", " ").split())
    pool = [c for c in candidates if c not in used]
    if base:
        scored = sorted(pool, key=lambda c: len(base & set(clean(c).replace("%", " ").split())), reverse=True)
        if scored and len(base & set(clean(scored[0]).replace("%", " ").split())) > 0:
            return scored[0]
    named = [c for c in pool if VALUE_NAME_RE.match(clean(c))]
    if named:
        return named[0]
    return pool[0] if len(pool) == 1 else None


def apply_target_variance(result_df, query=""):
    """Add Variance, Variance % and Status (On Track / Breach) wherever a target exists."""
    if not isinstance(result_df, pd.DataFrame) or result_df.empty:
        return result_df
    df = result_df.copy()
    numeric = [c for c in df.columns if is_numeric(df[c])]
    targets = [c for c in numeric if is_target_col(c)]
    actual_pool = [c for c in numeric if c not in targets and not re.search(
        r"\b(variance|status|diff|difference|gap|change|year|fy|quarter|month|id)\b", clean(c))]
    metric_col = next((c for c in df.columns if METRIC_NAME_RE.match(clean(c))), None)

    pairs, used = [], set()
    for t in targets:
        a = _match_actual(t, actual_pool, used)
        if a:
            pairs.append((a, t))
            used.add(a)

    q_target, q_is_pct = parse_query_target(query)
    if not pairs and q_target is not None and actual_pool:
        a = sorted(actual_pool, key=lambda c: has_word(c, KPI_HINTS), reverse=True)[0]
        tv = q_target / 100 if q_is_pct and df[a].abs().max() <= 1.5 else q_target
        df["Target"] = tv
        pairs.append((a, "Target"))

    for a, t in pairs:
        suffix = "" if len(pairs) == 1 else f" ({a})"
        var = df[a] - df[t]
        df[f"Variance{suffix}"] = var.round(2)
        df[f"Variance %{suffix}"] = (var / df[t].abs().replace(0, np.nan) * 100).round(1)
        if metric_col:
            lower = df[metric_col].map(lambda k: is_lower_better(k) or is_lower_better(f"{a} {t}"))
        else:
            lower = pd.Series(is_lower_better(f"{a} {t}") or is_lower_better(query), index=df.index)
        breach = np.where(lower, var > 0, var < 0)
        df[f"Status{suffix}"] = np.where(var.isna(), "No data", np.where(breach, "Breach", "On Track"))
    return df


def status_columns(df):
    return [c for c in df.columns if "status" in clean(c)]


def breach_mask(df):
    cols = status_columns(df)
    if not cols:
        return pd.Series(False, index=df.index)
    return df[cols].astype(str).apply(lambda s: s.str.contains("breach", case=False)).any(axis=1)


def style_breaches(df):
    if not status_columns(df):
        return df
    mask = breach_mask(df)

    def row_style(row):
        css = "background-color:#fdecea;color:#b42318;font-weight:600" if mask.loc[row.name] else ""
        return [css] * len(row)

    return df.style.apply(row_style, axis=1).format(precision=2, na_rep="–")


# =============================================================================
# 6. Charts & concise statistical summary
# =============================================================================
def style_figure(fig, result_df=None):
    if fig is None:
        return None
    fig.update_layout(
        template="plotly_white",
        colorway=SERIES_COLORS,
        font=dict(family="Inter, Segoe UI, Helvetica, Arial, sans-serif", size=13, color=INK),
        title=dict(font=dict(size=16, color=INK), x=0, xanchor="left"),
        margin=dict(l=10, r=10, t=60, b=10),
        legend=dict(orientation="h", yanchor="bottom", y=1.02, xanchor="left", x=0,
                    title_text="", font=dict(color=INK_2)),
        hoverlabel=dict(bgcolor="white", font_size=12),
        plot_bgcolor="white", paper_bgcolor="white",
        bargap=0.3,
    )
    fig.update_xaxes(showgrid=False, linecolor=AXIS, tickfont=dict(color=INK_2), title_font=dict(color=INK_2))
    fig.update_yaxes(gridcolor=GRID, zeroline=False, linecolor=AXIS, tickfont=dict(color=INK_2),
                     title_font=dict(color=INK_2))
    fig.update_traces(selector=dict(type="scatter"), line=dict(width=2), marker=dict(size=8))
    if len([t for t in fig.data if t.type == "bar"]) == 1:
        fig.update_traces(selector=dict(type="bar"), marker_color=SERIES_COLORS[0])
    # Draw target line(s) when the summary table has a single constant target.
    if isinstance(result_df, pd.DataFrame):
        tcols = [c for c in result_df.columns if is_target_col(c) and is_numeric(result_df[c])]
        if len(tcols) == 1 and result_df[tcols[0]].nunique() == 1:
            tv = result_df[tcols[0]].iloc[0]
            fig.add_hline(y=tv, line_dash="dash", line_color=INK_2, line_width=1.5,
                          annotation_text=f"Target {fmt_value(tv)}", annotation_position="top left",
                          annotation_font_color=INK_2)
    return fig


def stat_summary_line(result_df):
    """One-line summary shown above every chart: n, mean, median, range, breaches."""
    if not isinstance(result_df, pd.DataFrame) or result_df.empty:
        return ""
    numeric = [c for c in result_df.columns if is_numeric(result_df[c]) and not is_target_col(c)
               and not re.search(r"\b(variance|year|fy|quarter|month|id)\b", clean(c))]
    if not numeric:
        return f"n = {len(result_df)} rows"
    col = sorted(numeric, key=lambda c: has_word(c, KPI_HINTS), reverse=True)[0]
    s = result_df[col].dropna()
    if s.empty:
        return ""
    pct = is_percent_kpi(col)
    parts = [
        f"**{col}**", f"n = {len(s)}", f"mean {fmt_value(s.mean(), pct)}",
        f"median {fmt_value(s.median(), pct)}", f"range {fmt_value(s.min(), pct)} – {fmt_value(s.max(), pct)}",
    ]
    if len(s) > 1:
        parts.append(f"SD {fmt_value(s.std(), pct)}")
    if status_columns(result_df):
        b = int(breach_mask(result_df).sum())
        parts.append(f"🔴 {b} breach{'es' if b != 1 else ''} / {len(result_df)}")
    return " · ".join(parts)


# =============================================================================
# 7. Unstructured documents (PDF & DOCX) -> Chroma, with page-level citations
# =============================================================================
@st.cache_resource(show_spinner=False)
def get_vectorstore():
    return Chroma(persist_directory=DB_DIR, embedding_function=embeddings)


def citation_location(meta: dict) -> str:
    if meta.get("page_display"):
        return meta["page_display"]
    if meta.get("page_label"):
        return f"Page {meta['page_label']}"
    if meta.get("page") is not None:
        try:
            return f"Page {int(meta['page']) + 1}"
        except (TypeError, ValueError):
            pass
    return "Section n/a"


def ingest_unstructured_docs():
    docs = []
    if any(f.lower().endswith(".pdf") for f in os.listdir(DOCS_DIR)):
        docs.extend(PyPDFDirectoryLoader(DOCS_DIR).load())
    for fname in sorted(os.listdir(DOCS_DIR)):
        if fname.lower().endswith(".docx") and not fname.startswith("~$"):
            docs.extend(Docx2txtLoader(os.path.join(DOCS_DIR, fname)).load())
    if not docs:
        st.warning("No PDF or DOCX files found in ./docs.")
        return
    with st.spinner("Indexing unstructured documents..."):
        chunks = RecursiveCharacterTextSplitter(chunk_size=1000, chunk_overlap=150).split_documents(docs)
        section_counter = {}
        for ch in chunks:
            fname = os.path.basename(ch.metadata.get("source", "Unknown"))
            ch.metadata["file_name"] = fname
            if fname.lower().endswith(".pdf"):
                label = ch.metadata.get("page_label") or (int(ch.metadata.get("page", 0)) + 1)
                ch.metadata["page_display"] = f"Page {label}"
            else:  # .docx has no fixed pages; cite the chunk/section number instead
                section_counter[fname] = section_counter.get(fname, 0) + 1
                ch.metadata["page_display"] = f"Section {section_counter[fname]}"
        # Rebuild from scratch so repeated clicks do not duplicate chunks.
        try:
            get_vectorstore().delete_collection()
        except Exception:
            pass
        get_vectorstore.clear()
        Chroma.from_documents(chunks, embeddings, persist_directory=DB_DIR)
        get_vectorstore.clear()
        st.success(f"Indexed {len(chunks)} chunks from {len(docs)} document pages!")
        audit_event("INDEX_REBUILD", {"chunks": len(chunks), "pages": len(docs),
                                      "files": sorted({c.metadata.get("file_name") for c in chunks})})


# =============================================================================
# 8. Query router & structured analytics execution
# =============================================================================
def route_query(query: str, df: pd.DataFrame) -> str:
    if df.empty:
        return "UNSTRUCTURED"
    excel_cols = [c for c in df.columns if c not in INTERNAL_COLS]
    router_prompt = ChatPromptTemplate.from_messages([
        (
            "system",
            "Classify the user query into one of three categories based on what data sources are needed.\n"
            "The ONLY columns available in the Excel KPI spreadsheet are: {excel_cols}\n\n"
            "Rules:\n"
            "- STRUCTURED: Questions that can be answered SOLELY using the Excel columns listed above.\n"
            "- UNSTRUCTURED: Questions about topics, budgets, initiatives, narratives, or timelines NOT present "
            "in the Excel columns above (these live in PDF/Word planning documents).\n"
            "- BOTH: Questions that combine metrics from the Excel columns WITH targets, budgets, or strategic "
            "plans from PDF/Word documents.\n"
            "Reply with ONLY ONE WORD: STRUCTURED, UNSTRUCTURED, or BOTH.",
        ),
        ("human", "{query}"),
    ])
    decision = (router_prompt | router_llm | StrOutputParser()).invoke(
        {"query": query, "excel_cols": str(excel_cols)}
    ).strip().upper()
    for label in ["BOTH", "STRUCTURED", "UNSTRUCTURED"]:
        if label in decision:
            return label
    return "UNSTRUCTURED"


ANALYTICS_RULES = """You are a healthcare data analyst using Python, pandas (`pd`), numpy (`np`) and plotly.express (`px`).
Given an existing DataFrame `df` with the schema below, write top-level Python statements to answer the user's query.
STRICT RULES:
1. Write flat, top-level code ONLY. Do NOT define a function (`def`) and do NOT use `return`.
2. Assign the summary/statistical DataFrame to a variable named `result_df` (keep it small: aggregated rows only).
3. Assign ONE Plotly chart to a variable named `fig`, with a short descriptive title and axis labels.
4. Do NOT call `fig.show()` or `print()`. Do NOT read or write files. Do NOT import anything.
5. Return ONLY valid Python code inside ```python ... ``` blocks.
6. TARGET VARIANCE: whenever `df` has a target / budget / plan column, or the user states a target value,
   result_df MUST include the columns `Actual`, `Target`, `Variance` (= Actual - Target) and
   `Status` ('On Track' or 'Breach'). For lower-is-better KPIs (ALOS / length of stay, waiting times,
   readmissions, mortality, infections, costs, bed occupancy above ceiling) Actual > Target is a 'Breach';
   for all other KPIs Actual < Target is a 'Breach'. In the chart, colour bars by `Status` using
   color_discrete_map={{'On Track': '#0aac23', 'Breach': '#dc3c3d'}}.
7. Use clean chart forms: bar for comparisons across departments, line for trends over time.
{target_hint}
DataFrame Schema:
{schema_info}"""


def analyze_structured_data(query: str, df: pd.DataFrame, max_retries: int = 2):
    model_df = df.drop(columns=[c for c in INTERNAL_COLS if c in df.columns])
    schema_info = (
        f"Columns: {list(model_df.columns)}\n"
        f"Data Types:\n{model_df.dtypes.to_string()}\n"
        f"Sample Rows:\n{model_df.head(5).to_markdown(index=False)}"
    )
    q_target, q_pct = parse_query_target(query)
    target_hint = (
        f"User-specified target value: {q_target}{'%' if q_pct else ''} (apply rule 6 using this target).\n"
        if q_target is not None else ""
    )
    system_msg = ANALYTICS_RULES.format(target_hint=target_hint, schema_info=schema_info)
    # Escape braces so ChatPromptTemplate treats code/schema text literally.
    messages = [("system", system_msg.replace("{", "{{").replace("}", "}}")), ("human", query.replace("{", "{{").replace("}", "}}"))]
    last_error, code = None, ""

    for _ in range(max_retries + 1):
        prompt = ChatPromptTemplate.from_messages(messages)
        raw_code = (prompt | llm | StrOutputParser()).invoke({})
        match = re.search(r"```(?:python)?\s*(.*?)\s*```", raw_code, re.DOTALL)
        code = match.group(1).strip() if match else raw_code.strip()

        local_env = {"df": model_df.copy(), "pd": pd, "np": np, "px": px, "go": go,
                     "result_df": None, "fig": None}
        try:
            exec(code, {"__builtins__": __builtins__}, local_env)
            result_df = local_env.get("result_df")
            if isinstance(result_df, pd.Series):
                result_df = result_df.reset_index()
            return result_df, local_env.get("fig"), None, code
        except Exception as e:
            last_error = str(e)
            safe_code = code.replace("{", "{{").replace("}", "}}")
            safe_err = last_error.replace("{", "{{").replace("}", "}}")
            messages.append(("assistant", f"```python\n{safe_code}\n```"))
            messages.append(("human", f"Your code failed with error: `{safe_err}`. Fix the code following all "
                                      "strict rules (no `def`, no `return`, assign `result_df` and `fig`)."))

    return None, None, f"Analytics execution error after retries: {last_error}", code


# =============================================================================
# 9. Feature 5 - Audit trail  &  Feature 4 - Executive Pack export
# =============================================================================
def build_audit_trail(retrieved_docs, used_df, structured_ran):
    rows = []
    for rank, d in enumerate(retrieved_docs, start=1):
        meta = d.metadata or {}
        excerpt = re.sub(r"\s+", " ", d.page_content or "").strip()
        rows.append({
            "Ref": f"D{rank}", "Type": "Planning document",
            "Source": meta.get("file_name") or os.path.basename(meta.get("source", "Unknown")),
            "Location": citation_location(meta),
            "Detail": excerpt[:400] + ("…" if len(excerpt) > 400 else ""),
        })
    if structured_ran and isinstance(used_df, pd.DataFrame) and not used_df.empty \
            and {"Source_File", "Source_Sheet"} <= set(used_df.columns):
        for i, ((f, s), g) in enumerate(used_df.groupby(["Source_File", "Source_Sheet"], sort=True), start=1):
            cols = [c for c in g.dropna(axis=1, how="all").columns if c not in INTERNAL_COLS]
            rows.append({
                "Ref": f"X{i}", "Type": "Excel KPI table", "Source": f,
                "Location": f"Sheet: {s}",
                "Detail": f"{len(g):,} rows used after filters · columns: {', '.join(map(str, cols[:12]))}"
                          + (" …" if len(cols) > 12 else ""),
            })
    return rows


def render_audit_drawer(msg):
    audit = msg.get("audit") or []
    with st.expander(f"🔎 Audit & Citation Trail ({len(audit)} source{'s' if len(audit) != 1 else ''})"):
        st.caption(
            f"Generated {msg.get('generated_at', '')} · Model `{MODEL_NAME}` · Routing `{msg.get('route', '')}`"
            f" · Filters: {msg.get('filters_text', 'None')}"
        )
        if not audit:
            st.info("No document or Excel sources were used for this answer.")
        else:
            st.dataframe(
                pd.DataFrame(audit), hide_index=True, **WIDE,
                column_config={
                    "Ref": st.column_config.TextColumn(width="small"),
                    "Location": st.column_config.TextColumn(width="small"),
                    "Detail": st.column_config.TextColumn(width="large"),
                },
            )
            docs = [a for a in audit if a["Type"] == "Planning document"]
            for a in docs:
                st.markdown(f"**[{a['Ref']}] {a['Source']} — {a['Location']}**")
                st.markdown(f"> {a['Detail']}")
        if IS_ADMIN and msg.get("code"):
            st.markdown("**Analytics code executed on the Excel data**")
            st.code(msg["code"], language="python")


def _excel_safe(df: pd.DataFrame) -> pd.DataFrame:
    out = df.copy()
    for c in out.columns:
        if isinstance(out[c].dtype, pd.DatetimeTZDtype):
            out[c] = out[c].dt.tz_localize(None)
    out.columns = [str(c) for c in out.columns]
    return out.head(1_048_000)


def build_executive_pack(msg, filtered_df) -> bytes:
    from openpyxl.styles import Alignment, Font, PatternFill
    from openpyxl.utils import get_column_letter

    narrative_rows = [
        ("Question", msg.get("question", "")),
        ("Generated", msg.get("generated_at", "")),
        ("Model", MODEL_NAME),
        ("Routing mode", msg.get("route", "")),
        ("Filters applied", msg.get("filters_text", "None")),
        ("Statistical summary", strip_markdown(msg.get("stats_line", ""))),
        ("", ""),
        ("AI narrative", ""),
    ] + [("", strip_markdown(line)) for line in (msg.get("content") or "").splitlines() if line.strip()]
    sheets = {"AI Narrative": pd.DataFrame(narrative_rows, columns=["Item", "Detail"])}
    if isinstance(msg.get("result_df"), pd.DataFrame):
        sheets["Summary Table"] = msg["result_df"]
    if msg.get("scorecards"):
        sheets["KPI Scorecards"] = scorecards_frame(msg["scorecards"])
    if isinstance(filtered_df, pd.DataFrame) and not filtered_df.empty:
        sheets["Filtered Data"] = filtered_df
    if msg.get("audit"):
        sheets["Audit Trail"] = pd.DataFrame(msg["audit"])

    header_fill = PatternFill("solid", fgColor="0E3D7E")
    breach_fill = PatternFill("solid", fgColor="FDECEA")
    buf = io.BytesIO()
    with pd.ExcelWriter(buf, engine="openpyxl") as writer:
        for name, frame in sheets.items():
            frame = _excel_safe(frame)
            frame.to_excel(writer, sheet_name=name[:31], index=False)
            ws = writer.sheets[name[:31]]
            for cell in ws[1]:
                cell.font = Font(bold=True, color="FFFFFF")
                cell.fill = header_fill
                cell.alignment = Alignment(vertical="center")
            ws.freeze_panes = "A2"
            for i, col in enumerate(frame.columns, start=1):
                sample = [len(str(col))] + [len(str(v)) for v in frame[col].head(200).tolist()]
                ws.column_dimensions[get_column_letter(i)].width = min(max(sample) + 2, 90 if name == "AI Narrative" else 45)
            if name == "AI Narrative":
                for row in ws.iter_rows(min_row=2):
                    row[0].font = Font(bold=True)
                    row[1].alignment = Alignment(wrap_text=True, vertical="top")
            if name in ("Summary Table", "KPI Scorecards") and status_columns(frame):
                mask = breach_mask(frame).tolist()
                for r_idx, is_breach in enumerate(mask, start=2):
                    if is_breach:
                        for cell in ws[r_idx]:
                            cell.fill = breach_fill
                            cell.font = Font(color="B42318", bold=True)
    return buf.getvalue()


# =============================================================================
# 10. Sidebar - sources, filters, routing mode
# =============================================================================
st.title("🏥 NTFGH Hybrid Planning Assistant")
st.caption("Executive Q&A over Excel KPIs and planning documents · "
           + ("powered by Claude" if LLM_PROVIDER == "claude" else "runs fully on-premise (Ollama)"))

with st.sidebar:
    st.markdown(f"👤 **{CURRENT_USER['name']}** · {'Administrator' if IS_ADMIN else 'Viewer'}")
    if st.button("Log out", **WIDE):
        _log_access("LOGOUT", CURRENT_USER["username"])
        st.session_state.clear()
        st.rerun()

if IS_ADMIN:  # only the administrator can change the knowledge base
    with st.sidebar:
        st.divider()
        st.header("Knowledge & Data Sources")
        uploaded_files = st.file_uploader(
            "Upload PDF, DOCX, or Excel KPIs", type=["pdf", "docx", "xlsx"], accept_multiple_files=True
        )
        if uploaded_files:
            saved = st.session_state.setdefault("saved_uploads", set())
            new_files = [f for f in uploaded_files if (f.name, f.size) not in saved]
            for file in new_files:
                dest = os.path.join(DOCS_DIR, os.path.basename(file.name))
                replaced = os.path.exists(dest)
                with open(dest, "wb") as fh:
                    fh.write(file.getbuffer())
                saved.add((file.name, file.size))
                audit_event("FILE_UPLOAD", {
                    "file": os.path.basename(file.name), "bytes": file.size, "replaced_existing": replaced,
                    "sha256": hashlib.sha256(file.getbuffer()).hexdigest(),
                })
            if new_files:
                st.info("Files saved. Click 'Rebuild Document Index' for PDFs/DOCX.")

        if st.button("Rebuild Document Index", **WIDE):
            ingest_unstructured_docs()

def render_audit_console():
    """Admin-only governance view of the audit trail."""
    st.subheader("🛡️ Governance Audit Trail")
    ok, n, message = verify_audit_chain()
    (st.success if ok else st.error)(f"Integrity check: {message}", icon="✅" if ok else "⚠️")
    if LLM_PROVIDER == "claude":
        st.caption("On Streamlit Community Cloud this file is reset when the app restarts. Download it "
                   "regularly; every record is also copied to the app's console logs.")
    log = read_audit_log()
    if log.empty:
        st.info("No audit records yet.")
        return
    log["time"] = pd.to_datetime(log["ts"], errors="coerce", utc=True).dt.tz_convert(None)
    log["details"] = log["details"].map(lambda d: json.dumps(d, ensure_ascii=False) if isinstance(d, dict) else str(d))

    c1, c2, c3 = st.columns(3)
    users_sel = c1.multiselect("User", sorted(log["user"].unique()))
    events_sel = c2.multiselect("Event", sorted(log["event"].unique()))
    days = c3.selectbox("Period", ["Last 24 hours", "Last 7 days", "Last 30 days", "All"], index=1)
    view = log
    if users_sel:
        view = view[view["user"].isin(users_sel)]
    if events_sel:
        view = view[view["event"].isin(events_sel)]
    if days != "All":
        hours = {"Last 24 hours": 24, "Last 7 days": 168, "Last 30 days": 720}[days]
        view = view[view["time"] >= pd.Timestamp.now(tz="UTC").tz_localize(None) - pd.Timedelta(hours=hours)]

    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Records shown", f"{len(view):,}")
    m2.metric("Active users", view["user"].nunique())
    m3.metric("Questions asked", int((view["event"] == "QUERY_SUBMITTED").sum()))
    m4.metric("Failed / locked sign-ins", int(view["event"].isin(["LOGIN_FAILED", "LOGIN_LOCKED"]).sum()))

    cols = ["ts", "user", "role", "event", "outcome", "details", "session", "hash"]
    st.dataframe(view.sort_values("ts", ascending=False)[cols], hide_index=True, **WIDE,
                 column_config={"details": st.column_config.TextColumn(width="large"),
                                "hash": st.column_config.TextColumn("record hash", width="small")})

    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    d1, d2 = st.columns(2)
    d1.download_button("⬇️ Download filtered view (.csv)", view[cols].to_csv(index=False).encode("utf-8"),
                       file_name=f"NTFGH_audit_{stamp}.csv", mime="text/csv", **WIDE,
                       on_click=audit_event, args=("AUDIT_EXPORT", {"format": "csv", "records": len(view)}))
    with open(AUDIT_LOG, "rb") as fh:
        raw = fh.read()
    d2.download_button("⬇️ Download full signed log (.jsonl)", raw, file_name=f"NTFGH_audit_{stamp}.jsonl",
                       mime="application/json", **WIDE,
                       on_click=audit_event, args=("AUDIT_EXPORT", {"format": "jsonl", "records": n,
                                                                    "chain_ok": ok}))


if IS_ADMIN:
    with st.sidebar:
        st.divider()
        show_audit = st.toggle("🛡️ Show audit trail", key="show_audit")
    if show_audit:
        if not st.session_state.get("_audit_viewed"):
            audit_event("AUDIT_VIEW")
            st.session_state["_audit_viewed"] = True
        render_audit_console()
        st.stop()
    st.session_state["_audit_viewed"] = False

raw_kpi = load_excel_kpis(DOCS_DIR, docs_signature(DOCS_DIR))
df_all, dims = prepare_kpi_frame(raw_kpi)

with st.sidebar:
    st.divider()
    st.header("Planning Filters")
    routing_choice = st.radio(
        "Routing Mode", list(ROUTING_OPTIONS), index=0,
        help="Auto lets the AI decide. Excel KPIs Only = tables & charts. "
             "Planning Docs Only = PDF/Word search. Hybrid = both.",
    )
    sel_depts, sel_fys, sel_qtrs = [], [], []
    if not df_all.empty:
        if dims["dept"]:
            opts = sorted({v for v in df_all[dims["dept"]].map(label_of) if v})
            sel_depts = st.multiselect(f"Department ({dims['dept']})", opts, placeholder="All departments")
        if dims["fy"]:
            opts = sorted({v for v in df_all[dims["fy"]].map(norm_fy) if v})
            sel_fys = st.multiselect("Fiscal Year", opts, placeholder="All fiscal years")
        if dims["qtr"]:
            opts = sorted({v for v in df_all[dims["qtr"]].map(norm_quarter) if v})
            sel_qtrs = st.multiselect("Quarter", opts, placeholder="All quarters")
        if not any([dims["dept"], dims["fy"], dims["qtr"]]):
            st.caption("No Department / Fiscal Year / Quarter columns detected in the Excel files.")
    else:
        st.caption("Upload Excel KPI files to enable Department and period filters.")

df_kpi = apply_filters(df_all, dims, sel_depts, sel_fys, sel_qtrs)
filter_parts = []
if sel_depts:
    filter_parts.append(f"Department: {', '.join(sel_depts)}")
if sel_fys:
    filter_parts.append(f"Fiscal Year: {', '.join(sel_fys)}")
if sel_qtrs:
    filter_parts.append(f"Quarter: {', '.join(sel_qtrs)}")
filters_text = "; ".join(filter_parts) or "None"

if IS_ADMIN and not df_all.empty:
    with st.sidebar.expander("Preview Loaded Excel KPI Schema"):
        st.write(f"Rows: {len(df_kpi):,} of {len(df_all):,} | Sheets: {df_all['Source_Sheet'].nunique()}")
        st.write(f"Detected → Department: `{dims['dept']}` · FY: `{dims['fy']}` · Quarter: `{dims['qtr']}` · Date: `{dims['date']}`")
        st.dataframe(df_kpi.head(5))

# =============================================================================
# 11. Executive KPI scorecards (top of page)
# =============================================================================
if not df_kpi.empty:
    top_cards = compute_scorecards(df_kpi, dims)
    if top_cards:
        st.subheader("Executive KPI Scorecard")
        st.caption(f"Latest period vs target where a target exists, otherwise vs prior period · Filters: {filters_text}")
        render_scorecards(top_cards)
        st.divider()
elif not df_all.empty:
    st.warning("No Excel rows match the selected filters.")


# =============================================================================
# 12. Chat interface
# =============================================================================
def render_assistant(msg, idx):
    if msg.get("route"):
        st.caption(f"Routing Mode: `{msg['route']}` ({msg.get('routing_choice', 'Auto')}) · Filters: {msg.get('filters_text', 'None')}")
    st.markdown(msg["content"])
    if msg.get("stats_line"):
        st.markdown(f"<div style='color:{INK_2};font-size:0.9rem;margin:0.25rem 0 0.5rem'>📊 "
                    f"{msg['stats_line'].replace('**', '')}</div>", unsafe_allow_html=True)
    if msg.get("fig") is not None:
        st.plotly_chart(msg["fig"], **WIDE, key=f"fig_{idx}")
    if isinstance(msg.get("result_df"), pd.DataFrame):
        n_breach = int(breach_mask(msg["result_df"]).sum())
        if n_breach:
            st.error(f"{n_breach} row(s) breach target — highlighted in red below.", icon="🚨")
        st.dataframe(style_breaches(msg["result_df"]), **WIDE, hide_index=True)
    render_audit_drawer(msg)
    if msg.get("export_bytes"):
        st.download_button(
            "📥 Download Executive Pack (.xlsx)",
            data=msg["export_bytes"],
            file_name=f"NTFGH_Executive_Pack_{msg.get('stamp', idx)}.xlsx",
            mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            key=f"export_{idx}",
            on_click=audit_event,
            args=("EXPORT_DOWNLOAD", {"file": f"NTFGH_Executive_Pack_{msg.get('stamp', idx)}.xlsx",
                                      "question": msg.get("question", ""), "filters": msg.get("filters_text")}),
        )


if "messages" not in st.session_state:
    st.session_state.messages = []

for i, msg in enumerate(st.session_state.messages):
    with st.chat_message(msg["role"]):
        if msg["role"] == "assistant":
            render_assistant(msg, i)
        else:
            st.write(msg["content"])

if user_query := st.chat_input("Ask about KPI trends, department stats, targets, or strategic plans..."):
    st.session_state.messages.append({"role": "user", "content": user_query})
    with st.chat_message("user"):
        st.write(user_query)

    query_started = time.time()
    audit_event("QUERY_SUBMITTED", {"question": user_query, "routing_mode": routing_choice, "filters": filters_text})

    with st.chat_message("assistant"):
        forced = ROUTING_OPTIONS[routing_choice]
        if forced:
            route = forced
        else:
            with st.spinner("Routing question..."):
                route = route_query(user_query, df_kpi)

        result_df, fig, code, retrieved_docs, structured_ran = None, None, "", [], False

        # Step A: structured analysis on the FILTERED Excel data
        if route in ("STRUCTURED", "BOTH"):
            if df_kpi.empty:
                st.warning("No Excel KPI rows available for the current filters.")
            else:
                with st.spinner("Analyzing Excel KPI tables & generating chart..."):
                    result_df, fig, err, code = analyze_structured_data(user_query, df_kpi)
                    structured_ran = True
                    if err:
                        st.warning(err)
                    result_df = apply_target_variance(result_df, user_query)
                    fig = style_figure(fig, result_df)

        # Step B: RAG over planning documents (filters added to the search query)
        if route in ("UNSTRUCTURED", "BOTH"):
            if not os.path.exists(DB_DIR):
                st.warning("Document index not built yet. Click 'Rebuild Document Index' in the sidebar.")
            else:
                with st.spinner("Searching planning documents..."):
                    retrieval_query = user_query + (f" ({filters_text})" if filter_parts else "")
                    retriever = get_vectorstore().as_retriever(search_kwargs={"k": RETRIEVAL_K})
                    retrieved_docs = retriever.invoke(retrieval_query)

        doc_context = "\n\n".join(
            f"[D{i}] [Source: {(d.metadata or {}).get('file_name') or os.path.basename((d.metadata or {}).get('source', 'Unknown'))}, "
            f"{citation_location(d.metadata or {})}]\n{d.page_content}"
            for i, d in enumerate(retrieved_docs, start=1)
        )

        # Step C: concise executive synthesis
        struct_summary = (
            result_df.head(50).to_markdown(index=False) if isinstance(result_df, pd.DataFrame)
            else "No structured table computed."
        )
        final_prompt = ChatPromptTemplate.from_messages([
            ("system", (
                "You are a corporate planning assistant for Ng Teng Fong General Hospital writing for top management.\n"
                "Answer using ONLY the Statistical Table and/or Planning Documents below.\n"
                "FORMAT (very concise, max 90 words):\n"
                "- Line 1: a bold one-sentence headline with the key number.\n"
                "- Then at most 3 short bullets with the supporting statistics.\n"
                "- If the table has a Status column, state how many items are in Breach and name them.\n"
                "- Cite planning documents inline as [filename, Page X]. Never invent numbers or citations.\n"
                "Active planning filters: {filters_text}\n\n"
                "Statistical Table from Excel KPIs:\n{struct_summary}\n\n"
                "Planning Documents Context:\n{doc_context}"
            )),
            ("human", "{query}"),
        ])
        with st.spinner("Writing executive summary..."):
            answer = (final_prompt | llm | StrOutputParser()).invoke({
                "struct_summary": struct_summary,
                "doc_context": doc_context or "None retrieved.",
                "filters_text": filters_text,
                "query": user_query,
            })

        now = datetime.now()
        msg = {
            "role": "assistant",
            "content": answer,
            "question": user_query,
            "route": route,
            "routing_choice": routing_choice,
            "filters_text": filters_text,
            "generated_at": now.strftime("%d %b %Y %H:%M"),
            "stamp": now.strftime("%Y%m%d_%H%M%S"),
            "result_df": result_df if isinstance(result_df, pd.DataFrame) else None,
            "fig": fig,
            "code": code if structured_ran else "",
            "stats_line": stat_summary_line(result_df),
            "audit": build_audit_trail(retrieved_docs, df_kpi, structured_ran),
            "scorecards": compute_scorecards(df_kpi, dims) if not df_kpi.empty else [],
        }
        try:
            msg["export_bytes"] = build_executive_pack(msg, df_kpi)
        except Exception as e:
            st.warning(f"Could not build the Executive Pack: {e}")
            msg["export_bytes"] = None

        st.session_state.messages.append(msg)
        audit_event("QUERY_ANSWERED", {
            "question": user_query, "route": route, "routing_mode": routing_choice, "filters": filters_text,
            "model": MODEL_NAME, "seconds": round(time.time() - query_started, 1),
            "excel_rows_in_scope": int(len(df_kpi)),
            "sources": [f"{a['Source']} | {a['Location']}" for a in msg["audit"]],
            "breaches": int(breach_mask(result_df).sum()) if isinstance(result_df, pd.DataFrame) else 0,
            "analytics_error": bool(structured_ran and result_df is None),
        })
        render_assistant(msg, len(st.session_state.messages) - 1)
