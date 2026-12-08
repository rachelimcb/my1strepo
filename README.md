# NTFGH Hybrid Planning Assistant

A Streamlit app for senior management to ask questions about hospital planning and performance.
It answers from Excel KPI tables and PDF/Word planning documents, using a local LLM through Ollama (qwen2.5:7b) and a Chroma vector index.

Features: KPI scorecards, Department / Fiscal Year / Quarter filters, target variance with breach highlighting,
a one-click Executive Pack (.xlsx), an audit and citation trail with page numbers, a login with admin and viewer roles,
and a tamper-evident governance audit log of sign-ins, questions, uploads and exports (admin view in the sidebar).

## Run locally (qb10 or Windows)

```bash
pip install -r requirements.txt
ollama pull qwen2.5:7b && ollama pull nomic-embed-text
streamlit run app2.py            # Windows: python -m streamlit run app2.py
```

The first run shows a setup form for the admin account. The setup code is printed in the terminal.
See [ACCESS_SETUP.md](ACCESS_SETUP.md) for adding viewers and locking down the server.

## Data is not in this repository

`docs/`, `chroma_db/`, `auth/` and all Excel/PDF/Word files are git-ignored. Hospital data must stay on approved servers.

## Deploy on Streamlit Community Cloud

1. On share.streamlit.io choose **New app**, repository `rachelimcb/my1strepo`, branch `claude/project-thread-xuu947`, main file `app2.py`.
2. Under **Advanced settings > Secrets**, paste your `ANTHROPIC_API_KEY` and the accounts printed by `python manage_users.py secrets` (see `.streamlit/secrets.toml.example`).
3. Deploy, sign in as admin, upload the Excel/PDF/Word files and click **Rebuild Document Index**.

On Cloud the app uses Claude (Opus 5.5 for analysis and summaries, Haiku 5.5 for routing) and all-MiniLM-L6-v2 embeddings.
Without an API key it falls back to local Ollama, so qb10 keeps working offline.
Uploaded files and the document index are lost when the Cloud app restarts; accounts in Secrets are kept.
