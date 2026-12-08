# NTFGH Hybrid Planning Assistant

A Streamlit app for senior management to ask questions about hospital planning and performance.
It answers from Excel KPI tables and PDF/Word planning documents, using a local LLM through Ollama (qwen2.5:7b) and a Chroma vector index.

Features: KPI scorecards, Department / Fiscal Year / Quarter filters, target variance with breach highlighting,
a one-click Executive Pack (.xlsx), an audit and citation trail with page numbers, and a login with admin and viewer roles.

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

## Streamlit Community Cloud

- The app needs an Ollama server. Cloud cannot run one, so set `OLLAMA_BASE_URL` in the app's Secrets to a reachable Ollama server, or switch the LLM provider.
- Cloud storage resets on restart, so put accounts in Secrets: run `python manage_users.py secrets` locally and paste the output into **App settings > Secrets**.
- Files uploaded on Cloud and the document index are lost when the app restarts.
