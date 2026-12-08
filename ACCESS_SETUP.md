# Access setup on qb10

The app now shows a login page. Only accounts in `auth/users.json` can get in.

| Role | Who | Can do |
|---|---|---|
| admin | you | Everything, plus upload files, rebuild the document index, see the Excel schema preview and the analytics code behind each answer |
| viewer | Elaine, Berfie | Ask questions, use filters and scorecards, open the audit trail, download the Executive Pack |

## 0. Start the app correctly

It must be started with Streamlit, not `python app2.py`:

```bash
streamlit run app2.py              # Linux / qb10
python -m streamlit run app2.py    # Windows (Command Prompt or PowerShell)
```

**First run:** if no accounts exist, the browser shows a *First-run setup* form. Enter the 6-character
setup code printed in the terminal window that started the app, then create your admin account.

## 1. Create the accounts (run in the app folder)

```bash
python manage_users.py add admin --name "Administrator" --role admin   # pick your own username
python manage_users.py add elaine --name "Elaine" --role viewer
python manage_users.py add berfie --name "Berfie" --role viewer
python manage_users.py list
```

Each command asks for a password (12+ characters). Passwords are stored only as salted PBKDF2 hashes.
Give Elaine and Berfie their passwords in person or by phone, not in the same email as the link.

On Windows use `python manage_users.py ...` in the same way, from the app folder (e.g. `cd C:\Users\<you>\ntfgh-rag-demo`).

Other commands: `passwd <user>` (reset), `disable <user>` / `enable <user>`, `role <user> admin|viewer`, `remove <user>`.
Changes take effect at the user's next page action. No restart is needed.

## 2. Keep code editing to you (Linux permissions)

Elaine and Berfie only use a browser, so they need **no Linux login on qb10**.

```bash
# Run the app under a service account that cannot edit the code
sudo useradd --system --create-home llmqa
sudo chown -R <you>:<you> /opt/ntfgh-qa             # you own the code
sudo chmod -R go-w /opt/ntfgh-qa                    # nobody else can edit it
sudo chown -R llmqa: /opt/ntfgh-qa/{docs,chroma_db,auth}   # app can write data only
sudo chmod 700 /opt/ntfgh-qa/auth
sudo -u llmqa streamlit run app2.py --server.address 0.0.0.0 --server.port 8501
```

Then run `manage_users.py` as the service account (`sudo -u llmqa python manage_users.py ...`) so it can read the file.

## 3. Recommended

- Put HTTPS in front (for example nginx with the hospital certificate). Over plain HTTP, passwords cross the network unencrypted.
- Allow port 8501 only from the hospital network or the proxy (`sudo ufw allow from <subnet> to any port 8501`).
- Sign-ins, failed attempts and log-outs are written to `auth/access.log`.
- Sessions expire after 8 hours. 5 failed attempts lock that username for 15 minutes.
- Add `auth/` to `.gitignore` so the user file is never committed.

## 4. Governance audit trail

Every action is written to `auth/audit_log.jsonl` (override with the `NTFGH_AUDIT_LOG` environment variable):

| Event | Recorded details |
|---|---|
| LOGIN, LOGIN_FAILED, LOGIN_LOCKED, LOGOUT, SESSION_END, SETUP_ADMIN | user, role, time, session id |
| QUERY_SUBMITTED / QUERY_ANSWERED | question, routing mode and route, filters, model, sources cited (file + page / sheet), breaches found, seconds taken |
| FILE_UPLOAD | file name, size, SHA-256 fingerprint, whether it replaced an existing file |
| INDEX_REBUILD | files, pages and chunks indexed |
| EXPORT_DOWNLOAD | Executive Pack file name, question and filters |
| AUDIT_VIEW / AUDIT_EXPORT | who opened or downloaded the audit trail |

Passwords are never logged.

**Tamper evidence:** each record stores the SHA-256 hash of the previous one (a hash chain). If anyone edits, deletes or reorders a past entry, the integrity check in the admin view turns red and names the first broken record.

**Viewing:** sign in as admin and switch on **🛡️ Show audit trail** in the sidebar. You can filter by user, event and period, and download a CSV view or the full signed `.jsonl` file.

**Retention:** on qb10 the file grows indefinitely. Back it up with the rest of the server and make it read-only to everyone except the service account (`chmod 600`). On Streamlit Community Cloud the file is reset whenever the app restarts, so download it regularly. Every record is also printed to the app's logs (Manage app > logs) as a second copy.
