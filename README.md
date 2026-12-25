# AMIN — Render Docker Deployment

## Structure
- `Dockerfile`
- `.dockerignore`
- `AMIN_Final/requirements.txt`
- `AMIN_Final/app.py` (updated to read `AMIN_STATE_FILE`)
- `AMIN_Final/ai_security.py`
- `AMIN_Final/train_model.py`
- `AMIN_Final/security_model.joblib`
- `AMIN_Final/amin_security_state.json`
- `AMIN_Final/index.html`
- `AMIN_Final/login.html`

## Deploy on Render
1. Upload the contents of this ZIP to a new GitHub repository.
2. In Render, create a **Web Service** with environment **Docker**.
3. Deploy and verify `login.html` / `index.html`.
