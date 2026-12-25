from pathlib import Path
from functools import lru_cache
import joblib

MODEL_PATH = Path(__file__).resolve().parent / "security_model.joblib"

@lru_cache(maxsize=1)
def _load_model():
    if not MODEL_PATH.exists():
        return None
    try:
        return joblib.load(MODEL_PATH)
    except Exception:
        return None

def get_model_status():
    return {
        "available": _load_model() is not None,
        "model": "LogisticRegression (Scikit-learn)",
        "training_data": "synthetic demonstration data"
    }

def predict_risk(failed_attempts, attempts_last_minute, unique_usernames):
    model = _load_model()
    if model is None:
        return {
            "status": "MODEL_NOT_TRAINED",
            "prediction": "UNAVAILABLE",
            "confidence": None
        }

    features = [[
        int(failed_attempts),
        int(attempts_last_minute),
        int(unique_usernames)
    ]]
    prediction = int(model.predict(features)[0])
    probabilities = model.predict_proba(features)[0]
    confidence = float(max(probabilities))

    return {
        "status": "READY",
        "prediction": "SUSPICIOUS" if prediction == 1 else "NORMAL",
        "confidence": round(confidence, 3)
    }
