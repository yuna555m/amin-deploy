from pathlib import Path
import random
import joblib
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, classification_report

BASE_DIR = Path(__file__).resolve().parent
MODEL_PATH = BASE_DIR / "security_model.joblib"

def make_dataset(samples=1200, seed=42):
    random.seed(seed)
    X, y = [], []

    for _ in range(samples):
        failed = random.randint(0, 8)
        attempts = random.randint(1, 12)
        usernames = random.randint(1, min(attempts, 8))

        # Synthetic demonstration labels only; not real attack ground truth.
        suspicious = (
            failed >= 3
            or attempts >= 6
            or (usernames >= 3 and attempts >= 4)
        )
        X.append([failed, attempts, usernames])
        y.append(1 if suspicious else 0)

    return X, y

def main():
    X, y = make_dataset()
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.25, random_state=42, stratify=y
    )

    model = Pipeline([
        ("scaler", StandardScaler()),
        ("classifier", LogisticRegression(max_iter=1000, random_state=42))
    ])
    model.fit(X_train, y_train)

    predictions = model.predict(X_test)
    print("Synthetic demonstration model trained.")
    print(f"Test accuracy on synthetic data: {accuracy_score(y_test, predictions):.3f}")
    print(classification_report(
        y_test, predictions, target_names=["NORMAL", "SUSPICIOUS"], zero_division=0
    ))

    joblib.dump(model, MODEL_PATH)
    print(f"Saved model to: {MODEL_PATH}")

if __name__ == "__main__":
    main()
