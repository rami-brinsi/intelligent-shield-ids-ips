import joblib
import pandas as pd
import numpy as np
from pathlib import Path

MODEL_DIR = (Path(__file__).resolve().parent / "ids_multiclass_model")
DATA_DIR = (Path(__file__).resolve().parent / "lab_data")
THRESHOLD = 0.96

model = joblib.load(MODEL_DIR / "ids_model_xgb.pkl")
encoder = joblib.load(MODEL_DIR / "label_encoder.pkl")
features = list(joblib.load(MODEL_DIR / "feature_names.pkl"))

frames = []

for file in sorted(DATA_DIR.glob("dos_*.csv")):
    try:
        df = pd.read_csv(file)
        if df.empty or "label" not in df.columns:
            print(f"[IGNORÉ] {file.name}: fichier vide ou label absent")
            continue

        missing = [f for f in features if f not in df.columns]
        if missing:
            print(f"[ERREUR] {file.name}: features manquantes : {missing[:5]}")
            continue

        frames.append(df)
        print(f"[OK] {file.name}: {len(df)} lignes")

    except Exception as e:
        print(f"[IGNORÉ] {file.name}: {e}")

if not frames:
    raise SystemExit("Aucun fichier exploitable.")

data = pd.concat(frames, ignore_index=True)
data["label"] = data["label"].astype(str).str.strip()

X = data[features].apply(pd.to_numeric, errors="coerce")
X = X.replace([np.inf, -np.inf], np.nan).fillna(0)

actual = data["label"].to_numpy()
valid = np.isin(actual, encoder.classes_)

X = X.loc[valid]
actual = actual[valid]

probabilities = model.predict_proba(X)
model_codes = np.asarray(model.classes_, dtype=int)

best_positions = np.argmax(probabilities, axis=1)
predicted_codes = model_codes[best_positions]
predicted = encoder.inverse_transform(predicted_codes)

confidence = np.max(probabilities, axis=1)
alerts = (predicted != "Normal") & (confidence >= THRESHOLD)

attacks = actual != "Normal"
tp = int(np.sum(attacks & alerts))
fn = int(np.sum(attacks & ~alerts))
total = tp + fn

print("\n========== RÉSULTATS DÉTECTION ==========")
print("Flux d'attaque évalués :", total)
print("Attaques détectées (TP) :", tp)
print("Attaques non détectées (FN) :", fn)

if total:
    print("Taux de détection :",
          round(tp / total * 100, 2), "%")

print("\nÉtiquettes prédites :")
print(pd.Series(predicted).value_counts())
