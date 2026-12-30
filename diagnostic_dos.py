import joblib
import pandas as pd
import numpy as np
from pathlib import Path

folder = (Path(__file__).resolve().parent / "lab_data")
model = joblib.load((Path(__file__).resolve().parent / "ids_multiclass_model" / "ids_model_xgb.pkl"))
encoder = joblib.load((Path(__file__).resolve().parent / "ids_multiclass_model" / "label_encoder.pkl"))
features = list(joblib.load((Path(__file__).resolve().parent / "ids_multiclass_model" / "feature_names.pkl")))

frames = []

for path in sorted(folder.glob("dos_*.csv")):
    try:
        df = pd.read_csv(path)
        if not df.empty and "label" in df.columns:
            frames.append(df)
    except Exception:
        print("Fichier ignoré :", path.name)

data = pd.concat(frames, ignore_index=True)

print("\n=== VRAIES ÉTIQUETTES ===")
print(data["label"].value_counts())

X = data[features].apply(pd.to_numeric, errors="coerce")
X = X.replace([np.inf, -np.inf], np.nan).fillna(0)

proba = model.predict_proba(X)
codes = np.asarray(model.classes_, dtype=int)

positions = np.argmax(proba, axis=1)
predicted_codes = codes[positions]
predicted = encoder.inverse_transform(predicted_codes)

print("\n=== PRÉDICTIONS ===")
print(pd.Series(predicted).value_counts())

dos_code = int(encoder.transform(["Dos/DDos"])[0])
dos_position = list(codes).index(dos_code)

print("\n=== PROBABILITÉ DOS/DDOS ===")
print(pd.Series(proba[:, dos_position]).describe())

print("\n=== CONFIANCE MAXIMALE ===")
print(pd.Series(np.max(proba, axis=1)).describe())

print("\n=== EXEMPLES DE PRÉDICTIONS ===")
for i in range(min(10, len(data))):
    print(
        f"Flux {i+1}: "
        f"Réel={data.iloc[i]['label']} | "
        f"Prédit={predicted[i]} | "
        f"Confiance={np.max(proba[i]):.4f} | "
        f"P(Dos/DDos)={proba[i, dos_position]:.4f}"
    )
