import pandas as pd
import numpy as np
import joblib
from pathlib import Path

features = list(joblib.load(
    (Path(__file__).resolve().parent / "ids_multiclass_model" / "feature_names.pkl")
))

normal_files = sorted((Path(__file__).resolve().parent / "lab_data").glob("normal_*.csv"))
dos_files = sorted((Path(__file__).resolve().parent / "lab_data").glob("dos_*.csv"))

def load_files(files):
    frames = []
    for f in files:
        try:
            df = pd.read_csv(f)
            if not df.empty and "label" in df.columns:
                frames.append(df)
        except Exception:
            pass
    return pd.concat(frames, ignore_index=True)

normal = load_files(normal_files)
dos = load_files(dos_files)

for name, df in [("NORMAL", normal), ("DOS/DDOS", dos)]:
    print(f"\n========== {name} ==========")
    X = df[features].apply(pd.to_numeric, errors="coerce")

    print("Nombre de flux :", len(X))
    print("Features :", len(features))
    print("Valeurs manquantes :", X.isna().sum().sum())
    print("Features constantes :", (X.nunique() <= 1).sum())
    print("Valeurs infinies :", np.isinf(X.to_numpy()).sum())

    print("\nStatistiques des premières features :")
    print(X.describe().iloc[:, :10].round(3).to_string())

model = joblib.load(
    (Path(__file__).resolve().parent / "ids_multiclass_model" / "ids_model_xgb.pkl")
)

importance = pd.Series(
    model.feature_importances_,
    index=features
).sort_values(ascending=False)

print("\n========== TOP 15 FEATURES IMPORTANTES ==========")
print(importance.head(15).round(5).to_string())
