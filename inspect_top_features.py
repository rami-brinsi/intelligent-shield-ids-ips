import joblib
import pandas as pd
import numpy as np
from pathlib import Path

model = joblib.load((Path(__file__).resolve().parent / "ids_multiclass_model" / "ids_model_xgb.pkl"))
features = list(joblib.load(
    (Path(__file__).resolve().parent / "ids_multiclass_model" / "feature_names.pkl")
))

importance = pd.Series(
    model.feature_importances_,
    index=features
).sort_values(ascending=False)

top_features = importance.head(15).index.tolist()

def load_group(pattern):
    frames = []

    for path in sorted((Path(__file__).resolve().parent / "lab_data").glob(pattern)):
        try:
            df = pd.read_csv(path)
            if not df.empty:
                frames.append(df)
        except Exception:
            pass

    return pd.concat(frames, ignore_index=True)

normal = load_group("normal_*.csv")
dos = load_group("dos_*.csv")

for name, df in [("NORMAL", normal), ("DOS/DDOS", dos)]:
    print(f"\n========== {name} ==========")

    for feature in top_features:
        values = pd.to_numeric(df[feature], errors="coerce")

        print(
            f"{feature:25s} "
            f"moyenne={values.mean():12.3f} "
            f"min={values.min():12.3f} "
            f"max={values.max():12.3f}"
        )

print("\n========== IMPORTANCE ==========")
print(importance.head(15).to_string())
