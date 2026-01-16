#!/usr/bin/env python3
# pip install pandas scikit-learn skl2onnx onnxruntime onnx joblib

import os
import json
import random
import argparse
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split, GridSearchCV
from sklearn.metrics import classification_report, roc_auc_score
import joblib

from skl2onnx import convert_sklearn
from skl2onnx.common.data_types import FloatTensorType

parser = argparse.ArgumentParser()
parser.add_argument(
    "--csv",
    default="XSS_dataset.csv",
    help="CSV с колонкой payload и label (0 benign, 1 malicious)",
)
parser.add_argument(
    "--out_dir", default="export", help="куда сохранить model.onnx и features.json"
)
parser.add_argument(
    "--no_verify",
    action="store_true",
    help="не пытаться проверять onnxruntime (если нет установленных пакетов)",
)
args = parser.parse_args()

os.makedirs(args.out_dir, exist_ok=True)


def url_encode(s):
    from urllib.parse import quote

    return quote(s)


def hex_escape(s):
    return ''.join(['\\x{:02x}'.format(ord(c)) for c in s])


def unicode_escape(s):
    return ''.join(['\\u{:04x}'.format(ord(c)) for c in s])


def insert_comments(s):
    return s.replace("<script", "<scr<!-- -->ipt")


def random_case_mix(s):
    return ''.join([c.upper() if random.random() < 0.5 else c.lower() for c in s])


def obfuscations(s):
    funcs = [url_encode, hex_escape, unicode_escape, insert_comments, random_case_mix]
    out = set()
    out.add(s)
    for f in funcs:
        try:
            out.add(f(s))
        except Exception:
            pass
    return list(out)


def lexical_features(s):
    if s is None:
        s = ""
    s = str(s)
    ls = s.lower()
    features = {}
    features["len"] = len(s)
    features["count_lt"] = s.count("<")
    features["count_gt"] = s.count(">")
    features["count_script"] = ls.count("script")
    features["count_on_"] = sum(
        1
        for token in [
            "onclick",
            "onerror",
            "onload",
            "onmouseover",
            "onfocus",
            "onblur",
        ]
        if token in ls
    )
    features["count_js_protocol"] = ls.count("javascript:")
    features["count_eval"] = ls.count("eval(")
    features["count_settimeout_str"] = (
        (("setTimeout(" in s) and ("'" in s or '"' in s)) and 1 or 0
    )
    features["count_special_chars"] = sum(
        1 for c in s if c in ['<', '>', '"', "'", ';', '/', '\\']
    )
    features["count_eq"] = s.count("=")
    features["count_percent"] = s.count("%")
    return features


df = pd.read_csv(args.csv)
if 'payload' not in df.columns or 'label' not in df.columns:
    raise SystemExit("CSV должен содержать колонки 'payload' и 'label'")

augmented_rows = []
for _, row in df.iterrows():
    p = row['payload']
    lbl = int(row['label'])
    augmented_rows.append((p, lbl))
    if lbl == 1:
        for ob in obfuscations(p):
            if ob != p:
                augmented_rows.append((ob, 1))

safe_extras = [
    ("Hello world", 0),
    ("<div>Just content</div>", 0),
    ("<p>User input: John Doe</p>", 0),
    ("https://example.com?q=1", 0),
]
augmented_rows.extend(safe_extras)

df2 = (
    pd.DataFrame(augmented_rows, columns=['payload', 'label'])
    .drop_duplicates()
    .reset_index(drop=True)
)
print("After augmentation: ", df2['label'].value_counts())

feat_list = []
for s in df2['payload'].astype(str):
    feat_list.append(lexical_features(s))
X = pd.DataFrame(feat_list)
y = df2['label'].astype(int)

feature_names = list(X.columns)
print("Feature names:", feature_names)

X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, stratify=y, random_state=42
)

rf = RandomForestClassifier(n_estimators=200, random_state=42, n_jobs=-1)
param_grid = {
    "n_estimators": [100, 200],
    "max_depth": [None, 10, 20],
    "min_samples_split": [2, 5],
}
g = GridSearchCV(rf, param_grid, cv=3, scoring='f1', n_jobs=-1)
g.fit(X_train, y_train)
best = g.best_estimator_
print("Best params:", g.best_params_)

y_pred = best.predict(X_test)
print(classification_report(y_test, y_pred))
try:
    auc = roc_auc_score(y_test, best.predict_proba(X_test)[:, 1])
    print("ROC AUC:", auc)
except Exception as e:
    print("No proba/AUC:", e)

initial_type = [('float_input', FloatTensorType([None, len(feature_names)]))]

options = {id(best): {'zipmap': False}}

onnx_model = convert_sklearn(
    best, initial_types=initial_type, options=options, target_opset=13
)
onnx_path = os.path.join(args.out_dir, "model.onnx")
with open(onnx_path, "wb") as f:
    f.write(onnx_model.SerializeToString())
print("Saved ONNX:", onnx_path)

meta = {"feature_names": feature_names, "threshold_default": 0.5}
with open(os.path.join(args.out_dir, "features.json"), "w", encoding="utf8") as f:
    json.dump(meta, f, indent=2)
print("Saved features.json")

joblib.dump(best, os.path.join(args.out_dir, "rf_model.joblib"))
print("Saved joblib model for offline use")

# если onnxruntime установлен, выполнится
if not args.no_verify:
    try:
        import onnxruntime as ort

        print("onnxruntime version:", ort.__version__)
        sess = ort.InferenceSession(onnx_path)
        input_name = sess.get_inputs()[0].name
        Xs = X_test.iloc[:3].astype(np.float32).values
        res = sess.run(None, {input_name: Xs})
        print("ONNX outputs (types & shapes):")
        for i, o in enumerate(res):
            try:
                print(f" output[{i}] type={type(o)}, shape={np.shape(o)}")
            except Exception:
                print(f" output[{i}] type={type(o)} (unable to shape)")
        print("Quick ONNX inference sample result:", res)
    except Exception as e:
        print("onnxruntime verification skipped (error):", e)
