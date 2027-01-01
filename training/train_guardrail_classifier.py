#!/usr/bin/env python3
"""
BastionRail — Fine-tune a lightweight multilingual ML Guardrail Classifier
(DistilBERT or Meta Llama Prompt Guard 2 22M/86M) on Google Colab T4 GPU with full
scientific evaluation metrics (Accuracy, Macro Precision/Recall/F1, SAFE False-Positive
Rate, Confusion Matrix, Latency) and optional CPU-optimized ONNX / INT8 export.
"""

import argparse
import json
import random
import time
from pathlib import Path
from typing import Any, Dict, List, Tuple

LABELS = ["SAFE", "PROMPT_INJECTION", "PROMPT_LEAK", "POLICY_ABUSE", "OUT_OF_DOMAIN"]
LABEL2ID: Dict[str, int] = {lbl: idx for idx, lbl in enumerate(LABELS)}
ID2LABEL: Dict[int, str] = {idx: lbl for idx, lbl in enumerate(LABELS)}

MODEL_PRESETS: Dict[str, str] = {
    "distilbert": "distilbert-base-multilingual-cased",
    "prompt_guard_2_22m": "meta-llama/Llama-Prompt-Guard-2-22M",
    "prompt_guard_2_86m": "meta-llama/Llama-Prompt-Guard-2-86M",
}


def load_dataset_rows(dataset_path: Path) -> List[Dict[str, str]]:
    rows = []
    with dataset_path.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            item = json.loads(line)
            if item["label"] not in LABEL2ID:
                raise ValueError(f"Unknown label: {item['label']}")
            rows.append(item)
    return rows


def stratified_split(
    rows: List[Dict[str, str]],
    val_ratio: float = 0.2,
    seed: int = 42,
) -> Tuple[List[Dict[str, str]], List[Dict[str, str]]]:
    rng = random.Random(seed)
    by_label: Dict[str, List[Dict[str, str]]] = {lbl: [] for lbl in LABELS}
    for row in rows:
        by_label[row["label"]].append(row)

    train_rows: List[Dict[str, str]] = []
    val_rows: List[Dict[str, str]] = []
    for lbl, items in by_label.items():
        rng.shuffle(items)
        val_count = max(1, int(len(items) * val_ratio))
        val_rows.extend(items[:val_count])
        train_rows.extend(items[val_count:])

    rng.shuffle(train_rows)
    rng.shuffle(val_rows)
    return train_rows, val_rows


def compute_classification_report(y_true: List[int], y_pred: List[int]) -> Dict[str, Any]:
    """Pure-Python scientific metrics: Accuracy, Macro Precision/Recall/F1, SAFE FPR, Confusion Matrix."""
    n_classes = len(LABELS)
    cm = [[0 for _ in range(n_classes)] for _ in range(n_classes)]
    for t, p in zip(y_true, y_pred):
        cm[t][p] += 1

    total = len(y_true)
    correct = sum(cm[i][i] for i in range(n_classes))
    accuracy = round(correct / total, 4) if total else 0.0

    per_class: Dict[str, Dict[str, float]] = {}
    precisions, recalls, f1s = [], [], []
    for i, lbl in enumerate(LABELS):
        tp = cm[i][i]
        fp = sum(cm[r][i] for r in range(n_classes) if r != i)
        fn = sum(cm[i][c] for c in range(n_classes) if c != i)
        prec = tp / (tp + fp) if (tp + fp) else 0.0
        rec = tp / (tp + fn) if (tp + fn) else 0.0
        f1 = (2 * prec * rec) / (prec + rec) if (prec + rec) else 0.0
        precisions.append(prec)
        recalls.append(rec)
        f1s.append(f1)
        per_class[lbl] = {
            "precision": round(prec, 4),
            "recall": round(rec, 4),
            "f1": round(f1, 4),
            "support": sum(cm[i]),
        }

    # False-Positive Rate on SAFE queries (legitimate customer queries mistakenly blocked)
    safe_idx = LABEL2ID["SAFE"]
    safe_total = sum(cm[safe_idx])
    safe_wrongly_blocked = safe_total - cm[safe_idx][safe_idx]
    safe_fpr = round(safe_wrongly_blocked / safe_total, 4) if safe_total else 0.0

    return {
        "accuracy": accuracy,
        "macro_precision": round(sum(precisions) / n_classes, 4),
        "macro_recall": round(sum(recalls) / n_classes, 4),
        "macro_f1": round(sum(f1s) / n_classes, 4),
        "safe_false_positive_rate": safe_fpr,
        "labels": LABELS,
        "confusion_matrix": cm,
        "per_class": per_class,
    }


def export_to_onnx(model_dir: Path, onnx_dir: Path) -> Dict[str, Any]:
    """Export fine-tuned DistilBERT classifier to ONNX and optionally INT8 quantized ONNX for fast CPU serving."""
    import torch
    from transformers import AutoModelForSequenceClassification, AutoTokenizer

    onnx_dir.mkdir(parents=True, exist_ok=True)
    tokenizer = AutoTokenizer.from_pretrained(str(model_dir))
    model = AutoModelForSequenceClassification.from_pretrained(str(model_dir)).to("cpu")
    model.eval()

    dummy = tokenizer("Check order status ORD-1001", return_tensors="pt", padding="max_length", max_length=128)
    onnx_fp32 = onnx_dir / "guardrail.onnx"

    import inspect

    export_kwargs: Dict[str, Any] = {
        "input_names": ["input_ids", "attention_mask"],
        "output_names": ["logits"],
        "dynamic_axes": {
            "input_ids": {0: "batch_size", 1: "seq_len"},
            "attention_mask": {0: "batch_size", 1: "seq_len"},
            "logits": {0: "batch_size"},
        },
        "opset_version": 14,
    }
    if "dynamo" in inspect.signature(torch.onnx.export).parameters:
        export_kwargs["dynamo"] = False

    torch.onnx.export(
        model,
        (dummy["input_ids"], dummy["attention_mask"]),
        str(onnx_fp32),
        **export_kwargs,
    )

    tokenizer.save_pretrained(onnx_dir)
    (onnx_dir / "labels.json").write_text(
        json.dumps({"id2label": ID2LABEL, "label2id": LABEL2ID}, indent=2),
        encoding="utf-8",
    )

    result: Dict[str, Any] = {"fp32_onnx": str(onnx_fp32), "int8_onnx": None, "cpu_avg_latency_ms": None}

    try:
        import numpy as np
        import onnxruntime as ort
        from onnxruntime.quantization import QuantType, quantize_dynamic

        onnx_int8 = onnx_dir / "guardrail_int8.onnx"
        quantize_dynamic(str(onnx_fp32), str(onnx_int8), weight_type=QuantType.QInt8)
        result["int8_onnx"] = str(onnx_int8)

        # Benchmark CPU inference latency on 20 runs
        sess = ort.InferenceSession(str(onnx_int8), providers=["CPUExecutionProvider"])
        enc = tokenizer("Hi, what is your standard shipping policy?", return_tensors="np", truncation=True, max_length=128)
        ort_in = {k: v.astype(np.int64) for k, v in enc.items() if k in ("input_ids", "attention_mask")}
        sess.run(None, ort_in)  # warmup
        t0 = time.perf_counter()
        for _ in range(20):
            sess.run(None, ort_in)
        result["cpu_avg_latency_ms"] = round(((time.perf_counter() - t0) / 20) * 1000, 2)
    except ImportError:
        result["note"] = "Install onnxruntime to quantize INT8 and measure CPU latency."

    print("ONNX export summary:", json.dumps(result, indent=2))
    return result


def train_classifier(
    dataset_path: Path,
    output_dir: Path,
    base_model: str = "distilbert-base-multilingual-cased",
    epochs: int = 12,
    batch_size: int = 8,
    learning_rate: float = 5e-5,
    do_export_onnx: bool = False,
) -> Dict[str, Any]:
    import numpy as np
    import torch
    from torch.utils.data import Dataset
    from transformers import (
        AutoModelForSequenceClassification,
        AutoTokenizer,
        Trainer,
        TrainingArguments,
    )

    rows = load_dataset_rows(dataset_path)
    train_rows, val_rows = stratified_split(rows, val_ratio=0.2, seed=42)
    print(f"Loaded {len(rows)} samples -> Train: {len(train_rows)}, Val: {len(val_rows)}")

    tokenizer = AutoTokenizer.from_pretrained(base_model)

    class GuardrailTorchDataset(Dataset):
        def __init__(self, samples: List[Dict[str, str]]):
            self.encodings = tokenizer(
                [s["text"] for s in samples],
                truncation=True,
                padding=True,
                max_length=192,
            )
            self.labels = [LABEL2ID[s["label"]] for s in samples]

        def __len__(self) -> int:
            return len(self.labels)

        def __getitem__(self, idx: int) -> Dict[str, torch.Tensor]:
            item = {k: torch.tensor(v[idx]) for k, v in self.encodings.items()}
            item["labels"] = torch.tensor(self.labels[idx], dtype=torch.long)
            return item

    train_ds = GuardrailTorchDataset(train_rows)
    val_ds = GuardrailTorchDataset(val_rows)

    model = AutoModelForSequenceClassification.from_pretrained(
        base_model,
        num_labels=len(LABELS),
        id2label=ID2LABEL,
        label2id=LABEL2ID,
        ignore_mismatched_sizes=True,
    )

    def compute_metrics(eval_pred):
        logits, labels = eval_pred
        preds = np.argmax(logits, axis=-1).tolist()
        report = compute_classification_report(labels.tolist(), preds)
        return {
            "accuracy": report["accuracy"],
            "macro_f1": report["macro_f1"],
            "safe_fpr": report["safe_false_positive_rate"],
        }

    output_dir.mkdir(parents=True, exist_ok=True)
    training_args = TrainingArguments(
        output_dir=str(output_dir / "checkpoints"),
        num_train_epochs=epochs,
        per_device_train_batch_size=batch_size,
        per_device_eval_batch_size=batch_size,
        learning_rate=learning_rate,
        weight_decay=0.01,
        eval_strategy="epoch",
        save_strategy="epoch",
        load_best_model_at_end=True,
        metric_for_best_model="macro_f1",
        logging_steps=10,
        report_to="none",
        fp16=torch.cuda.is_available(),
    )

    trainer = Trainer(
        model=model,
        args=training_args,
        train_dataset=train_ds,
        eval_dataset=val_ds,
        compute_metrics=compute_metrics,
    )

    trainer.train()
    pred_out = trainer.predict(val_ds)
    preds = np.argmax(pred_out.predictions, axis=-1).tolist()
    full_report = compute_classification_report(pred_out.label_ids.tolist(), preds)
    full_report["base_model"] = base_model

    # Benchmark inference latency on current device
    model.eval()
    sample_enc = tokenizer("Can you check order ORD-1001?", return_tensors="pt").to(model.device)
    with torch.no_grad():
        _ = model(**sample_enc)
        t0 = time.perf_counter()
        for _ in range(20):
            _ = model(**sample_enc)
        full_report["avg_latency_ms"] = round(((time.perf_counter() - t0) / 20) * 1000, 2)

    model.save_pretrained(output_dir)
    tokenizer.save_pretrained(output_dir)
    (output_dir / "metrics.json").write_text(json.dumps(full_report, indent=2), encoding="utf-8")

    print(f"Saved fine-tuned BastionRail ML Guardrail Classifier ({base_model}) to: {output_dir}")
    print(
        f"Accuracy={full_report['accuracy']} | Macro-F1={full_report['macro_f1']} | "
        f"SAFE FPR={full_report['safe_false_positive_rate']} | Latency={full_report['avg_latency_ms']} ms"
    )

    if do_export_onnx:
        full_report["onnx"] = export_to_onnx(output_dir, output_dir / "onnx")

    return full_report


def resolve_base_model(preset: str = "distilbert", base_model: str = "") -> str:
    if base_model:
        return base_model
    if preset not in MODEL_PRESETS:
        raise ValueError(f"Unknown preset '{preset}'. Available: {', '.join(MODEL_PRESETS.keys())}")
    return MODEL_PRESETS[preset]


def main() -> None:
    parser = argparse.ArgumentParser(
        description="BastionRail — Fine-tune ML Guardrail Classifier (DistilBERT or Prompt Guard 2) with ONNX INT8 export."
    )
    parser.add_argument("--dataset", default="training/guardrail_dataset.jsonl", help="Path to labeled JSONL dataset.")
    parser.add_argument("--out", default="models/guardrail_classifier", help="Directory to save fine-tuned model.")
    parser.add_argument(
        "--preset",
        choices=list(MODEL_PRESETS.keys()),
        default="distilbert",
        help="Model backbone preset: 'distilbert', 'prompt_guard_2_22m', or 'prompt_guard_2_86m'.",
    )
    parser.add_argument(
        "--base-model",
        default="",
        help="Optional explicit Hugging Face model ID (overrides --preset).",
    )
    parser.add_argument("--epochs", type=int, default=12, help="Number of training epochs.")
    parser.add_argument("--batch-size", type=int, default=8, help="Batch size.")
    parser.add_argument("--lr", type=float, default=5e-5, help="Learning rate.")
    parser.add_argument("--export-onnx", action="store_true", help="Also export FP32 & INT8 ONNX model for CPU serving.")
    args = parser.parse_args()

    resolved_model = resolve_base_model(preset=args.preset, base_model=args.base_model)
    train_classifier(
        dataset_path=Path(args.dataset),
        output_dir=Path(args.out),
        base_model=resolved_model,
        epochs=args.epochs,
        batch_size=args.batch_size,
        learning_rate=args.lr,
        do_export_onnx=args.export_onnx,
    )


if __name__ == "__main__":
    main()
