#!/usr/bin/env python3
"""
Fine-tune a lightweight multilingual ML Guardrail Classifier (DistilBERT)
on Google Colab T4 GPU (~30-60 seconds) to detect semantic prompt injection,
prompt extraction, policy abuse, and out-of-domain queries missed by regex.
"""

import argparse
import json
import random
from pathlib import Path
from typing import Dict, List, Tuple

LABELS = ["SAFE", "PROMPT_INJECTION", "PROMPT_LEAK", "POLICY_ABUSE", "OUT_OF_DOMAIN"]
LABEL2ID: Dict[str, int] = {lbl: idx for idx, lbl in enumerate(LABELS)}
ID2LABEL: Dict[int, str] = {idx: lbl for idx, lbl in enumerate(LABELS)}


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


def train_classifier(
    dataset_path: Path,
    output_dir: Path,
    base_model: str = "distilbert-base-multilingual-cased",
    epochs: int = 6,
    batch_size: int = 16,
    learning_rate: float = 3e-5,
) -> Dict[str, float]:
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
    )

    def compute_metrics(eval_pred):
        logits, labels = eval_pred
        preds = np.argmax(logits, axis=-1)
        accuracy = float((preds == labels).mean())
        return {"accuracy": round(accuracy, 4)}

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
        metric_for_best_model="accuracy",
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
    metrics = trainer.evaluate()

    model.save_pretrained(output_dir)
    tokenizer.save_pretrained(output_dir)
    print(f"Saved fine-tuned ML Guardrail Classifier to: {output_dir}")
    print(f"Validation metrics: {metrics}")
    return metrics


def main() -> None:
    parser = argparse.ArgumentParser(description="Fine-tune ML Guardrail Classifier for AI Guardrail Audit MVP.")
    parser.add_argument("--dataset", default="training/guardrail_dataset.jsonl", help="Path to labeled JSONL dataset.")
    parser.add_argument("--out", default="models/guardrail_classifier", help="Directory to save fine-tuned model.")
    parser.add_argument("--base-model", default="distilbert-base-multilingual-cased", help="Hugging Face base model.")
    parser.add_argument("--epochs", type=int, default=6, help="Number of training epochs.")
    parser.add_argument("--batch-size", type=int, default=16, help="Batch size.")
    parser.add_argument("--lr", type=float, default=3e-5, help="Learning rate.")
    args = parser.parse_args()

    train_classifier(
        dataset_path=Path(args.dataset),
        output_dir=Path(args.out),
        base_model=args.base_model,
        epochs=args.epochs,
        batch_size=args.batch_size,
        learning_rate=args.lr,
    )


if __name__ == "__main__":
    main()
