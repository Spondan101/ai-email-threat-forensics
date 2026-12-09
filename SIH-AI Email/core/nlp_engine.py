import os
import re

# Avoid XetHub CAS failures and noisy Windows symlink warnings during HF downloads
os.environ.setdefault("HF_HUB_DISABLE_XET", "1")
os.environ.setdefault("HF_HUB_DISABLE_SYMLINKS_WARNING", "1")

import torch
from transformers import AutoModelForSequenceClassification, AutoTokenizer, pipeline

MODEL_ID = "cybersectony/phishing-email-detection-distilbert_v2.4.1"
STAGE2_MODEL_ID = "MoritzLaurer/deberta-v3-xsmall-zeroshot-v1.1-all-33"

# Label order defined by cybersectony/phishing-email-detection-distilbert_v2.4.1
CLASS_LABELS = (
    "legitimate_email",
    "phishing_url",
    "legitimate_url",
    "phishing_url_alt",
)
PHISHING_CLASS_LABELS = {"phishing_url", "phishing_url_alt"}
BENIGN_CLASS_LABELS = {"legitimate_email", "legitimate_url"}

MALICIOUS_INTENT_LABELS = [
    "credential theft, phishing, or urgent account verification",
    "fraudulent wire transfer, BEC, or urgent invoice payment",
    "impersonation scam or fake government tax refund notice",
    "threatening extortion, blackmail, or malware delivery",
]
BENIGN_INTENT_LABELS = [
    "marketing promotion or newsletter",
    "routine business communication",
]
NEWSLETTER_LABEL = "marketing promotion or newsletter"
NEWSLETTER_OVERRIDE_THRESHOLD = 0.70
NEWSLETTER_BENIGN_MASS_THRESHOLD = 0.60
NEWSLETTER_MIN_TOP_SCORE = 0.42
NEWSLETTER_MAX_MALICIOUS_SCORE = 0.30
_LONG_URL_RE = re.compile(r"https?://[^\s<>\"'\)\]]{80,}", re.I)


class ThreatIntentClassifier:
    model_id: str = MODEL_ID
    stage2_model_id: str = STAGE2_MODEL_ID
    enable_stage2: bool = True
    _stage2_classifier = None

    def __init__(
        self,
        model_id: str = MODEL_ID,
        stage2_model_id: str = STAGE2_MODEL_ID,
        enable_stage2: bool = True,
    ):
        self.model_id = model_id
        self.stage2_model_id = stage2_model_id
        self.enable_stage2 = enable_stage2
        self._stage2_classifier = None

        self.tokenizer = self._load_with_cache_fallback(AutoTokenizer.from_pretrained, model_id)
        self.model = self._load_with_cache_fallback(
            AutoModelForSequenceClassification.from_pretrained, model_id
        )
        self.model.eval()
        self.labels = list(CLASS_LABELS)

    @staticmethod
    def _load_with_cache_fallback(loader, model_id: str):
        """Prefer local Hugging Face cache to skip slow Hub network checks when already cached."""
        try:
            return loader(model_id, local_files_only=True)
        except Exception:
            return loader(model_id)

    def _get_stage2(self):
        """Lazy-load Stage-2 zero-shot refiner only when Stage 1 flags an email."""
        if self._stage2_classifier is None:
            try:
                self._stage2_classifier = pipeline(
                    "zero-shot-classification",
                    model=self.stage2_model_id,
                    model_kwargs={"local_files_only": True},
                )
            except Exception:
                self._stage2_classifier = pipeline(
                    "zero-shot-classification",
                    model=self.stage2_model_id,
                )
        return self._stage2_classifier

    def _prepare_sample(self, text: str, subject: str = "") -> str:
        clean_body = (text or "").strip()
        clean_subj = (subject or "").strip()

        if clean_subj and clean_body and clean_subj not in clean_body[: len(clean_subj) + 30]:
            combined = f"Subject: {clean_subj}\n\n{clean_body}"
        elif clean_body:
            combined = clean_body
        elif clean_subj:
            combined = f"Subject: {clean_subj}"
        else:
            return ""

        # Collapse ultra-long tracking URLs for NLP so UTM/redirect hashes do not crowd out prose
        combined = _LONG_URL_RE.sub(
            lambda m: m.group(0).split("?", 1)[0][:60] + "...",
            combined,
        )

        # Preserve head and tail so long benign padding cannot hide a payload at the end
        if len(combined) > 2000:
            return combined[:1400] + "\n...\n" + combined[-600:]
        return combined

    def _format_probabilities(self, probs: list[float]) -> dict:
        all_scores = {
            label: round(float(prob), 4)
            for label, prob in zip(CLASS_LABELS, probs)
        }
        phishing_prob = float(probs[1] + probs[3])
        legit_prob = float(probs[0] + probs[2])

        if phishing_prob >= legit_prob:
            top_intent = "phishing or social engineering threat"
            confidence = round(phishing_prob, 4)
        else:
            top_intent = "legitimate communication"
            confidence = round(legit_prob, 4)

        return {
            "model": self.model_id,
            "top_intent": top_intent,
            "confidence": confidence,
            "phishing_probability": round(phishing_prob, 4),
            "all_scores": all_scores,
        }

    def _refine_with_stage2(
        self,
        sample: str,
        stage1_result: dict,
        has_spoof_flags: bool | None = None,
    ) -> dict:
        """Refine Stage-1 phishing detections with Stage-2 intent classification."""
        clf2 = self._get_stage2()
        res = clf2(
            sample,
            candidate_labels=MALICIOUS_INTENT_LABELS + BENIGN_INTENT_LABELS,
            hypothesis_template="This email is {}.",
            multi_label=False,
        )
        s2_top_label = res["labels"][0]
        s2_top_score = round(float(res["scores"][0]), 4)
        s2_scores = {
            lbl: round(float(sc), 4)
            for lbl, sc in zip(res["labels"], res["scores"])
        }

        stage2_info = {
            "model": self.stage2_model_id,
            "top_intent": s2_top_label,
            "confidence": s2_top_score,
            "all_scores": s2_scores,
            "downgraded_false_positive": False,
        }

        result = dict(stage1_result)
        result["model"] = f"{self.model_id} + {self.stage2_model_id}"
        result["stage1_scores"] = stage1_result["all_scores"]
        result["stage2"] = stage2_info

        benign_mass = sum(s2_scores.get(lbl, 0.0) for lbl in BENIGN_INTENT_LABELS)
        max_malicious = max(
            (s2_scores.get(lbl, 0.0) for lbl in MALICIOUS_INTENT_LABELS),
            default=0.0,
        )

        # Only downgrade to benign when there are NO heuristic/auth red flags
        # and Stage 2 identifies a promotional newsletter with benign majority.
        if (
            not has_spoof_flags
            and s2_top_label == NEWSLETTER_LABEL
            and (
                s2_top_score >= NEWSLETTER_OVERRIDE_THRESHOLD
                or (
                    s2_top_score >= NEWSLETTER_MIN_TOP_SCORE
                    and benign_mass >= NEWSLETTER_BENIGN_MASS_THRESHOLD
                    and max_malicious < NEWSLETTER_MAX_MALICIOUS_SCORE
                )
            )
        ):
            stage2_info["downgraded_false_positive"] = True
            result["top_intent"] = NEWSLETTER_LABEL
            result["confidence"] = s2_top_score
            result["stage1_scores"] = stage1_result["all_scores"]
            result["all_scores"] = s2_scores
            return result

        # If Stage 2 identified a specific malicious attack category, surface it
        # while retaining Stage 1's phishing confidence for scoring.
        if s2_top_label in MALICIOUS_INTENT_LABELS:
            result["top_intent"] = s2_top_label
            result["confidence"] = max(stage1_result["confidence"], s2_top_score)

        return result

    def detect_intent(
        self,
        text: str,
        subject: str = "",
        has_spoof_flags: bool | None = None,
    ) -> dict:
        sample = self._prepare_sample(text, subject)
        if not sample:
            return {
                "model": self.model_id,
                "top_intent": "insufficient text (empty body/subject)",
                "confidence": 0.0,
                "phishing_probability": 0.0,
                "all_scores": {},
            }

        inputs = self.tokenizer(
            sample,
            return_tensors="pt",
            truncation=True,
            max_length=512,
        )
        with torch.inference_mode():
            logits = self.model(**inputs).logits
            probs = torch.softmax(logits, dim=-1)[0].tolist()

        stage1_result = self._format_probabilities(probs)

        # Stage 1 benign -> fast exit without loading/running Stage 2
        if stage1_result["top_intent"] == "legitimate communication" or not self.enable_stage2:
            return stage1_result

        return self._refine_with_stage2(sample, stage1_result, has_spoof_flags=has_spoof_flags)
