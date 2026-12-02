from transformers import pipeline

class ThreatIntentClassifier:
    def __init__(self):
        # Explicit zero-shot pipeline
        self.classifier = pipeline("zero-shot-classification", model="valhalla/distilbart-mnli-12-3")
        self.labels = [
    "credential theft or password reset request",
    "fraudulent wire transfer or urgent invoice request",
    "threatening extortion or blackmail",
    "marketing promotion or newsletter",
    "routine business communication"
]

    def detect_intent(self, text: str) -> dict:
        # Fallback if body text is empty
        sample = text[:1000].strip() if text and text.strip() else "Promotional hackathon announcement"
        
        result = self.classifier(
            sample, 
            candidate_labels=self.labels,
            hypothesis_template="This email is {}."
        )
        
        return {
            "top_intent": result["labels"][0],
            "confidence": round(float(result["scores"][0]), 4),
            "all_scores": {label: round(float(score), 4) for label, score in zip(result["labels"], result["scores"])}
        }