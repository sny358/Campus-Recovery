import re
from datetime import datetime

STOPWORDS = {
    "the", "a", "an", "and", "or", "of", "in", "on", "at", "is",
    "was", "with", "for", "to", "my", "i", "it", "this", "that"
}

def tokens(text):
    if not text:
        return set()
    words = re.findall(r"[a-z0-9]+", text.lower())
    return {word for word in words if word not in STOPWORDS and len(word) > 2}

def date_score(lost_date, found_date):
    try:
        lost = datetime.strptime(lost_date, "%Y-%m-%d").date()
        found = datetime.strptime(found_date, "%Y-%m-%d").date()
    except (TypeError, ValueError):
        return 0

    gap = abs((found - lost).days)

    if gap == 0:
        return 20
    if gap <= 1:
        return 18
    if gap <= 3:
        return 14
    if gap <= 7:
        return 9
    if gap <= 14:
        return 4
    return 0

def calculate_match_score(lost, found):
    """
    Returns a 0-100 confidence score.
    Weights:
    - Category: 25
    - Text similarity: 25
    - Color: 10
    - Brand: 10
    - Location: 15
    - Date proximity: 15
    """
    score = 0
    reasons = []

    if lost["category"].lower() == found["category"].lower():
        score += 25
        reasons.append("Same category")

    lost_text = tokens(f"{lost['title']} {lost['description']}")
    found_text = tokens(f"{found['title']} {found['description']}")

    common = lost_text & found_text
    union = lost_text | found_text

    if union:
        text_similarity = len(common) / len(union)
        score += round(text_similarity * 25, 2)
        if common:
            reasons.append(f"Matching keywords: {', '.join(sorted(common))[:80]}")

    lost_color = (lost["color"] or "").strip().lower()
    found_color = (found["color"] or "").strip().lower()

    if lost_color and found_color and lost_color == found_color:
        score += 10
        reasons.append(f"Same color: {lost_color}")

    lost_brand = (lost["brand"] or "").strip().lower()
    found_brand = (found["brand"] or "").strip().lower()

    if lost_brand and found_brand and lost_brand == found_brand:
        score += 10
        reasons.append(f"Same brand: {lost_brand}")

    lost_location = tokens(lost["location"])
    found_location = tokens(found["location"])

    if lost_location & found_location:
        score += 15
        reasons.append("Nearby / same location")

    date_points = date_score(lost["incident_date"], found["incident_date"])
    score += date_points

    if date_points:
        reasons.append("Dates are close")

    return min(round(score, 2), 100), reasons