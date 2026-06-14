from fastapi import FastAPI, UploadFile, File, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from dotenv import load_dotenv
from parser.email_parser import parse_email
from parser.url_extractor import extract_urls
import os

load_dotenv()

app = FastAPI(
    title="PhishGuard API",
    description="Phishing Email Analyzer",
    version="1.0.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173"],  # React dev server
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.get("/")
def root():
    return {"status": "PhishGuard API is running"}


@app.post("/analyze")
async def analyze_email(file: UploadFile = File(...)):

    # Validate file type
    if not file.filename.endswith(".eml"):
        raise HTTPException(
            status_code=400,
            detail="Only .eml files are supported"
        )

    # Read file bytes
    file_bytes = await file.read()

    if len(file_bytes) == 0:
        raise HTTPException(
            status_code=400,
            detail="Uploaded file is empty"
        )

    # Parse email
    parsed = parse_email(file_bytes)

    # Extract URLs from body
    urls = extract_urls(
        parsed.get("body_text", ""),
        parsed.get("html_body", "")
    )

    # Calculate phishing score
    score = calculate_score(parsed["header_flags"], urls)

    return {
        "filename": file.filename,
        "headers": parsed["headers"],
        "body_preview": parsed["body_text"][:500],
        "attachments": parsed["attachments"],
        "header_flags": parsed["header_flags"],
        "urls": urls,
        "score": score
    }


def calculate_score(header_flags: list, urls: list) -> dict:
    score = 0
    reasons = []

    # Score from header flags
    for flag in header_flags:
        if flag["severity"] == "HIGH":
            score += 30
            reasons.append(f"🔴 {flag['detail']}")
        elif flag["severity"] == "MEDIUM":
            score += 15
            reasons.append(f"🟡 {flag['detail']}")

    # Score from URLs
    high_risk_urls = [u for u in urls if u["risk"] == "HIGH"]
    medium_risk_urls = [u for u in urls if u["risk"] == "MEDIUM"]

    score += len(high_risk_urls) * 20
    score += len(medium_risk_urls) * 10

    if high_risk_urls:
        reasons.append(f"🔴 {len(high_risk_urls)} high-risk URL(s) detected")
    if medium_risk_urls:
        reasons.append(f"🟡 {len(medium_risk_urls)} medium-risk URL(s) detected")

    # Cap at 100
    score = min(score, 100)

    # Verdict
    if score >= 70:
        verdict = "PHISHING"
        color = "red"
    elif score >= 40:
        verdict = "SUSPICIOUS"
        color = "orange"
    else:
        verdict = "LIKELY SAFE"
        color = "green"

    return {
        "score": score,
        "verdict": verdict,
        "color": color,
        "reasons": reasons
    }