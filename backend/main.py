from fastapi import FastAPI, UploadFile, File, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from dotenv import load_dotenv
from parser.email_parser import parse_email
from parser.url_extractor import extract_urls
from parser.scoring import calculate_score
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
    score = calculate_score(parsed["header_flags"], urls, parsed["attachments"])

    return {
        "filename": file.filename,
        "headers": parsed["headers"],
        "body_preview": parsed["body_text"][:500],
        "attachments": parsed["attachments"],
        "header_flags": parsed["header_flags"],
        "authentication": parsed["authentication"],
        "urls": urls,
        "score": score
    }
