from fastapi import FastAPI
from app.api import endpoints

app = FastAPI(
    title="URL Intelligence Extractor",
    description="A tool for extracting and analyzing cybersecurity indicators from URLs.",
    version="0.1.0"
)

app.include_router(endpoints.router)

@app.get("/")
async def root():
    return {"message": "URL Intelligence Extractor is running. Send POST requests to /analyze."}
