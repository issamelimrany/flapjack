# URL Intelligence Extractor

A cybersecurity-oriented URL analysis tool built with FastAPI.

## Features

- URL Structure Analysis
- Entropy Calculation (DGA detection)
- Suspicious Keyword Detection
- IP Address Detection
- Length Analysis

## Usage

1. Install dependencies:
   ```bash
   poetry install
   ```

2. Run the server:
   ```bash
   poetry run uvicorn app.main:app --reload
   ```

3. Analyze a URL:
   ```bash
   curl -X POST "http://localhost:8000/analyze" -H "Content-Type: application/json" -d '{"url": "http://example.com"}'
   ```

## Documentation

See `docs/` for detailed architecture and design documentation.
