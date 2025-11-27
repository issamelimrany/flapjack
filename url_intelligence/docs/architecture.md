# Architecture Documentation

## Overview
The URL Intelligence Extractor is a standalone microservice designed to perform static analysis on URLs to identify potential cybersecurity threats. It avoids external API calls to ensure speed, privacy, and reliability.

## Design Decisions

### 1. Framework Selection
- **FastAPI**: Chosen for its high performance, automatic OpenAPI documentation, and native support for asynchronous processing.
- **Pydantic**: Used for robust data validation and schema definition, ensuring type safety across the application.

### 2. Analysis Approach
The tool relies on **Static Analysis** and **Heuristics**:
- **Entropy Analysis**: Shannon entropy is calculated to detect random character sequences often used in Domain Generation Algorithms (DGA).
- **Keyword Matching**: A curated list of suspicious keywords (e.g., "login", "secure", "paypal") is used to detect social engineering attempts.
- **IP Detection**: Checks if the host is a raw IP address, which is a common indicator of malicious infrastructure.
- **Length Analysis**: Extremely long URLs are flagged as they may be attempting to hide the true destination or exploit buffer overflows (though less common in modern browsers, still a signal).

### 3. Scoring System
A simple weighted scoring system is implemented to provide a `risk_score` (0-100) and a `verdict` (Safe, Suspicious, Malicious).
- **IP Address**: +30 (High indicator)
- **High Entropy (>3.8)**: +20 (DGA indicator)
- **Suspicious Keywords**: +10 per keyword (Social engineering indicator)
- **Excessive Length**: +10 (Obfuscation indicator)

### 4. Project Structure
The project follows a modular "Service-Repository" pattern (simplified for this scope):
- `app/api`: Handles HTTP requests and responses.
- `app/services`: Contains the business logic (extractors, analyzer).
- `app/models`: Defines data structures.

## Future Improvements
- **Machine Learning**: Train a classifier on a dataset of benign and malicious URLs to improve detection accuracy beyond simple heuristics.
- **Allowlists**: Implement a local allowlist of top 1M domains to reduce false positives (e.g., `google.com` having high entropy or keywords).
- **Homograph Attack Detection**: Add checks for IDN homograph attacks (e.g., Cyrillic 'a' vs Latin 'a').
