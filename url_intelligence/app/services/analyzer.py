from app.models.schemas import UrlFeatures, AnalysisResult
from app.services import extractors

def analyze_url(url: str) -> AnalysisResult:
    # 1. Extract features
    structure = extractors.get_url_structure(url)
    is_ip = extractors.is_ip_address(structure['domain'])
    entropy = extractors.calculate_entropy(structure['fqdn'])
    keywords = extractors.extract_suspicious_keywords(url)
    length_data = extractors.analyze_length(url)
    
    features = UrlFeatures(
        scheme=structure['scheme'],
        netloc=structure['netloc'],
        path=structure['path'],
        query=structure['query'],
        fragment=structure['fragment'],
        domain=structure['domain'],
        subdomain=structure['subdomain'],
        suffix=structure['suffix'],
        is_ip_address=is_ip,
        entropy=entropy,
        length=length_data['total_length'],
        suspicious_keywords=keywords,
        has_suspicious_keywords=len(keywords) > 0
    )
    
    # 2. Calculate Risk Score (Heuristic)
    score = 0.0
    
    # IP address usage is suspicious for public sites (often used in phishing)
    if is_ip:
        score += 30.0
        
    # High entropy in domain (DGA or random subdomains)
    if entropy > 3.8: # Threshold is arbitrary but 3.8 is decent for English text
        score += 20.0
    elif entropy > 3.3:
        score += 10.0
        
    # Suspicious keywords
    if features.has_suspicious_keywords:
        score += len(keywords) * 10.0
        
    # Length
    if features.length > 75:
        score += 10.0
    if features.length > 150:
        score += 10.0
        
    # Cap score
    score = min(score, 100.0)
    
    # 3. Determine Verdict
    if score >= 60:
        verdict = "Malicious"
    elif score >= 30:
        verdict = "Suspicious"
    else:
        verdict = "Safe"
        
    return AnalysisResult(
        url=url,
        features=features,
        risk_score=score,
        verdict=verdict
    )
