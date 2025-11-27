from app.models.schemas import UrlFeatures, AnalysisResult, ContentFeatures
from app.services import extractors, content_inspector

async def analyze_url(url: str, scan_content: bool = False) -> AnalysisResult:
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
    
    # Content Analysis
    content_features = None
    if scan_content:
        inspector = content_inspector.ContentInspector()
        html = await inspector.fetch_content(url)
        if html:
            data = inspector.analyze_html(html, url)
            content_features = ContentFeatures(
                title=data['title'],
                has_login_form=data['has_login_form'],
                external_form_actions=data['external_form_actions'],
                external_scripts=data['external_scripts']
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
        
    # Content-based scoring
    if content_features:
        if content_features.has_login_form:
            score += 20.0
        if content_features.external_form_actions:
            score += 30.0
        if content_features.external_scripts:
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
        content_features=content_features,
        risk_score=score,
        verdict=verdict
    )
