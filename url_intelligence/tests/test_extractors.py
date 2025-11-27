import pytest
from app.services import extractors

def test_calculate_entropy():
    assert extractors.calculate_entropy("aaaaa") == 0.0
    assert extractors.calculate_entropy("abcde") > 2.0
    assert extractors.calculate_entropy("") == 0.0

def test_is_ip_address():
    assert extractors.is_ip_address("192.168.1.1") == True
    assert extractors.is_ip_address("127.0.0.1") == True
    assert extractors.is_ip_address("google.com") == False
    assert extractors.is_ip_address("256.256.256.256") == False

def test_extract_suspicious_keywords():
    url = "http://paypal-login-secure.com"
    keywords = extractors.extract_suspicious_keywords(url)
    assert "paypal" in keywords
    assert "login" in keywords
    assert "secure" in keywords
    
    url_clean = "http://example.com"
    assert len(extractors.extract_suspicious_keywords(url_clean)) == 0

def test_analyze_length():
    url = "http://example.com/path"
    length_data = extractors.analyze_length(url)
    assert length_data["total_length"] == len(url)
    assert length_data["path_length"] == 5
