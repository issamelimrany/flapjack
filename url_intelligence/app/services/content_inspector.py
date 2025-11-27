import httpx
from bs4 import BeautifulSoup
from typing import Dict, List, Optional
from urllib.parse import urljoin, urlparse

class ContentInspector:
    def __init__(self, timeout: int = 5, max_size: int = 1024 * 1024):
        self.timeout = timeout
        self.max_size = max_size # 1MB limit

    async def fetch_content(self, url: str) -> Optional[str]:
        """
        Safely fetches the content of a URL.
        """
        try:
            async with httpx.AsyncClient(follow_redirects=True, timeout=self.timeout) as client:
                response = await client.get(url)
                response.raise_for_status()
                
                # Check size
                if len(response.content) > self.max_size:
                    return None
                    
                return response.text
        except Exception:
            return None

    def analyze_html(self, html: str, base_url: str) -> Dict[str, any]:
        """
        Analyzes HTML content for cybersecurity indicators.
        """
        if not html:
            return {
                "title": None,
                "has_login_form": False,
                "external_form_actions": [],
                "external_scripts": []
            }

        soup = BeautifulSoup(html, 'html.parser')
        
        # 1. Extract Title
        title = soup.title.string.strip() if soup.title else None
        
        # 2. Analyze Forms
        forms = soup.find_all('form')
        has_login_form = False
        external_actions = []
        
        base_domain = urlparse(base_url).netloc
        
        for form in forms:
            # Check for password fields
            if form.find('input', {'type': 'password'}):
                has_login_form = True
            
            # Check action URL
            action = form.get('action')
            if action:
                full_action = urljoin(base_url, action)
                action_domain = urlparse(full_action).netloc
                
                if action_domain and action_domain != base_domain:
                    external_actions.append(full_action)

        # 3. Analyze Scripts
        scripts = soup.find_all('script', src=True)
        external_scripts = []
        
        for script in scripts:
            src = script.get('src')
            if src:
                full_src = urljoin(base_url, src)
                src_domain = urlparse(full_src).netloc
                
                if src_domain and src_domain != base_domain:
                    external_scripts.append(full_src)

        return {
            "title": title,
            "has_login_form": has_login_form,
            "external_form_actions": external_actions,
            "external_scripts": external_scripts
        }
