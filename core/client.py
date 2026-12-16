# Salesforce-Map/core/client.py
# Author: Subhash Paudel
import json
import urllib.parse
import urllib3
from curl_cffi import requests

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

class AuraClient:
    def __init__(self, url, context, token, cookie, proxy=None):
        self.url = url
        self.context = context
        self.token = token
        self.cookie = cookie
        self.proxy = proxy
        
        self.session = requests.Session(impersonate="firefox", verify=False, http_version="v1")
        
        parsed_url = urllib.parse.urlparse(url)
        self.origin = f"{parsed_url.scheme}://{parsed_url.netloc}"
        
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0',
            'Accept': '*/*',
            'Content-Type': 'application/x-www-form-urlencoded;charset=UTF-8',
            'Origin': self.origin,
            'Referer': f"{self.origin}/portal/s/",
        })
        if self.cookie:
            self.session.headers['Cookie'] = self.cookie

    def detect_waf(self):
        try:
            r = self.session.get(self.origin, allow_redirects=True)
            server = r.headers.get('Server', 'Unknown')
            cf_ray = r.headers.get('Cf-Ray')
            
            waf_info = {"name": "None Detected", "status": "No WAF"}
            if cf_ray:
                waf_info = {"name": "Cloudflare", "status": "Active (CF-Ray Present)"}
            elif "Akamai" in server:
                waf_info = {"name": "Akamai", "status": "Active"}
            elif "AWS" in server or "CloudFront" in r.headers.get('Via', ''):
                waf_info = {"name": "AWS CloudFront", "status": "Active"}
            elif server != 'Unknown':
                waf_info = {"name": server, "status": "Active"}
                
            return waf_info
        except Exception:
            return {"name": "Unknown", "status": "Detection Failed"}

    def execute_action(self, payload, action_type="ApexAction.execute"):
        body = (
            f"message={json.dumps(payload)}"
            f"&aura.context={urllib.parse.quote(self.context)}"
            f"&aura.token={urllib.parse.quote(self.token)}"
        )
        
        if action_type == "HostConfig.getConfigData":
             endpoint = f"{self.url}?r=3&ui-force-components-controllers-hostConfig.HostConfig.getConfigData=1"
        else:
             endpoint = f"{self.url}?r=16&aura.{action_type}=1"
             
        proxies = {"http": self.proxy, "https": self.proxy} if self.proxy else None
        
        try:
            response = self.session.post(endpoint, data=body, proxies=proxies, timeout=30)
            
            if response.status_code == 401:
                return None, "401 Unauthorized (Token Expired)"
            elif response.status_code == 403:
                return None, "403 Forbidden (WAF Block)"
            elif response.status_code != 200:
                return None, f"HTTP {response.status_code}"
                
            if "<!DOCTYPE html>" in response.text or "Just a moment..." in response.text:
                return None, "WAF BLOCKED (HTML Returned)"
                
            data = response.json()
            
            if data.get("actions") and data["actions"][0].get("state") == "ERROR":
                err_msg = json.dumps(data["actions"][0].get("error", []))
                return None, f"Salesforce Error: {err_msg[:100]}"
                
            return data, None
        except Exception as e:
            return None, str(e)
