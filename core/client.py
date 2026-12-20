# Salesforce-Map/core/client.py
# Author: Subhash Paudel
# Community Edition

import json
import urllib.parse
import urllib3
from curl_cffi import requests
import subprocess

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
        else:
            # Guest mode: explicitly ensure no cookie header is sent
            self.session.headers.pop('Cookie', None)

    def detect_waf(self):
        try:
            result = subprocess.run(
                ["wafw00f", self.origin], 
                capture_output=True, text=True, timeout=30
            )
            output = result.stdout
            if "is behind" in output:
                for line in output.splitlines():
                    if "is behind" in line:
                        return {"name": line.split("is behind")[1].strip().strip("."), "status": "Active"}
            elif "No WAF detected" in output:
                return {"name": "None Detected", "status": "No WAF"}
            return {"name": "Unknown", "status": "Detection Failed"}
        except Exception as e:
            return {"name": "Error", "status": str(e)}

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
                return None, "401 Unauthorized (Token Expired / Guest Blocked)"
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
