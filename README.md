# redirect-check

Test URL parameters for **open-redirect** vulnerabilities. Probes existing query parameters, or appends common redirect parameters (`url`, `next`, `redirect`, `redirect_uri`, `return`, …), with several bypass payloads and checks whether the `Location` header points to an attacker-controlled host.

## Install
```bash
pip install -r requirements.txt
```

## Usage
```bash
python redirect_check.py "https://site.example/go?next=/home"
python redirect_check.py "https://site.example/login"   # appends common params
```

## Example
```
[VULN] 'next' redirects to attacker URL
       payload: //evil-redirect-test.example
       -> 302 Location: //evil-redirect-test.example
```

Payloads target a non-resolving `*.example` test host, so they never reach a real third party.

## Scope & ethics
Authorized targets only. `allow_redirects` is disabled, so the tool inspects the first hop without following it.

MIT licensed.
