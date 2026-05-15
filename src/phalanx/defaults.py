from __future__ import annotations

DEFAULT_CONFIG_YAML = """request_templates:
  lab_preview:
    url: "https://target.example/preview"
    method: POST
    body: "article_url=SSRF"
    injection_type: "form"
    injection_placeholder: "SSRF"
    headers:
      Cookie: "session=replace-with-authorized-lab-cookie"

modules:
  - name: port_scan
    enabled: true
    options:
      hosts: ["127.0.0.1"]
      ports: "80,443,8080,3000,8000,3306"
  - name: file_read
    enabled: true
    options:
      paths:
        - "/.env"
        - "/routes/web.php"
        - "/config/database.php"
        - "/admin/"
        - "/gestion/"
        - "/phpmyadmin/"
  - name: cookie_replay
    enabled: false
    options:
      cookies:
        session: "replace-with-authorized-lab-cookie"
      paths:
        - "/admin/"
        - "/gestion/"
        - "/administration/"
  - name: metadata
    enabled: false

allowed_target_hosts:
  - "target.example"
concurrency: 8
timeout: 15.0
use_redirect_server: true
redirect_server_port: 0
redirect_public_base: null
use_ngrok: false
ngrok_auth_token: null
"""
