from pyngrok import conf, ngrok


def get_public_ip() -> str:
    try:
        # Simple STUN-like query
        import httpx
        r = httpx.get("https://api.ipify.org?format=text", timeout=5)
        return r.text.strip()
    except Exception:
        return ""

def start_ngrok_tunnel(port: int, auth_token: str) -> str:
    conf.get_default().auth_token = auth_token
    tunnel = ngrok.connect(port, "http")
    return tunnel.public_url
