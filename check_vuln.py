#!/usr/bin/env python3
"""
Detection-only PoC for the Odoo IoT Box unauthenticated RCE (iot_drivers).

Checks whether the unauthenticated endpoints are reachable and accept requests.
Does NOT deploy a payload or modify the target.

Usage:
    python3 check_vuln.py http://TARGET:8069
"""

import json
import sys
import urllib.error
import urllib.request


def rpc(url: str, params: dict, timeout: int = 15) -> tuple[int, str]:
    data = json.dumps({
        "jsonrpc": "2.0",
        "method": "call",
        "params": params,
        "id": 1,
    }).encode()

    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json"},
    )

    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode(errors="replace")
            return resp.status, body
    except urllib.error.HTTPError as e:
        body = e.read().decode(errors="replace") if e.fp else ""
        return e.code, body
    except Exception as e:
        return 0, str(e)


def main() -> None:
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} http://TARGET:8069")
        sys.exit(1)

    base = sys.argv[1].rstrip("/")
    print(f"[*] Target: {base}")

    # 1. Basic connectivity / module presence
    print("[*] Checking /iot_drivers/ping ...")
    try:
        req = urllib.request.Request(f"{base}/iot_drivers/ping")
        with urllib.request.urlopen(req, timeout=10) as resp:
            body = resp.read().decode(errors="replace")
            print(f"    Status: {resp.status}")
            print(f"    Body:   {body[:200]}")
            if resp.status == 200 and "status" in body.lower():
                print("[+] /iot_drivers/ping is reachable (iot_drivers likely loaded)")
            else:
                print("[-] Unexpected response from /iot_drivers/ping")
    except Exception as e:
        print(f"[-] /iot_drivers/ping failed: {e}")

    # 2. Test connect_to_server (unauthenticated)
    print("\n[*] Testing unauthenticated /iot_drivers/connect_to_server ...")
    status, body = rpc(
        f"{base}/iot_drivers/connect_to_server",
        {"token": "http://127.0.0.1:1?token=test&db_uuid=x&enterprise_code=y&db_name=z"},
    )
    print(f"    Status: {status}")
    print(f"    Body:   {body[:300]}")

    vulnerable = False
    if status == 200 and ("success" in body.lower() or "failure" in body.lower() or "status" in body.lower()):
        print("[+] Endpoint accepted unauthenticated request")
        vulnerable = True
    elif status == 404:
        print("[-] Endpoint not found (module may not be loaded or routes not registered)")
    else:
        print(f"[-] Unexpected status {status}")

    # 3. Test enable_custom_handlers (unauthenticated)
    print("\n[*] Testing unauthenticated /iot_drivers/enable_custom_handlers ...")
    status, body = rpc(
        f"{base}/iot_drivers/enable_custom_handlers",
        {"enable": False},  # safe value, just testing reachability
    )
    print(f"    Status: {status}")
    print(f"    Body:   {body[:300]}")

    if status == 200 and ("success" in body.lower() or "status" in body.lower()):
        print("[+] Endpoint accepted unauthenticated request")
        vulnerable = True
    elif status == 404:
        print("[-] Endpoint not found")
    else:
        print(f"[-] Unexpected status {status}")

    print("\n" + "=" * 60)
    if vulnerable:
        print("[!] Target appears VULNERABLE")
        print("    Unauthenticated access to iot_drivers management endpoints confirmed.")
        print("    Full exploitation requires an attacker-controlled ZIP server + restart.")
    else:
        print("[-] Target does not appear vulnerable (or module not loaded / not reachable)")
    print("=" * 60)


if __name__ == "__main__":
    main()
