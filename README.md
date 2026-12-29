# Odoo IoT Box Unauthenticated RCE (iot_drivers)

Unauthenticated remote code execution on Odoo IoT Box deployments via the `iot_drivers` module.

## Summary

The `iot_drivers` module is loaded server-wide on Odoo IoT Box images (`server_wide_modules=iot_drivers,web`, `list_db=False`). All its HTTP/JSON-RPC controllers are registered with `auth='none'` and `save_session=False`.

An unauthenticated attacker on the same network can chain two endpoints to:

1. Point the box at an attacker-controlled server (`/iot_drivers/connect_to_server`)
2. Force it to download and extract a ZIP containing arbitrary `.py` files into the handlers directory (`/iot_drivers/enable_custom_handlers`)
3. Trigger a restart so the files are imported via `importlib.import_module()`

This results in arbitrary Python code execution as the `odoo` user.

## Impact

- Unauthenticated remote code execution as the `odoo` system user
- Persistence across restarts
- Potential further impact via sudo helpers present on the IoT Box image
- No database or user authentication required

## Vendor Response

Odoo assessed this as **out of scope** for their security program. Their position is that the IoT Box is designed to operate on a merchant-controlled trusted local network and that the lack of authentication on the local management interface is intentional.

The technical issue (unauthenticated code execution once the box is reachable on the network) remains.

## Affected

- Odoo 20.0 (and likely earlier versions with the same `iot_drivers` design)
- IoT Box deployments where `iot_drivers` is loaded server-wide and the HTTP interface is reachable

## Detection PoC

The included `check_vuln.py` only tests whether the unauthenticated endpoints are reachable and accept requests. It does **not** deploy a payload.

```bash
python3 check_vuln.py http://TARGET:8069
```

## Full Exploitation Notes

A working chain requires:

1. An attacker-controlled HTTP server that serves a ZIP on `POST /iot/get_handlers`
2. Calls to `/iot_drivers/connect_to_server` and `/iot_drivers/enable_custom_handlers`
3. A restart (automatic via `odoo_restart` on a real IoT Box, or manual in some lab setups)
4. The handler being imported by `iot_handlers/__init__.py`

On non-Raspberry Pi systems the loader skips files when `IS_TEST` is true. On a real IoT Box image this check is false.

## Disclaimer

This repository is for educational and research purposes only. Only test systems you own or have explicit permission to test.
