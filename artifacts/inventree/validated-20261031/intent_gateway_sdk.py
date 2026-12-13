"""Shared explicit shim for the official InvenTree Python client."""

def stock_post(api, url, data, *, intent):
    return api.post(url, data=data, headers={'X-Intent-Declaration': intent}, timeout=180)
