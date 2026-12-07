"""Compatibility exports; HTTP gate is not imported by privileged startup."""
import base64
import hmac
from storage_core import settings, backup_database


def valid_gate(header, password):
    expected = 'Basic ' + base64.b64encode(('staging:' + password).encode()).decode()
    return hmac.compare_digest((header or '').encode('utf-8'), expected.encode('ascii'))


