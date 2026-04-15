"""
Transport layer — HTTPS POST to the CloudLogic relay.

Mirrors gridplus-sdk `request` (api/rest.ts):

    POST {baseUrl}/{deviceId}
    Content-Type: application/json
    Body: {"data": "<hex-of-outer-frame>"}

    Response: {"status": 200, "message": "<hex-of-response-frame>"}
"""

from __future__ import annotations

from dataclasses import dataclass

import requests

from .constants import DEFAULT_BASE_URL


class TransportError(RuntimeError):
    pass


@dataclass
class CloudTransport:
    device_id: str
    base_url: str = DEFAULT_BASE_URL
    timeout: float = 60.0

    @property
    def url(self) -> str:
        return f"{self.base_url}/{self.device_id}"

    def send(self, frame: bytes) -> bytes:
        # The TS SDK does `JSON.stringify({data: <Buffer>})`, which in Node
        # serializes a Buffer as {"type":"Buffer","data":[...bytes...]}. The
        # relay expects exactly that shape — a hex string is rejected as 400.
        body_payload = {
            "data": {"type": "Buffer", "data": list(frame)},
        }
        try:
            resp = requests.post(
                self.url,
                json=body_payload,
                headers={"Content-Type": "application/json"},
                timeout=self.timeout,
            )
        except requests.RequestException as err:
            raise TransportError(f"HTTP request failed: {err}") from err

        try:
            body = resp.json()
        except ValueError as err:
            raise TransportError(f"Non-JSON response: {resp.text[:200]}") from err

        if not body or "message" not in body:
            raise TransportError(f"Invalid response body: {body}")

        status = body.get("status")
        if status != 200:
            raise TransportError(f"Lattice relay error {status}: {body.get('message')}")

        try:
            return bytes.fromhex(body["message"])
        except (ValueError, TypeError) as err:
            raise TransportError(f"Non-hex message: {str(body['message'])[:80]}") from err
