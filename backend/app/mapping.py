"""Resource and action mapping for protected requests."""

_SERVICES = {
    "a": "service-a",
    "b": "service-b",
}

_ACTIONS = {
    "GET": "read",
    "HEAD": "read",
    "POST": "write",
    "PUT": "write",
    "PATCH": "write",
    "DELETE": "write",
}


def map_request(service: str, method: str) -> tuple[str | None, str | None]:
    """Map the service and method independently. Unknown values return None."""
    return _SERVICES.get(service), _ACTIONS.get(method)