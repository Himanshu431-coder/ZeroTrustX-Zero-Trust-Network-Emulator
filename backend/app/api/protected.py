"""Forward protected requests only after the terminal audit confirms ALLOW."""

from urllib.parse import quote

from fastapi import FastAPI, Request, Response
from starlette.routing import Route

from app.api.enforcement import enforce_request
from app.api.forwarding import UpstreamError, forward_request
from app.api.logs import log_upstream_failure
from app.api.responses import deny_response


def _target(request: Request) -> tuple[str, str]:
    """Split on a literal slash so encoded separators stay in their segment."""
    raw = request.scope.get("raw_path")
    if raw is None:
        return request.path_params["service"], "/" + quote(request.path_params.get("path", ""))
    service, _, tail = raw[1:].partition(b"/")
    return service.decode("ascii"), "/" + tail.decode("ascii")


async def protected_request(request: Request) -> Response:
    runtime = request.app.state.runtime
    service, path = _target(request)
    result = await enforce_request(request, service=service, runtime=runtime)
    if result.response is not None:
        return result.response

    body = await request.body()
    try:
        return await forward_request(
            runtime.upstream_http,
            service=result.upstream,
            path=path,
            query=request.scope.get("query_string", b"").decode("ascii"),
            method=request.method,
            headers=request.headers.raw,
            body=body,
            request_id=result.request_id,
        )
    except UpstreamError as exc:
        # The ALLOW is already recorded. Only the transport failure is logged.
        log_upstream_failure(request_id=result.request_id, reason=exc.reason, status=exc.status)
        return deny_response(status=exc.status, reason=exc.reason, request_id=result.request_id)


def register_protected_routes(application: FastAPI) -> None:
    for pattern in ("/{service}", "/{service}/{path:path}"):
        route = Route(pattern, protected_request, include_in_schema=False)
        # Function endpoints default to GET/HEAD. Let enforcement see every method.
        route.methods = None
        application.router.routes.append(route)
