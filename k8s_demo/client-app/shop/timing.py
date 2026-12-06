"""How long each page took, and how much of that was waiting on SQL."""
import time

from django.db import connection


class TimingMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        t = {"start": time.perf_counter(), "queries": 0, "db": 0.0}
        request.timing = t

        def count(execute, sql, params, many, context):
            s = time.perf_counter()
            try:
                return execute(sql, params, many, context)
            finally:
                t["queries"] += 1
                t["db"] += time.perf_counter() - s

        with connection.execute_wrapper(count):
            return self.get_response(request)


class PageTiming:
    """Read by the page footer, which renders last, so the numbers cover the whole page."""

    def __init__(self, t):
        self.t = t

    @property
    def total_ms(self):
        return round((time.perf_counter() - self.t["start"]) * 1000)

    @property
    def db_ms(self):
        return round(self.t["db"] * 1000)

    @property
    def queries(self):
        return self.t["queries"]


def timing(request):
    t = getattr(request, "timing", None)
    if t is None:
        return {}
    return {"timing": PageTiming(t)}
