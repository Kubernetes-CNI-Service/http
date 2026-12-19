"""Bounded retries for AIR reads; mutation requests are always sent once."""
from requests.adapters import HTTPAdapter
from urllib3.util import Retry


class AirHTTPAdapter(HTTPAdapter):
    def __init__(self):
        super().__init__(max_retries=Retry(total=0))
        self.read_adapter = HTTPAdapter(max_retries=Retry(
            total=2, connect=2, read=2, status=2, other=0,
            allowed_methods=frozenset(('GET', 'HEAD')), backoff_factor=0.5,
            status_forcelist=(429, 502, 503, 504),
            respect_retry_after_header=False, raise_on_status=False))

    def send(self, request, **kwargs):
        if request.method in ('GET', 'HEAD'):
            return self.read_adapter.send(request, **kwargs)
        return super().send(request, **kwargs)

    def close(self):
        self.read_adapter.close()
        super().close()
