from pydantic import BaseModel, ConfigDict, Field

#: Longest duration of one request, from its sending to the last byte of the response.
#: ``request_timeout_seconds`` only counts the time without receiving data.
REQUEST_DURATION_SECONDS = 30


class ScanLimits(BaseModel):
    model_config = ConfigDict(frozen=True)

    requests_per_second: float = Field(default=2.0, gt=0, le=10)
    max_concurrent_requests: int = Field(default=2, ge=1, le=5)
    max_pages: int = Field(default=25, ge=1, le=100)
    max_depth: int = Field(default=2, ge=0, le=3)
    request_timeout_seconds: float = Field(default=10.0, gt=0, le=30)
    scan_duration_seconds: int = Field(default=300, gt=0, le=900)
    max_response_bytes: int = Field(default=2 * 1024 * 1024, gt=0, le=5 * 1024 * 1024)
