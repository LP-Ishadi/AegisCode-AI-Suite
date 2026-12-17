"""Safe error codes for persistence and retry classification; never provider bodies."""


class AdapterError(RuntimeError):
    def __init__(self, code: str, *, retryable: bool = False):
        super().__init__(code)
        self.code = code
        self.retryable = retryable


class ScanContinuation(RuntimeError):
    """The current lease yielded after durable forward progress."""
