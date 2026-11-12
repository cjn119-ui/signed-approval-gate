class GateError(Exception):
    """A refused or invalid request. `code` is stable and machine-readable; the CLI maps it to an exit status."""

    def __init__(self, code: str, message: str, exit_code: int = 2):
        super().__init__(message)
        self.code, self.message, self.exit_code = code, message, exit_code
