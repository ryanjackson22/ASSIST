class AssistError(Exception):
    """Base exception for the ASSIST pipeline."""


class ToolExecutionError(AssistError):
    """Raised when a tool call fails during dispatch."""

    def __init__(self, tool_name: str, cause: Exception | None):
        self.tool_name = tool_name
        self.cause = cause
        super().__init__(f"{tool_name} failed: {cause}")


class AlertIngestionError(AssistError):
    """Raised when the monitor fails to read or parse alert data from a file."""

    def __init__(self, filepath: str, cause: Exception):
        self.filepath = filepath
        self.cause = cause
        super().__init__(f"Failed to ingest alerts from {filepath}: {cause}")


class UnknownToolError(ToolExecutionError):
    """Raised when dispatch receives a tool name it does not recognise."""

    def __init__(self, tool_name: str):
        super().__init__(tool_name, cause=None)
        self.message = f"Unknown tool: {tool_name}"

    def __str__(self):
        return self.message
