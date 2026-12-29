CONFIRMED_ROLLBACK = "confirmed_rollback"
INDETERMINATE = "indeterminate"


class AuditWriteError(Exception):
    def __init__(self, outcome: str, failure_class: str) -> None:
        self.outcome = outcome
        self.failure_class = failure_class
        super().__init__(f"audit write failed: {outcome} ({failure_class})")