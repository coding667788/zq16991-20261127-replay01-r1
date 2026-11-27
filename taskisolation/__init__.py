"""taskisolation: finite-state object-isolation guard verification and repair."""

from .api import check_document, check_file, repair_document, repair_file
from .errors import InputError, ReplayError, TaskIsolationError
from .model import Model, load_model
from .repair import repair_model
from .verify import verify_model

__version__ = "1.0.0"

__all__ = [
    "check_document",
    "check_file",
    "repair_document",
    "repair_file",
    "InputError",
    "ReplayError",
    "TaskIsolationError",
    "Model",
    "load_model",
    "repair_model",
    "verify_model",
    "__version__",
]
