import sys
from pathlib import Path

# Add project root to sys.path
project_root = Path(__file__).resolve().parent.parent
if str(project_root) not in sys.path:
    sys.path.insert(0, str(project_root))

from backend.config import validate_config
from backend.azure_scanner import get_resources

validate_config()

resources = get_resources()

print("\nAzure resources:\n")

for resource in resources:
    print(
        f"{resource['name']} | "
        f"{resource['type']} | "
        f"{resource['location']}"
    )