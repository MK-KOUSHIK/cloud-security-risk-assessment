import sys
from pathlib import Path

# Add project root to sys.path
project_root = Path(__file__).resolve().parent.parent
if str(project_root) not in sys.path:
    sys.path.insert(0, str(project_root))

from backend.storage_scanner import get_storage_security_config

config = get_storage_security_config()

print("\nStorage security configuration:\n")

for key, value in config.items():
    print(f"{key}: {value}")