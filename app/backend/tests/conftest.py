import sys
from pathlib import Path

# Allows `import app` regardless of the directory pytest is launched from.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
