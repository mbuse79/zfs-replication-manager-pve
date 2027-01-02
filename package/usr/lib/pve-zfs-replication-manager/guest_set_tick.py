"""Fixed systemd entry point for the local guest-set scheduler."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))

from guest_sets import GuestSets
from guest_set_schedule import tick

if __name__ == '__main__':
    print('RC5 preview: guest-set execution disabled; no write authority')
