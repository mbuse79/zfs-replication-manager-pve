import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from integration import main
if __name__=='__main__':
    try:main()
    except Exception as exc:print('STOP: '+str(exc),file=sys.stderr);sys.exit(1)
