import sys
sys.dont_write_bytecode = True
from pathlib import Path
import runpy
root=Path(__file__).resolve().parent
sys.path.insert(0,str(root))
runpy.run_path(str(root/'zrm.py'),run_name='__main__')
