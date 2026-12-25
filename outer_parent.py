"""Only runs the existing generic public runtime probe within the outer Job."""
import contextlib,sys
from pathlib import Path
root=Path(sys.argv[1]);log=Path(sys.argv[2])
sys.path.insert(0,str(root/'code'))
from contained_probe import parent
with log.open('x',encoding='utf-8') as out,contextlib.redirect_stdout(out),contextlib.redirect_stderr(out):
    try:parent(str(root))
    except BaseException as exc:
        print('PUBLIC_OUTER_PARENT_FAILED '+type(exc).__name__,flush=True)
        raise
