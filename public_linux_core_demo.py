import sys,socket
if sys.platform!='linux' or sys.version_info[:3]!=(3,14,11) or not sys.flags.isolated or not sys.flags.no_site:raise RuntimeError('Exact isolated Linux CP314 required')
try:s=socket.socket(socket.AF_INET)
except PermissionError:pass
else:s.close();raise RuntimeError('Kernel network denied witness missing')
sys.path.insert(0,sys.argv[1])
from pydantic_core import SchemaValidator,ValidationError,__version__
if __version__!='2.50.5':raise RuntimeError('Exact rebuilt version differs')
v=SchemaValidator({'type':'int','strict':True})
if v.validate_python(42)!=42 or v.validate_json('42')!=42:raise RuntimeError('Strict fixture failed')
try:v.validate_python('42')
except ValidationError:pass
else:raise RuntimeError('Strict type refusal missing')
assert [v.validate_json('42') for _ in range(3)]==[42]*3
print('PUBLIC_LINUX_CORE_STRICT_AND_REPEATABLE')
