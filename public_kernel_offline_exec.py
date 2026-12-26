"""Generic public disposable source build only. Strict no socket access is the
default. For the Rust build alone permit exactly an anonymous local SEQPACKET
pair, for the standard library's process-spawn error/pidfd channel. No
network endpoint can be created, connected, bound, accepted or inherited.
Never use the build mode for private/runtime qualification."""
import ctypes as C,os,sys,socket,stat
s=C.CDLL('libseccomp.so.2');P=C.c_void_p
s.seccomp_init.argtypes=[C.c_uint32];s.seccomp_init.restype=P
s.seccomp_syscall_resolve_name.argtypes=[C.c_char_p];s.seccomp_syscall_resolve_name.restype=C.c_int
s.seccomp_rule_add.argtypes=[P,C.c_uint32,C.c_int,C.c_uint];s.seccomp_rule_add.restype=C.c_int
class CMP(C.Structure):_fields_=[('arg',C.c_uint),('op',C.c_int),('datum_a',C.c_uint64),('datum_b',C.c_uint64)]
s.seccomp_rule_add_array.argtypes=[P,C.c_uint32,C.c_int,C.c_uint,C.POINTER(CMP)];s.seccomp_rule_add_array.restype=C.c_int
s.seccomp_load.argtypes=[P];s.seccomp_load.restype=C.c_int
s.seccomp_release.argtypes=[P]
args=sys.argv[1:];build=False
if args and args[0]=='--public-rust-build-ipc':build=True;args=args[1:]
if not args or not os.path.isabs(args[0]):raise ValueError('Explicit absolute executable required')
# No ambient sockets or external descriptor transfer into a public build.
for fd in (0,1,2):
 if stat.S_ISSOCK(os.fstat(fd).st_mode):raise RuntimeError('Inherited stdio socket refused')
for name in os.listdir('/proc/self/fd'):
 fd=int(name)
 if fd>2:
  try:os.close(fd)
  except OSError:pass
deny=('socket','connect','bind','listen','accept','accept4','sendto','sendmmsg','recvmmsg','io_uring_setup','io_uring_enter','io_uring_register','pidfd_getfd','ptrace','process_vm_readv','process_vm_writev')
if not build:deny+=('socketpair','sendmsg','recvmsg','recvfrom')
p=s.seccomp_init(0x7fff0000)
if not p:raise RuntimeError('seccomp unavailable')
def num(n):
 nr=s.seccomp_syscall_resolve_name(n.encode())
 if nr<0:raise RuntimeError('Unknown syscall '+n)
 return nr
try:
 for n in deny:
  if s.seccomp_rule_add(p,0x00050000|1,num(n),0)!=0:raise RuntimeError('Filter refused '+n)
 if build:
  # SCMP_CMP_NE (1). Reject any family, type/flags or protocol other
  # than the one exact anonymous AF_UNIX|SEQPACKET|CLOEXEC operation.
  for arg,val in ((0,int(socket.AF_UNIX)),(1,int(socket.SOCK_SEQPACKET)|int(socket.SOCK_CLOEXEC)),(2,0)):
   cmp=CMP(arg,1,val,0)
   if s.seccomp_rule_add_array(p,0x00050000|1,num('socketpair'),1,C.byref(cmp))!=0:raise RuntimeError('Pair restriction refused')
  # Rust Socket::read uses libc recv; Linux implements recv with
  # recvfrom(..., NULL, NULL). Require both address arguments NULL.
  # No new or inherited connected external socket exists.
  for arg in (4,5):
   cmp=CMP(arg,1,0,0)
   if s.seccomp_rule_add_array(p,0x00050000|1,num('recvfrom'),1,C.byref(cmp))!=0:raise RuntimeError('Anonymous recv restriction refused')
 if s.seccomp_load(p)!=0:raise RuntimeError('Kernel filter failed')
finally:s.seccomp_release(p)
for family in (socket.AF_INET,socket.AF_INET6,socket.AF_UNIX):
 try:x=socket.socket(family)
 except PermissionError:pass
 else:x.close();raise RuntimeError('Kernel network block absent')
if build:
 for typ in (socket.SOCK_STREAM,socket.SOCK_DGRAM):
  try:x,y=socket.socketpair(socket.AF_UNIX,typ)
  except PermissionError:pass
  else:x.close();y.close();raise RuntimeError('Unexpected pair allowed')
 a,b=socket.socketpair(socket.AF_UNIX,socket.SOCK_SEQPACKET|socket.SOCK_CLOEXEC)
 try:
  os.write(a.fileno(),b'local');assert os.read(b.fileno(),5)==b'local'
  a.sendmsg([b'x']);assert b.recvmsg(1)[0]==b'x'
  os.write(a.fileno(),b'r');assert b.recv(1)==b'r'
  os.write(a.fileno(),b'v')
  try:b.recvfrom(1)
  except PermissionError:pass
  else:raise RuntimeError('Address-returning recvfrom unexpectedly allowed')
  assert b.recv(1)==b'v'
  for f in (lambda:a.bind('/tmp/public-build-never-bind'),lambda:a.connect('/tmp/public-build-never-connect')):
   try:f()
   except PermissionError:pass
   else:raise RuntimeError('Named socket operation allowed')
 finally:a.close();b.close()
 print('PUBLIC_ANONYMOUS_RUST_SPAWN_IPC_ONLY',flush=True)
else:
 try:a,b=socket.socketpair(socket.AF_UNIX,socket.SOCK_SEQPACKET|socket.SOCK_CLOEXEC)
 except PermissionError:pass
 else:a.close();b.close();raise RuntimeError('Strict runtime pair block absent')
print('PUBLIC_KERNEL_PREEXEC_NETWORK_DENIAL',flush=True)
os.execve(args[0],args,os.environ)
