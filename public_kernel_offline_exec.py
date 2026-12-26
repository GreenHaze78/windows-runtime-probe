"""Public disposable build child, no outbound or Unix-domain socket syscalls.
Fail before exec on missing kernel filter. Clear inherited environment in shell.
"""
import ctypes as C,os,sys,socket
s=C.CDLL('libseccomp.so.2');P=C.c_void_p
s.seccomp_init.argtypes=[C.c_uint32];s.seccomp_init.restype=P
s.seccomp_syscall_resolve_name.argtypes=[C.c_char_p];s.seccomp_syscall_resolve_name.restype=C.c_int
s.seccomp_rule_add.argtypes=[P,C.c_uint32,C.c_int,C.c_uint];s.seccomp_rule_add.restype=C.c_int
s.seccomp_load.argtypes=[P];s.seccomp_load.restype=C.c_int
s.seccomp_release.argtypes=[P]
p=s.seccomp_init(0x7fff0000)
if not p:raise RuntimeError('seccomp unavailable')
try:
 for n in ('socket','socketpair','connect','bind','listen','accept','accept4','sendto','sendmsg','sendmmsg','recvfrom','recvmsg','recvmmsg','io_uring_setup','io_uring_enter','io_uring_register'):
  nr=s.seccomp_syscall_resolve_name(n.encode())
  if nr<0 or s.seccomp_rule_add(p,0x00050000|1,nr,0)!=0:raise RuntimeError('Filter refused')
 if s.seccomp_load(p)!=0:raise RuntimeError('Kernel filter failed')
finally:s.seccomp_release(p)
for family in (socket.AF_INET,socket.AF_INET6,socket.AF_UNIX):
 try:x=socket.socket(family)
 except PermissionError:pass
 else:x.close();raise RuntimeError('Kernel network block absent')
if len(sys.argv)<2 or not os.path.isabs(sys.argv[1]):raise ValueError('Explicit absolute executable required')
print('PUBLIC_KERNEL_PREEXEC_NETWORK_DENIAL',flush=True)
os.execve(sys.argv[1],sys.argv[1:],os.environ)
