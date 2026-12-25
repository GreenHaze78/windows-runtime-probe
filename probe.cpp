// Generic public offline ASR qualification only; no private data or policy changes.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include "recognizer_abi.h"
#include <psapi.h>
#include <cctype>
#include <userenv.h>
#include <aclapi.h>
#include <sddl.h>
#include <cstdio>
#include <string>
#include <vector>
#include <array>
#include <stdexcept>
#include <iostream>
#include <filesystem>
#include <fstream>
#include <cmath>
#include <memory>
#include <algorithm>
#include <cwctype>
#include <cwchar>
#include <cstring>
namespace fs=std::filesystem;
void ok(bool b,const char* s){if(!b)throw std::runtime_error(std::string(s)+" win32="+std::to_string(GetLastError()));}
void hr(HRESULT h,const char* s){if(FAILED(h)){char a[120];std::snprintf(a,sizeof(a),"%s HRESULT=0x%08lx",s,(unsigned long)h);throw std::runtime_error(a);}}
struct Handle{HANDLE h{};Handle()=default;explicit Handle(HANDLE x):h(x){};~Handle(){close();} Handle(const Handle&)=delete;Handle&operator=(const Handle&)=delete;
 void close(){if(h&&h!=INVALID_HANDLE_VALUE)CloseHandle(h);h=nullptr;} operator HANDLE()const{return h;}};

std::wstring exe_path(){wchar_t b[1024];DWORD n=GetModuleFileNameW(nullptr,b,1024);ok(n>0&&n<1024,"exe path");return {b,n};}
std::wstring win_path(){wchar_t b[1024];UINT n=GetWindowsDirectoryW(b,1024);ok(n>0&&n<1024,"Windows path");return {b,n};}

std::string utf8(const std::wstring& s){
 if(s.size()>900)throw std::runtime_error("bounded transcript refused");
 int n=WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,s.data(),(int)s.size(),nullptr,0,nullptr,nullptr);
 if(n<=0)return "";std::string r(n,0);ok(WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,s.data(),(int)s.size(),r.data(),n,nullptr,nullptr)==n,"UTF8");
 for(char& c:r)if((unsigned char)c<32)c=' ';return r;
}
std::wstring quote(const std::wstring&s){if(s.find(L'"')!=std::wstring::npos)throw std::runtime_error("quote refused");return L"\""+s+L"\"";}
BY_HANDLE_FILE_INFORMATION info(HANDLE h){BY_HANDLE_FILE_INFORMATION x{};ok(GetFileInformationByHandle(h,&x),"file identity");ok(!(x.dwFileAttributes&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT|FILE_ATTRIBUTE_OFFLINE)),"nonordinary file");return x;}
bool same(const BY_HANDLE_FILE_INFORMATION&a,const BY_HANDLE_FILE_INFORMATION&b){return a.dwVolumeSerialNumber==b.dwVolumeSerialNumber&&a.nFileIndexHigh==b.nFileIndexHigh&&a.nFileIndexLow==b.nFileIndexLow&&a.nFileSizeHigh==b.nFileSizeHigh&&a.nFileSizeLow==b.nFileSizeLow;}
std::array<DWORD,5> file_id(const BY_HANDLE_FILE_INFORMATION&a){return {a.dwVolumeSerialNumber,a.nFileIndexHigh,a.nFileIndexLow,a.nFileSizeHigh,a.nFileSizeLow};}
HANDLE read_held(const std::wstring& p){HANDLE h=CreateFileW(p.c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr);ok(h!=INVALID_HANDLE_VALUE,"open exact held input");return h;}
void ensure_native(){USHORT p=0,n=0;ok(IsWow64Process2(GetCurrentProcess(),&p,&n),"process arch");
#if defined(_M_ARM64)
 ok(p==0&&n==IMAGE_FILE_MACHINE_ARM64,"ARM64 native");
#else
 ok(p==0&&n==IMAGE_FILE_MACHINE_AMD64,"x64 native");
#endif
}
void token_check(HANDLE process,PSID expected){
 Handle t;ok(OpenProcessToken(process,TOKEN_QUERY,&t.h),"token open");
 DWORD flag=0,z=0;ok(GetTokenInformation(t,TokenIsAppContainer,&flag,sizeof(flag),&z)&&flag==1,"AppContainer token");
 DWORD size=0;GetTokenInformation(t,TokenCapabilities,nullptr,0,&size);ok(size>0&&size<65536,"caps size");
 std::vector<unsigned char> b(size);ok(GetTokenInformation(t,TokenCapabilities,b.data(),size,&z),"caps");
 ok(reinterpret_cast<TOKEN_GROUPS*>(b.data())->GroupCount==0,"zero capabilities");
 GetTokenInformation(t,TokenAppContainerSid,nullptr,0,&size);ok(size>0&&size<65536,"SID size");b.resize(size);
 ok(GetTokenInformation(t,TokenAppContainerSid,b.data(),size,&z),"SID");
 auto sid=reinterpret_cast<TOKEN_APPCONTAINER_INFORMATION*>(b.data())->TokenAppContainer;
 ok(sid&&(!expected||EqualSid(sid,expected)),"exact AppContainer SID");
}
int connect_result(const sockaddr_in& a){
 SOCKET sk=socket(AF_INET,SOCK_STREAM,IPPROTO_TCP);
 if(sk==INVALID_SOCKET)return WSAGetLastError();
 u_long one=1;if(ioctlsocket(sk,FIONBIO,&one)==SOCKET_ERROR){int e=WSAGetLastError();closesocket(sk);return e;}
 int c=connect(sk,reinterpret_cast<const sockaddr*>(&a),sizeof(a));int e=c==0?0:WSAGetLastError();
 if(e==WSAEWOULDBLOCK||e==WSAEINPROGRESS){
  fd_set w,x;FD_ZERO(&w);FD_ZERO(&x);FD_SET(sk,&w);FD_SET(sk,&x);timeval delay{5,0};
  const int ready=select(0,nullptr,&w,&x,&delay);
  if(ready==0)e=WSAETIMEDOUT;
  else if(ready==SOCKET_ERROR)e=WSAGetLastError();
  else {int z=sizeof(e);if(getsockopt(sk,SOL_SOCKET,SO_ERROR,reinterpret_cast<char*>(&e),&z)==SOCKET_ERROR)e=WSAGetLastError();}
 }
 closesocket(sk);return e;
}
std::wstring parent_network_baseline(){
 WSADATA data{};ok(WSAStartup(MAKEWORD(2,2),&data)==0,"baseline winsock");
 addrinfoW hints{};hints.ai_family=AF_INET;hints.ai_socktype=SOCK_STREAM;hints.ai_protocol=IPPROTO_TCP;
 addrinfoW* infos=nullptr;int r=GetAddrInfoW(L"github.com",L"443",&hints,&infos);
 if(r!=0||!infos){WSACleanup();throw std::runtime_error("generic public baseline resolution refused");}
 auto a=*reinterpret_cast<sockaddr_in*>(infos->ai_addr);FreeAddrInfoW(infos);
 wchar_t address[INET_ADDRSTRLEN];ok(InetNtopW(AF_INET,&a.sin_addr,address,INET_ADDRSTRLEN)!=nullptr,"numeric destination");
 int error=connect_result(a);WSACleanup();if(error!=0)throw std::runtime_error("generic public parent TCP baseline failed "+std::to_string(error));
 std::cout<<"PUBLIC_PARENT_TCP_BASELINE_OK\n";return address;
}
void network_denial(const std::wstring& ip){
 WSADATA data{};ok(WSAStartup(MAKEWORD(2,2),&data)==0,"winsock");
 sockaddr_in a{};a.sin_family=AF_INET;a.sin_port=htons(443);ok(InetPtonW(AF_INET,ip.c_str(),&a.sin_addr)==1,"numeric destination");
 int error=connect_result(a);WSACleanup();
 std::cout<<"PUBLIC_CHILD_TCP_RESULT "<<error<<"\n"<<std::flush;
 if(error!=WSAEACCES)throw std::runtime_error("actual outbound TCP must be denied (WSA="+std::to_string(error)+")");
 std::cout<<"PUBLIC_TCP_DENIED connect=10013\n";
}
std::vector<unsigned char> read_wav(const std::wstring& path){
 Handle h(read_held(path));auto f=info(h);
 ok(f.nFileSizeHigh==0&&f.nFileSizeLow>=6444&&f.nFileSizeLow<=256044,"WAV bound");
 std::vector<unsigned char> b(f.nFileSizeLow);DWORD got=0;ok(ReadFile(h,b.data(),(DWORD)b.size(),&got,nullptr)&&got==b.size(),"exact WAV read");
 auto u16=[&](size_t p){USHORT x;memcpy(&x,b.data()+p,2);return x;};auto u32=[&](size_t p){DWORD x;memcpy(&x,b.data()+p,4);return x;};
 ok(!memcmp(b.data(),"RIFF",4)&&u32(4)==b.size()-8&&!memcmp(b.data()+8,"WAVEfmt ",8)&&u32(16)==16&&u16(20)==1&&u16(22)==1&&u32(24)==16000&&u32(28)==32000&&u16(32)==2&&u16(34)==16&&!memcmp(b.data()+36,"data",4)&&u32(40)==b.size()-44&&b.size()%2==0,"canonical PCM WAV");
 return std::vector<unsigned char>(b.begin()+44,b.end());
}


constexpr DWORD MODEL_BYTES=ASR_MODEL_BYTES;
struct WarmModel {
 HMODULE module{};
 void*ctx=nullptr;
 decltype(&asr_open) open=nullptr;
 decltype(&asr_decode) decode=nullptr;
 decltype(&asr_close) close=nullptr;
 std::vector<unsigned char> bytes;
 ~WarmModel(){if(ctx&&close)close(ctx);if(module)FreeLibrary(module);}
 void init(const std::wstring&path,const std::array<DWORD,5>&expected){
  module=LoadLibraryExW(path.c_str(),nullptr,LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR|LOAD_LIBRARY_SEARCH_SYSTEM32);
  ok(module!=nullptr,"load exact app-local ASR ABI");
  wchar_t actual[1024];DWORD count=GetModuleFileNameW(module,actual,1024);ok(count>0&&count<1024&&CompareStringOrdinal(actual,-1,path.c_str(),-1,TRUE)==CSTR_EQUAL,"ASR DLL selected exact path");
  Handle h(read_held(actual));ok(file_id(info(h))==expected,"actual DLL identity");
  auto version=reinterpret_cast<decltype(&asr_abi_version)>(GetProcAddress(module,"asr_abi_version"));
  open=reinterpret_cast<decltype(open)>(GetProcAddress(module,"asr_open"));
  decode=reinterpret_cast<decltype(decode)>(GetProcAddress(module,"asr_decode"));
  close=reinterpret_cast<decltype(close)>(GetProcAddress(module,"asr_close"));
  ok(version&&open&&decode&&close&&version()==ASR_ABI_VERSION,"exact bounded ASR ABI");
  // Refuse invalid model extent before valid model initialization.
  void*bad=nullptr;ok(open(bytes.data(),(uint32_t)bytes.size()-1,&bad)==1&&bad==nullptr,"invalid model extent denied");
  ok(open(bytes.data(),(uint32_t)bytes.size(),&ctx)==0&&ctx,"native model open");
 }
};
std::string transcript(WarmModel&m,const std::vector<unsigned char>&raw,float&mean){
 std::vector<int16_t> samples(raw.size()/2);memcpy(samples.data(),raw.data(),raw.size());
 std::array<char,ASR_MAX_OUTPUT> text{};uint32_t written=0;
 ok(m.decode(m.ctx,samples.data(),(uint32_t)samples.size(),text.data(),(uint32_t)text.size(),&written,&mean)==0,"native ASR decode");
 ok(written<text.size()&&text[written]==0&&strnlen_s(text.data(),text.size())==written&&std::isfinite(mean)&&mean>=0&&mean<=1,"bounded native result");
 return std::string(text.data(),written);
}
std::string normal(const std::string&text){
 // Predeclared word normalization: lowercase, digits 0-9, literal plus
 // and punctuation only. No substitution of misrecognized words.
 std::string s;
 const char* nums[]{"zero","one","two","three","four","five","six","seven","eight","nine"};
 for(unsigned char c:text){
  if(c>='0'&&c<='9')s+=" "+std::string(nums[c-'0'])+" ";
  else if(c=='+')s+=" plus ";
  else if(c<128&&std::isalpha(c))s.push_back((char)std::tolower(c));
  else s.push_back(' ');
 }
 std::string out;for(char c:s){if(c!=' '||(!out.empty()&&out.back()!=' '))out+=c;}
 while(!out.empty()&&out.back()==' ')out.pop_back();return out;
}
std::vector<std::string> words(const std::string&s){
 std::vector<std::string> w;size_t a=0;while(a<s.size()){size_t b=s.find(' ',a);if(b==std::string::npos)b=s.size();w.push_back(s.substr(a,b-a));a=b+1;}return w;
}
unsigned edits(const std::string&a,const std::string&b){
 auto x=words(a),y=words(b);std::vector<unsigned> d(y.size()+1);for(unsigned j=0;j<d.size();j++)d[j]=j;
 for(unsigned i=1;i<=x.size();i++){unsigned prev=d[0];d[0]=i;for(unsigned j=1;j<=y.size();j++){unsigned t=d[j];d[j]=std::min({d[j]+1,d[j-1]+1,prev+(x[i-1]!=y[j-1])});prev=t;}}return d.back();
}
int child(const fs::path&root,const std::array<DWORD,5>&expectedModel,const std::array<DWORD,5>&expectedDll,const std::wstring&ip){
 ensure_native();token_check(GetCurrentProcess(),nullptr);BOOL member=FALSE;ok(IsProcessInJob(GetCurrentProcess(),nullptr,&member)&&member,"child in job");
 HANDLE bad=CreateFileW((root/L"not-granted.txt").c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,0,nullptr);
 if(bad!=INVALID_HANDLE_VALUE){CloseHandle(bad);throw std::runtime_error("non-granted test file readable");}
 ok(GetLastError()==ERROR_ACCESS_DENIED,"non-granted read denial");std::cout<<"PUBLIC_FILE_DENIED 5\n";network_denial(ip);
 Handle model(read_held((root/L"ggml-base.en.bin").wstring()));
 ok(file_id(info(model))==expectedModel&&expectedModel[3]==0&&expectedModel[4]==MODEL_BYTES,"exact public model identity");
 WarmModel m;m.bytes.resize(MODEL_BYTES);DWORD got=0;ok(ReadFile(model,m.bytes.data(),MODEL_BYTES,&got,nullptr)&&got==MODEL_BYTES,"exact model bytes");

 const auto dll=(root/L"public-asr-core.dll").wstring();Handle dllLease(read_held(dll));ok(file_id(info(dllLease))==expectedDll,"exact ASR DLL custody");
 ULONGLONG start=GetTickCount64();
 m.init(dll,expectedDll);
 std::cout<<"PUBLIC_WHISPER_ABI_VERSION 1 MODEL_READY_MS "<<GetTickCount64()-start<<"\n"<<std::flush;
 const std::array<std::string,11> expected{"what is two plus two","what color is the sky","please open the window","the weather is nice today","please set a timer for five minutes","the computer is connected to the network","the server uses a secure connection","check the address and subnet mask","save the file before closing the program","we can review this answer tomorrow","before you restart the computer save your document close the open applications and confirm that the backup is complete"};
 std::array<std::string,11> first{};unsigned totalEdits=0,totalWords=0,exact=0;
 for(int pass=0;pass<2;++pass)for(unsigned i=1;i<=expected.size();i++){
  auto raw=read_wav((root/(L"fixture-"+std::to_wstring(i)+L".wav")).wstring());
  float p=0;ULONGLONG began=GetTickCount64();auto result=transcript(m,raw,p);auto normalized=normal(result);
  unsigned err=edits(expected[i-1],normalized);
  if(pass==0){first[i-1]=result;totalEdits+=err;totalWords+=(unsigned)words(expected[i-1]).size();exact+=err==0;}
  else ok(first[i-1]==result,"exact repeated independent decode on retained model");
  std::cout<<"PUBLIC_WHISPER_CASE "<<i<<" pass="<<(pass+1)<<" ms="<<GetTickCount64()-began<<" tokenMean="<<p<<" edits="<<err<<" text="<<result<<"\n"<<std::flush;
 }
 ok(m.close(m.ctx)==0,"native session close");m.ctx=nullptr;
 ok(FreeLibrary(m.module)!=0,"native DLL unload");m.module=nullptr;
 ok(file_id(info(dllLease))==expectedDll,"exact DLL custody through close");
 ok(file_id(info(model))==expectedModel,"model identity retained");
 PROCESS_MEMORY_COUNTERS_EX pm{};pm.cb=sizeof(pm);ok(GetProcessMemoryInfo(GetCurrentProcess(),reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&pm),sizeof(pm)),"resource counters");
 std::cout<<"PUBLIC_WHISPER_CLOSE exact="<<exact<<" words="<<totalWords<<" edits="<<totalEdits<<" peakWorking="<<pm.PeakWorkingSetSize<<" peakCommit="<<pm.PeakPagefileUsage<<"\n"<<std::flush;
 return totalEdits*100<=totalWords*15&&exact>=8?0:3;
}
void grant(const std::wstring& path,PSID sid,DWORD access){
 PACL old=nullptr,newAcl=nullptr;PSECURITY_DESCRIPTOR sd=nullptr;
 DWORD code=GetNamedSecurityInfoW(const_cast<wchar_t*>(path.c_str()),SE_FILE_OBJECT,DACL_SECURITY_INFORMATION,nullptr,nullptr,&old,nullptr,&sd);
 ok(code==ERROR_SUCCESS,"read exact temporary DACL");struct F{HLOCAL p;~F(){if(p)LocalFree(p);}} fsd{sd};
 EXPLICIT_ACCESSW ea{};ea.grfAccessPermissions=access;ea.grfAccessMode=GRANT_ACCESS;ea.grfInheritance=NO_INHERITANCE;ea.Trustee.TrusteeForm=TRUSTEE_IS_SID;ea.Trustee.TrusteeType=TRUSTEE_IS_UNKNOWN;ea.Trustee.ptstrName=(LPWSTR)sid;
 code=SetEntriesInAclW(1,&ea,old,&newAcl);ok(code==ERROR_SUCCESS,"construct exact temporary grant");F facl{newAcl};
 code=SetNamedSecurityInfoW(const_cast<wchar_t*>(path.c_str()),SE_FILE_OBJECT,DACL_SECURITY_INFORMATION,nullptr,nullptr,newAcl,nullptr);
 ok(code==ERROR_SUCCESS,"set exact temporary DACL");
}
void pipe_pair(Handle& read,Handle& write,bool childReads){
 SECURITY_ATTRIBUTES sa{sizeof(sa),nullptr,TRUE};
 ok(CreatePipe(&read.h,&write.h,&sa,65536),"create bounded pipe");
 ok(SetHandleInformation(childReads?write.h:read.h,HANDLE_FLAG_INHERIT,0),"restrict parent pipe");
}
void drain(HANDLE h,const char* kind){
 char b[4096];DWORD n=0;size_t total=0;
 for(;;){if(!ReadFile(h,b,sizeof(b),&n,nullptr)){ok(GetLastError()==ERROR_BROKEN_PIPE,"child pipe read");break;}
 if(!n)break;total+=n;ok(total<=65536,"child output bound");std::cout.write(b,n);}
 std::cout<<std::flush;
}
int parent(){
 ensure_native();fs::path exe=exe_path(),root=exe.parent_path(),childExe=root/L"public-asr-child.exe";
 const auto ip=parent_network_baseline();auto model=root/L"ggml-base.en.bin";Handle modelLease(read_held(model.wstring()));auto eid=file_id(info(modelLease));ok(eid[3]==0&&eid[4]==MODEL_BYTES,"model extent");
 auto dll=root/L"public-asr-core.dll";Handle dllLease(read_held(dll.wstring()));auto did=file_id(info(dllLease));
 std::wstring profile=L"PublicOfflineAsrProbe."+std::to_wstring(GetCurrentProcessId())+L"."+std::to_wstring(GetTickCount64());
 PSID sid=nullptr;hr(CreateAppContainerProfile(profile.c_str(),L"Public offline ASR probe",L"Disposable zero capability test",nullptr,0,&sid),"create temporary profile");
 struct Profile{std::wstring n;PSID s;~Profile(){if(s)FreeSid(s);if(!n.empty())DeleteAppContainerProfile(n.c_str());}} own{profile,sid};
 grant(root.wstring(),sid,FILE_GENERIC_READ|FILE_GENERIC_EXECUTE);grant(childExe.wstring(),sid,FILE_GENERIC_READ|FILE_GENERIC_EXECUTE);
 grant((root/L"ggml-base.en.bin").wstring(),sid,FILE_GENERIC_READ);
 grant(dll.wstring(),sid,FILE_GENERIC_READ|FILE_GENERIC_EXECUTE);
 for(unsigned i=1;i<=11;i++)grant((root/(L"fixture-"+std::to_wstring(i)+L".wav")).wstring(),sid,FILE_GENERIC_READ);
 Handle exeLease(read_held(childExe.wstring()));std::array<Handle,11> wavLeases;
 for(unsigned i=1;i<=11;i++)wavLeases[i-1].h=read_held((root/(L"fixture-"+std::to_wstring(i)+L".wav")).wstring());
 Handle negative(read_held((root/L"not-granted.txt").wstring()));
 Handle job(CreateJobObjectW(nullptr,nullptr));ok(job.h!=nullptr,"create job");
 JOBOBJECT_EXTENDED_LIMIT_INFORMATION limit{};limit.BasicLimitInformation.LimitFlags=JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE|JOB_OBJECT_LIMIT_ACTIVE_PROCESS|JOB_OBJECT_LIMIT_PROCESS_MEMORY;
 limit.BasicLimitInformation.ActiveProcessLimit=1;limit.ProcessMemoryLimit=3ull*1024*1024*1024;
 ok(SetInformationJobObject(job,JobObjectExtendedLimitInformation,&limit,sizeof(limit)),"set job");
 JOBOBJECT_EXTENDED_LIMIT_INFORMATION actual{};ok(QueryInformationJobObject(job,JobObjectExtendedLimitInformation,&actual,sizeof(actual),nullptr),"job readback");
 ok(actual.BasicLimitInformation.LimitFlags==limit.BasicLimitInformation.LimitFlags&&actual.BasicLimitInformation.ActiveProcessLimit==1&&actual.ProcessMemoryLimit==limit.ProcessMemoryLimit,"job limits");
 Handle inRead,inWrite,outRead,outWrite,errRead,errWrite;pipe_pair(inRead,inWrite,true);pipe_pair(outRead,outWrite,false);pipe_pair(errRead,errWrite,false);
 SECURITY_CAPABILITIES cap{};cap.AppContainerSid=sid;cap.CapabilityCount=0;
 SIZE_T size=0;InitializeProcThreadAttributeList(nullptr,3,0,&size);ok(size>0&&size<65536,"attribute extent");
 std::vector<unsigned char> storage(size);auto list=reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(storage.data());
 ok(InitializeProcThreadAttributeList(list,3,0,&size),"attribute list");struct Attr{LPPROC_THREAD_ATTRIBUTE_LIST p;~Attr(){DeleteProcThreadAttributeList(p);}} attr{list};
 HANDLE inherit[]{inRead.h,outWrite.h,errWrite.h};
 ok(UpdateProcThreadAttribute(list,0,PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,&cap,sizeof(cap),nullptr,nullptr),"capability attribute");
 ok(UpdateProcThreadAttribute(list,0,PROC_THREAD_ATTRIBUTE_HANDLE_LIST,inherit,sizeof(inherit),nullptr,nullptr),"exact inherited handles");
 DWORD childPolicy=PROCESS_CREATION_CHILD_PROCESS_RESTRICTED;
 ok(UpdateProcThreadAttribute(list,0,PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY,&childPolicy,sizeof(childPolicy),nullptr,nullptr),"restricted child process policy");
 STARTUPINFOEXW si{};si.StartupInfo.cb=sizeof(si);si.StartupInfo.dwFlags=STARTF_USESTDHANDLES;si.StartupInfo.hStdInput=inRead;si.StartupInfo.hStdOutput=outWrite;si.StartupInfo.hStdError=errWrite;si.lpAttributeList=list;
 std::wstring cmd=quote(childExe.wstring())+L" --child "+quote(ip);for(DWORD v:eid)cmd+=L" "+std::to_wstring(v);for(DWORD v:did)cmd+=L" "+std::to_wstring(v);
 PROCESS_INFORMATION pi{};ok(CreateProcessW(childExe.c_str(),cmd.data(),nullptr,nullptr,TRUE,CREATE_SUSPENDED|EXTENDED_STARTUPINFO_PRESENT|CREATE_NO_WINDOW,nullptr,root.c_str(),&si.StartupInfo,&pi),"suspended child");
 Handle process(pi.hProcess),thread(pi.hThread);bool assigned=false;
 try{
  ok(AssignProcessToJobObject(job,process),"assign job");assigned=true;BOOL member=FALSE;ok(IsProcessInJob(process,job,&member)&&member,"job membership");token_check(process,sid);
  std::cout<<"PUBLIC_SUSPENDED_APP_CONTAINER_ZERO_CAPS_JOB_3GIB\n"<<std::flush;
  inRead.close();inWrite.close();outWrite.close();errWrite.close();ok(ResumeThread(thread)!=DWORD(-1),"resume");
  DWORD wait=WaitForSingleObject(process,240000);
  if(wait!=WAIT_OBJECT_0){
   ok(TerminateJobObject(job,9),"terminate timed-out job");
   ok(WaitForSingleObject(process,10000)==WAIT_OBJECT_0,"reap timed-out process");
   JOBOBJECT_BASIC_ACCOUNTING_INFORMATION stopped{};ok(QueryInformationJobObject(job,JobObjectBasicAccountingInformation,&stopped,sizeof(stopped),nullptr),"timeout accounting");
   ok(stopped.ActiveProcesses==0&&stopped.TotalProcesses==1,"timed-out process closure");
   drain(outRead,"stdout");drain(errRead,"stderr");
   std::cout<<"PUBLIC_ASR_TIMEOUT_REAPED active=0 total=1\n"<<std::flush;
   process.close();thread.close();job.close();hr(DeleteAppContainerProfile(profile.c_str()),"delete timed-out temporary profile");own.n.clear();
   std::cout<<"PUBLIC_PROFILE_CLEANED\n"<<std::flush;
   return 6;
  }
  DWORD exit=0;ok(GetExitCodeProcess(process,&exit),"exit status");
  JOBOBJECT_BASIC_ACCOUNTING_INFORMATION stats{};ok(QueryInformationJobObject(job,JobObjectBasicAccountingInformation,&stats,sizeof(stats),nullptr),"accounting");
  ok(stats.ActiveProcesses==0&&stats.TotalProcesses==1,"no descendant");
  drain(outRead,"stdout");drain(errRead,"stderr");
  std::cout<<"PUBLIC_ASR_CHILD_EXIT "<<exit<<" active="<<stats.ActiveProcesses<<" total="<<stats.TotalProcesses<<"\n"<<std::flush;
  process.close();thread.close();job.close();hr(DeleteAppContainerProfile(profile.c_str()),"delete exact temporary profile");own.n.clear();
  std::cout<<"PUBLIC_PROFILE_CLEANED\n"<<std::flush;
  return exit==0?0:4;
 }catch(...){if(assigned)TerminateJobObject(job,9);else TerminateProcess(process,9);WaitForSingleObject(process,10000);throw;}
}
int wmain(int argc,wchar_t**argv){try{
 if(argc==1)return parent();
 if(argc==13&&wcscmp(argv[1],L"--child")==0){std::array<DWORD,5> e{},d{};for(unsigned i=0;i<5;i++){e[i]=std::stoul(argv[i+3]);d[i]=std::stoul(argv[i+8]);}return child(fs::path(exe_path()).parent_path(),e,d,argv[2]);}
 throw std::runtime_error("usage refused");
 }catch(const std::exception& e){std::cerr<<"PUBLIC_ASR_FAILURE "<<e.what()<<"\n"<<std::flush;return 5;}}
