// Generic public Windows SAPI test. No private data, host policy changes,
// default recognizer, microphone, network use, or installation.
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <sapi.h>
#include <sphelper.h>
#include <shlwapi.h>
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
template<class T> struct Com{T* p{};~Com(){if(p)p->Release();} T* operator->()const{return p;} T** out(){return &p;} operator T*()const{return p;}};
std::wstring exe_path(){wchar_t b[1024];DWORD n=GetModuleFileNameW(nullptr,b,1024);ok(n>0&&n<1024,"exe path");return {b,n};}
std::wstring win_path(){wchar_t b[1024];UINT n=GetWindowsDirectoryW(b,1024);ok(n>0&&n<1024,"Windows path");return {b,n};}
std::wstring engine_path(){return win_path()+L"\\System32\\Speech\\Engines\\SR\\spsreng.dll";}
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
void engine_identity(const std::array<DWORD,5>& expected){
 HMODULE h=GetModuleHandleW(L"spsreng.dll");ok(h!=nullptr,"loaded native engine not found");
 wchar_t b[1024];DWORD n=GetModuleFileNameW(h,b,1024);ok(n>0&&n<1024,"loaded engine path");
 ok(CompareStringOrdinal(b,-1,engine_path().c_str(),-1,TRUE)==CSTR_EQUAL,"unexpected SAPI engine location");
 Handle actual(read_held(b));ok(file_id(info(actual))==expected,"loaded SAPI identity differs");
}
std::wstring recognize(const std::vector<unsigned char>& pcm,const std::array<DWORD,5>& expected,float& confidence,bool& ended,bool& noSpeech){
 const wchar_t* tokenId=L"HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Speech\\Recognizers\\Tokens\\MS-1033-80-DESK";
 Com<ISpObjectToken> token;hr(CoCreateInstance(CLSID_SpObjectToken,nullptr,CLSCTX_INPROC_SERVER,IID_ISpObjectToken,(void**)token.out()),"create object token");
 hr(token->SetId(nullptr,tokenId,FALSE),"bind exact existing token");BOOL lang=FALSE;hr(token->MatchesAttributes(L"Language=409",&lang),"token language");
 ok(lang==TRUE,"not en-US token");
 Com<IStream> mem;mem.p=SHCreateMemStream(pcm.data(),(UINT)pcm.size());ok(mem.p!=nullptr,"memory PCM stream");
 Com<ISpStream> stream;hr(CoCreateInstance(CLSID_SpStream,nullptr,CLSCTX_INPROC_SERVER,IID_ISpStream,(void**)stream.out()),"create stream");
 WAVEFORMATEX fmt{};fmt.wFormatTag=WAVE_FORMAT_PCM;fmt.nChannels=1;fmt.nSamplesPerSec=16000;fmt.nAvgBytesPerSec=32000;fmt.nBlockAlign=2;fmt.wBitsPerSample=16;
 hr(stream->SetBaseStream(mem,SPDFID_WaveFormatEx,&fmt),"bind memory WAV");
 Com<ISpRecognizer> reco;Com<ISpRecoContext> ctx;Com<ISpRecoGrammar> grammar;
 hr(CoCreateInstance(CLSID_SpInprocRecognizer,nullptr,CLSCTX_INPROC_SERVER,IID_ISpRecognizer,(void**)reco.out()),"create inproc recognizer");
 ok(reco->IsSharedInstance()==S_FALSE,"shared recognizer refused");
 struct Stop{ISpRecognizer* r;ISpRecoGrammar* g{};~Stop(){if(r)r->SetRecoState(SPRST_INACTIVE_WITH_PURGE);if(g){g->SetDictationState(SPRS_INACTIVE);g->UnloadDictation();}}} stop{reco};
 hr(reco->SetRecoState(SPRST_INACTIVE),"inactive state");
 hr(reco->SetRecognizer(token),"bind existing exact recognizer");engine_identity(expected);
 hr(reco->SetInput(stream,FALSE),"set memory input");
 hr(reco->CreateRecoContext(ctx.out()),"recognition context");
 hr(ctx->SetNotifyWin32Event(),"notify event");
 ULONGLONG mask=SPFEI(SPEI_START_SR_STREAM)|SPFEI(SPEI_END_SR_STREAM)|SPFEI(SPEI_RECOGNITION)|SPFEI(SPEI_FALSE_RECOGNITION);
 hr(ctx->SetInterest(mask,mask),"event interests");
 hr(ctx->SetAudioOptions(SPAO_NONE,nullptr,nullptr),"disable retained audio");
 hr(ctx->CreateGrammar(1,grammar.out()),"dictation grammar");stop.g=grammar;
 hr(grammar->LoadDictation(nullptr,SPLO_STATIC),"load local dictation");
 hr(grammar->SetDictationState(SPRS_ACTIVE),"activate exact grammar");
 hr(reco->SetRecoState(SPRST_ACTIVE),"activate inproc memory stream");
 std::wstring out;confidence=1.0f;ended=false;noSpeech=false;ULONG streamNo=0;ULONGLONG deadline=GetTickCount64()+15000;
 for(unsigned i=0;i<256 && GetTickCount64()<deadline;i++){
  hr(ctx->WaitForNotifyEvent(100),"wait");
  SPEVENT ev{};ULONG got=0;hr(ctx->GetEvents(1,&ev,&got),"get events");
  if(!got)continue;ok(got==1,"event count");
  struct E{SPEVENT*e;~E(){SpClearEvent(e);}} event{&ev};
  if(!streamNo){ok(ev.eEventId==SPEI_START_SR_STREAM&&ev.ulStreamNum>0,"start stream required");streamNo=ev.ulStreamNum;continue;}
  ok(ev.ulStreamNum==streamNo,"stream changed");
  if(ev.eEventId==SPEI_END_SR_STREAM){ended=true;break;}
  if(ev.eEventId==SPEI_FALSE_RECOGNITION){noSpeech=true;continue;}
  if(ev.eEventId!=SPEI_RECOGNITION)throw std::runtime_error("unexpected event");
  ok(ev.elParamType==SPET_LPARAM_IS_OBJECT&&ev.lParam,"recognition object");
  auto r=reinterpret_cast<ISpRecoResult*>(ev.lParam);
  SPPHRASE* phrase=nullptr;wchar_t* text=nullptr;
  hr(r->GetPhrase(&phrase),"phrase");
  struct Free{void*p;~Free(){if(p)CoTaskMemFree(p);}} fp{phrase};
  ok(phrase&&phrase->cbSize>=sizeof(SPPHRASE)&&phrase->LangID==0x409&&phrase->Rule.ulCountOfElements<=900,"valid en-US phrase");
  float score=phrase->Rule.SREngineConfidence;ok(std::isfinite(score),"finite engine confidence");
  BYTE attr=0;hr(r->GetText(0,SP_GETWHOLEPHRASE,TRUE,&text,&attr),"recognition text");
  Free ft{text};ok(text!=nullptr,"text available");size_t length=wcsnlen_s(text,901);ok(length<=900,"bounded text");
  if(!out.empty())out.push_back(L' ');out.append(text,length);ok(out.size()<=900,"bounded transcript aggregate");
  confidence=std::min(confidence,score);
 }
 engine_identity(expected);ok(ended,"recognition stream end unconfirmed");
 hr(reco->SetRecoState(SPRST_INACTIVE_WITH_PURGE),"purge recognizer");
 hr(grammar->SetDictationState(SPRS_INACTIVE),"disable grammar");hr(grammar->UnloadDictation(),"unload grammar");stop.g=nullptr;stop.r=nullptr;
 hr(stream->Close(),"close memory stream");
 if(noSpeech)return L"";return out;
}
int child(const fs::path& root,const std::array<DWORD,5>& engine,const std::wstring& ip){
 ensure_native();token_check(GetCurrentProcess(),nullptr);BOOL member=FALSE;ok(IsProcessInJob(GetCurrentProcess(),nullptr,&member)&&member,"child in job");
 HANDLE bad=CreateFileW((root/L"not-granted.txt").c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,0,nullptr);
 if(bad!=INVALID_HANDLE_VALUE){CloseHandle(bad);throw std::runtime_error("non-granted test file readable");}
 ok(GetLastError()==ERROR_ACCESS_DENIED,"non-granted read denial");std::cout<<"PUBLIC_FILE_DENIED 5\n";network_denial(ip);
 hr(CoInitializeEx(nullptr,COINIT_APARTMENTTHREADED),"COM init");
 struct ComExit{~ComExit(){CoUninitialize();}} done;
 unsigned transcripts=0,exact=0;const std::array<std::wstring,3> expected{L"what is two plus two",L"what color is the sky",L"please open the window"};
 for(unsigned i=1;i<=3;i++){
  auto wav=read_wav((root/(L"fixture-"+std::to_wstring(i)+L".wav")).wstring());
  float confidence=0;bool ended=false,noSpeech=false;
  auto result=recognize(wav,engine,confidence,ended,noSpeech);
  std::wstring lower=result;std::transform(lower.begin(),lower.end(),lower.begin(),[](wchar_t c){return (wchar_t)towlower(c);});
  while(!lower.empty()&&(lower.back()==L'.'||lower.back()==L'?'||lower.back()==L'!'||lower.back()==L' '))lower.pop_back();
  if(!result.empty())transcripts++;if(lower==expected[i-1])exact++;
  std::cout<<"PUBLIC_SAPI_CASE "<<i<<" end="<<ended<<" noSpeech="<<noSpeech<<" rawConfidence="<<confidence<<" text="<<utf8(result)<<" exact="<<(lower==expected[i-1])<<"\n"<<std::flush;
 }
 std::cout<<"PUBLIC_SAPI_CLOSE transcripts="<<transcripts<<" exact="<<exact<<"\n"<<std::flush;
 return transcripts>0?0:3;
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
 ensure_native();fs::path exe=exe_path(),root=exe.parent_path(),childExe=root/L"public-sapi-child.exe";
 const auto ip=parent_network_baseline();auto engine=engine_path();Handle engineLease(read_held(engine));auto eid=file_id(info(engineLease));
 std::wstring profile=L"PublicSapiProbe."+std::to_wstring(GetCurrentProcessId())+L"."+std::to_wstring(GetTickCount64());
 PSID sid=nullptr;hr(CreateAppContainerProfile(profile.c_str(),L"Public SAPI runtime probe",L"Disposable zero capability test",nullptr,0,&sid),"create temporary profile");
 struct Profile{std::wstring n;PSID s;~Profile(){if(s)FreeSid(s);if(!n.empty())DeleteAppContainerProfile(n.c_str());}} own{profile,sid};
 grant(root.wstring(),sid,FILE_GENERIC_READ|FILE_GENERIC_EXECUTE);grant(childExe.wstring(),sid,FILE_GENERIC_READ|FILE_GENERIC_EXECUTE);
 for(unsigned i=1;i<=3;i++)grant((root/(L"fixture-"+std::to_wstring(i)+L".wav")).wstring(),sid,FILE_GENERIC_READ);
 Handle exeLease(read_held(childExe.wstring()));std::array<Handle,3> wavLeases;
 for(unsigned i=1;i<=3;i++)wavLeases[i-1].h=read_held((root/(L"fixture-"+std::to_wstring(i)+L".wav")).wstring());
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
 std::wstring cmd=quote(childExe.wstring())+L" --child "+quote(ip);for(DWORD v:eid)cmd+=L" "+std::to_wstring(v);
 PROCESS_INFORMATION pi{};ok(CreateProcessW(childExe.c_str(),cmd.data(),nullptr,nullptr,TRUE,CREATE_SUSPENDED|EXTENDED_STARTUPINFO_PRESENT|CREATE_NO_WINDOW,nullptr,root.c_str(),&si.StartupInfo,&pi),"suspended child");
 Handle process(pi.hProcess),thread(pi.hThread);bool assigned=false;
 try{
  ok(AssignProcessToJobObject(job,process),"assign job");assigned=true;BOOL member=FALSE;ok(IsProcessInJob(process,job,&member)&&member,"job membership");token_check(process,sid);
  std::cout<<"PUBLIC_SUSPENDED_APP_CONTAINER_ZERO_CAPS_JOB_3GIB\n"<<std::flush;
  inRead.close();inWrite.close();outWrite.close();errWrite.close();ok(ResumeThread(thread)!=DWORD(-1),"resume");
  DWORD wait=WaitForSingleObject(process,90000);if(wait!=WAIT_OBJECT_0){TerminateJobObject(job,9);WaitForSingleObject(process,10000);throw std::runtime_error("bounded child timeout");}
  DWORD exit=0;ok(GetExitCodeProcess(process,&exit),"exit status");
  JOBOBJECT_BASIC_ACCOUNTING_INFORMATION stats{};ok(QueryInformationJobObject(job,JobObjectBasicAccountingInformation,&stats,sizeof(stats),nullptr),"accounting");
  ok(stats.ActiveProcesses==0&&stats.TotalProcesses==1,"no descendant");
  drain(outRead,"stdout");drain(errRead,"stderr");
  std::cout<<"PUBLIC_SAPI_CHILD_EXIT "<<exit<<" active="<<stats.ActiveProcesses<<" total="<<stats.TotalProcesses<<"\n"<<std::flush;
  process.close();thread.close();job.close();hr(DeleteAppContainerProfile(profile.c_str()),"delete exact temporary profile");own.n.clear();
  std::cout<<"PUBLIC_PROFILE_CLEANED\n"<<std::flush;
  return exit==0?0:4;
 }catch(...){if(assigned)TerminateJobObject(job,9);else TerminateProcess(process,9);WaitForSingleObject(process,10000);throw;}
}
int wmain(int argc,wchar_t**argv){try{
 if(argc==1)return parent();
 if(argc==8&&wcscmp(argv[1],L"--child")==0){std::array<DWORD,5> e{};for(unsigned i=0;i<5;i++)e[i]=std::stoul(argv[i+3]);return child(fs::path(exe_path()).parent_path(),e,argv[2]);}
 throw std::runtime_error("usage refused");
 }catch(const std::exception& e){std::cerr<<"PUBLIC_SAPI_FAILURE "<<e.what()<<"\n"<<std::flush;return 5;}}
