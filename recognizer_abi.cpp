#define ASR_BUILD
#include "recognizer_abi.h"
#include "whisper.h"
#include <vector>
#include <cmath>
#include <cstring>
#include <string>
#include <memory>
struct State { whisper_context *context=nullptr; ~State(){if(context)whisper_free(context);} };
static void quiet(enum ggml_log_level,const char*,void*) {}
uint32_t asr_abi_version(void){return ASR_ABI_VERSION;}
int asr_open(const void*model,uint32_t bytes,void**out){
 if(!out)return 1;*out=nullptr;
 if(!model||bytes!=ASR_MODEL_BYTES)return 1;
 try {
  auto state=std::make_unique<State>();
  whisper_log_set(quiet,nullptr);
  auto p=whisper_context_default_params();p.use_gpu=false;p.flash_attn=false;
  state->context=whisper_init_from_buffer_with_params(const_cast<void*>(model),bytes,p);
  if(!state->context)return 2;
  *out=state.release();return 0;
 }catch(...){return 3;}
}
int asr_decode(void*context,const int16_t*samples,uint32_t count,char*text,uint32_t capacity,uint32_t*written,float*mean){
 if(!written||!mean||!text||capacity<ASR_MAX_OUTPUT||capacity>ASR_MAX_OUTPUT){return 1;}
 *written=0;*mean=0;text[0]=0;
 if(!context||!samples||count<3200||count>ASR_MAX_SAMPLES)return 1;
 try {
  auto *state=static_cast<State*>(context);if(!state->context)return 1;
  std::vector<float> pcm(count);
  for(uint32_t i=0;i<count;++i)pcm[i]=float(samples[i])/32768.0f;
  auto p=whisper_full_default_params(WHISPER_SAMPLING_GREEDY);
  p.n_threads=4;p.audio_ctx=512;p.language="en";p.detect_language=false;p.translate=false;p.no_context=true;p.no_timestamps=true;p.single_segment=true;
  p.print_realtime=false;p.print_progress=false;p.print_timestamps=false;p.print_special=false;
  p.temperature=0;p.temperature_inc=0;p.suppress_blank=true;p.suppress_nst=true;p.max_tokens=128;p.greedy.best_of=1;
  if(whisper_full(state->context,p,pcm.data(),int(count))!=0)return 2;
  int n=whisper_full_n_segments(state->context);if(n<0||n>16)return 2;
  std::string result;float sum=0;unsigned tokens=0;
  for(int i=0;i<n;i++){
   const char*t=whisper_full_get_segment_text(state->context,i);if(!t)return 2;
   size_t len=strnlen_s(t,ASR_MAX_OUTPUT);
   if(len>=ASR_MAX_OUTPUT||result.size()+len>=capacity)return 2;
   result.append(t,len);
   int k=whisper_full_n_tokens(state->context,i);if(k<0||k>128)return 2;
   for(int j=0;j<k;j++){float q=whisper_full_get_token_p(state->context,i,j);if(!std::isfinite(q)||q<0||q>1)return 2;sum+=q;tokens++;}
  }
  for(char &c:result)if((unsigned char)c<32)c=' ';
  memcpy(text,result.data(),result.size());text[result.size()]=0;*written=(uint32_t)result.size();*mean=tokens?sum/tokens:0;
  return 0;
 }catch(...){return 3;}
}
int asr_close(void*context){if(!context)return 1;try{delete static_cast<State*>(context);return 0;}catch(...){return 3;}}
