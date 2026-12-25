#pragma once
#include <stdint.h>
/* Generic offline speech decoder ABI. Input model and PCM must be independently
   integrity checked by the protected caller; model, microphone, file and network
   paths are never passed to this library. Dedicated single-threaded calls only. */
#ifdef __cplusplus
extern "C" {
#endif
#define ASR_ABI_VERSION 1u
#define ASR_MODEL_BYTES 147964211u
#define ASR_MAX_SAMPLES 128000u
#define ASR_MAX_OUTPUT 901u
#ifdef ASR_BUILD
#define ASR_API __declspec(dllexport)
#else
#define ASR_API
#endif
ASR_API uint32_t asr_abi_version(void);
ASR_API int asr_open(const void *model,uint32_t model_bytes,void **context);
ASR_API int asr_decode(void *context,const int16_t *samples,uint32_t sample_count,char *text,uint32_t capacity,uint32_t *written,float *token_mean);
ASR_API int asr_close(void *context);
#ifdef __cplusplus
}
#endif
