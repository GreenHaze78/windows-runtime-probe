"""Evaluate fresh-process public results without confusing execution with correctness."""
import json, math, sys
from pathlib import Path

def result(path, prompt):
    lines=path.read_text(encoding='utf-8-sig').splitlines()
    if lines.count('GENAI_SHUTDOWN_OK')!=1:
        raise ValueError('clean runtime shutdown marker absent')
    found=[]
    for line in lines:
        try: v=json.loads(line)
        except (ValueError,TypeError): continue
        if isinstance(v,dict) and 'answer' in v: found.append(v)
    if len(found)!=1: raise ValueError('expected one actual generation result')
    v=found[0]
    if v.get('prompt')!=prompt or v.get('device','').lower()!='cpu' or not isinstance(v['answer'],str) or not v['answer'].strip():
        raise ValueError('result identity/prompt mismatch')
    if type(v.get('tokens'))!=int or not 1<=v['tokens']<=32: raise ValueError('invalid generated token count')
    for key in ('load_seconds','tokenize_seconds','first_token_seconds','generation_seconds','tokens_per_second_including_prefill','peak_working_set'):
        x=v.get(key)
        if type(x) not in (int,float) or not math.isfinite(x) or x<=0: raise ValueError(f'invalid observation: {key}')
    if v['first_token_seconds']>v['generation_seconds']: raise ValueError('inconsistent timing')
    if v.get('finished') is not True: raise ValueError('generation did not finish')
    return v

def evaluate(folder):
    prompts=['Name the color of a clear daytime sky. Answer with one word.',
             'What is 7 plus 5? Answer with a number.',
             'Name the color of a clear daytime sky. Answer with one word.']
    values=[result(folder/f'probe-{i}.log',p) for i,p in enumerate(prompts)]
    parents=[]
    for i in range(3):
        evidence=json.loads((folder/f'probe-{i}.supervisor.json').read_text(encoding='utf-8'))
        if (evidence.get('job_confirmed') is not True or evidence.get('gate_released_after_job') is not True
                or evidence.get('exit_code')!=0 or evidence.get('processes')!=1 or evidence.get('active')!=0):
            raise ValueError('supervisor did not confirm contained exit')
        for key in ('wall_seconds','cpu_seconds','peak_commit_bytes','memory_cap_bytes'):
            x=evidence.get(key)
            if type(x) not in (int,float) or not math.isfinite(x) or x<=0:raise ValueError(f'invalid supervisor observation: {key}')
        if not 6*1024**3 <= evidence['memory_cap_bytes'] <= 10*1024**3 or evidence['peak_commit_bytes']>evidence['memory_cap_bytes']:
            raise ValueError('unqualified memory cap')
        parents.append(evidence)
    clean=lambda s:s.strip().strip('.!').strip().lower()
    answers=[clean(v['answer']) for v in values]
    out={'runtime_execution':'passed','responses':answers,
         'prompt_quality':'passed' if answers==['blue','12','blue'] else 'not_passed',
         'repeated_prompt_exact_match':values[0]['answer']==values[2]['answer'],
         'first_token_seconds':[v['first_token_seconds'] for v in values],
         'peak_working_set':[v['peak_working_set'] for v in values],
         'supervised_processes':parents,'clean_shutdowns':3}
    return out

if __name__=='__main__':
    print(json.dumps(evaluate(Path(sys.argv[1])),sort_keys=True))
