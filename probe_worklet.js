/* Generic passthrough exercise only; no application code or private audio. */
class LocalPublicProbe extends AudioWorkletProcessor {
  process(inputs,outputs){
    const src=inputs[0]?.[0],dst=outputs[0]?.[0];
    if(dst){if(src)dst.set(src);else dst.fill(0);}
    return true;
  }
}
registerProcessor('public-local-passthrough',LocalPublicProbe);
