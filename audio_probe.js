(async()=>{
 const info=document.getElementById('result');
 try {
  const rows=[];
  for(const rate of [16000,32000,44100,48000]){
   const count=rate/10,ctx=new OfflineAudioContext(1,count,rate);
   await ctx.audioWorklet.addModule('/probe_worklet.js');
   const input=ctx.createBuffer(1,count,rate),values=input.getChannelData(0);
   for(let i=0;i<count;i++)values[i]=.25*Math.sin(2*Math.PI*440*i/rate);
   const source=ctx.createBufferSource();source.buffer=input;
   const node=new AudioWorkletNode(ctx,'public-local-passthrough',{numberOfInputs:1,numberOfOutputs:1,outputChannelCount:[1]});
   source.connect(node).connect(ctx.destination);source.start();
   const rendered=await ctx.startRendering(),actual=rendered.getChannelData(0);
   let maxError=0;for(let i=0;i<count;i++)maxError=Math.max(maxError,Math.abs(values[i]-actual[i]));
   rows.push({rate,samples:rendered.length,maxError,pass:rendered.sampleRate===rate&&actual.length===count&&maxError<1e-6});
  }
  info.textContent=JSON.stringify({origin:location.origin,secureContext:isSecureContext,mediaDevices:!!navigator.mediaDevices,getUserMedia:typeof navigator.mediaDevices?.getUserMedia==='function',offlineWorklet:rows.every(r=>r.pass),rows,physicalMicTested:false,physicalPlaybackTested:false});
 }catch(e){info.textContent=JSON.stringify({error:e.name,message:e.message});}
})();
