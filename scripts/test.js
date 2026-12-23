// Run: node scripts/test.js. Synthetic entropy is exclusively for the IDF fixture.
const assert=require('node:assert/strict'),client=require('../examples/js/client.js'),fs=require('node:fs'),path=require('node:path')
const frames=require('../fixture.json').map(x=>Buffer.from(x,'hex'))
const wasm=fs.readFileSync(path.resolve(__dirname,'../esp_prov.wasm'))
const moduleWasm=new WebAssembly.Module(wasm)
assert.deepEqual(WebAssembly.Module.imports(moduleWasm),[])
async function test(bad=-1){
 let i=0
 const w=new WebAssembly.Instance(moduleWasm).exports
 const sdk=client(w,async(ep,data)=>{
   assert.equal(ep,i<4?'prov-session':i<10?'prov-scan':'prov-config')
   assert.deepEqual(Buffer.from(data),frames[i++]);const out=Buffer.from(frames[i]);if(i++===bad)out[12]^=1;return out
 },()=>Uint8Array.from({length:32},(_,i)=>i+1))
 const start=performance.now()
 await sdk.connect('test','test-only')
 const elapsed=performance.now()-start
 const aps=await sdk.scan();assert.equal(aps[0].rssi,-61)
 const s=await sdk.provision(aps[0].ssid,'test1234');assert.equal(s.ip,'192.0.2.1');assert.equal(i,16);sdk.reset();await assert.rejects(sdk.scan(),/not authenticated/)
 console.log({bytes:wasm.length,handshakeMs:elapsed,memory:w.memory.buffer.byteLength,frames:i})
}
;(async()=>{await test();await assert.rejects(test(3),/authentication failed/);await assert.rejects(test(5),/authentication failed/);console.log('PASS: IDF frames, reset, invalid proof and damaged GCM response')})().catch(e=>{console.error(e);process.exitCode=1})
