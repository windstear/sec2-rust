// Host simulation only, not an ATT transport test.
const assert=require('node:assert/strict'), {attach}=require('../examples/js/wechat.js'),fs=require('node:fs'),path=require('node:path')
const frames=require('../fixture.json').map(x=>Buffer.from(x,'hex'))
const uuid='1775244D-6B43-439B-877C-060F2D9BED07'
let i=0,handler,pending
const ok=x=>o=>o.success(x)
global.WXWebAssembly={instantiate:p=>WebAssembly.instantiate(require('fs').readFileSync(p),{})}
global.wx={getBLEDeviceServices:ok({services:[{uuid}]}),getBLEDeviceCharacteristics:ok({characteristics:[0,1,2,3].map(n=>({uuid:uuid.replace('244D','FF5'+n),properties:{read:true,write:true}}))}),getRandomValues:ok({randomValues:Uint8Array.from({length:32},(_,n)=>n+1).buffer}),onBLECharacteristicValueChange:f=>handler=f,offBLECharacteristicValueChange:f=>{assert.equal(f,handler);handler=null},writeBLECharacteristicValue(o){if(o.characteristicId.includes('FF53'))pending=Buffer.from('{"prov":{"sec_ver":2,"sec_patch_ver":1}}');else{assert.deepEqual(Buffer.from(o.value),frames[i++]);pending=frames[i++]}o.success()},readBLECharacteristicValue(o){o.success();handler({...o,value:Uint8Array.from(pending).buffer})}}
;(async()=>{const sdk=await attach('sim',{transport:'ble',username:'test',pop:'test-only'},path.resolve(__dirname,'../esp_prov.wasm'));const [ap]=await sdk.scan();assert.equal((await sdk.provision(ap.ssid,'test1234')).state,0);sdk.reset();assert.equal(i,16);assert.equal(handler,null);console.log('PASS simulated wx BLE')})()
