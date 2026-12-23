// Bundle client.js, wechat.js and esp_prov.wasm in the same mini-program package.
// Caller opens Bluetooth, discovers qr.name and creates the BLE connection first.
// const {attach}=require('./examples/js/wechat'); const sdk=await attach(deviceId,qr,'/sdk/esp_prov.wasm');
// try {const aps=await sdk.scan(); /* let user choose */ const result=await sdk.provision(aps[index].ssid,password)} finally {sdk.reset(); wx.closeBLEConnection({deviceId})}
// Reconnect after any error. A returned state of 0 confirms LAN only, not Internet.
const client=require('./client.js')
function api(name,args){return new Promise((resolve,reject)=>{
  const t=setTimeout(()=>reject(Error(name+' timeout')),12000)
  wx[name]({...args,success:r=>{clearTimeout(t);resolve(r)},fail:e=>{clearTimeout(t);reject(e)}})
})}
const upper=x=>String(x).toUpperCase()
function read(ids){return new Promise((resolve,reject)=>{
  function end(error,value){clearTimeout(timer);wx.offBLECharacteristicValueChange(onValue);if(error)reject(error);else resolve(value)}
  function onValue(e){if(Object.keys(ids).every(k=>upper(e[k])===upper(ids[k])))end(null,new Uint8Array(e.value))}
  const timer=setTimeout(()=>end(Error('BLE read timeout')),12000)
  wx.onBLECharacteristicValueChange(onValue)
  api('readBLECharacteristicValue',ids).catch(e=>end(e))
})}
async function attach(deviceId,qr,path){
  if(!qr||qr.transport!=='ble'||!qr.username||!qr.pop)throw Error('SEC2 QR required')
  const {instance}=await WXWebAssembly.instantiate(path,{})
  const {services}=await api('getBLEDeviceServices',{deviceId})
  const service=services.find(s=>upper(s.uuid)==='1775244D-6B43-439B-877C-060F2D9BED07')
  if(!service)throw Error('ESP-IDF default service missing')
  const base={deviceId,serviceId:service.uuid}
  const {characteristics}=await api('getBLEDeviceCharacteristics',base)
  const endpoints={'prov-session':'FF51','prov-config':'FF52','prov-scan':'FF50','proto-ver':'FF53'}
  async function exchange(ep,data){
    const uuid=upper(service.uuid).replace('244D',endpoints[ep])
    const c=characteristics.find(x=>upper(x.uuid)===uuid)
    if(!c||!c.properties.read||!c.properties.write)throw Error('missing GATT read/write: '+ep)
    const ids={...base,characteristicId:c.uuid}
    // Do not split a single protocomm message into several independent writes.
    try{await api('writeBLECharacteristicValue',{...ids,writeType:'write',value:data.slice().buffer});return await read(ids)}
    catch(e){throw Error(`${ep} (${data.length} bytes): ${e.errMsg||e.message}`)}
  }
  const raw=await exchange('proto-ver',Uint8Array.of(86,49))
  const {prov}=JSON.parse(String.fromCharCode(...raw).replace(/\0+$/,''))
  if(!prov||prov.sec_ver!==2||prov.sec_patch_ver!==1)throw Error('requires SEC2 patch 1')
  const sdk=client(instance.exports,exchange,async()=>new Uint8Array((await api('getRandomValues',{length:32})).randomValues))
  await sdk.connect(qr.username,qr.pop)
  return sdk
}
module.exports={attach}
